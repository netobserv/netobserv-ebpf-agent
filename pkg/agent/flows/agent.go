package flows

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/netobserv/gopipes/pkg/node"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/agent/common"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/config"
	ebpfFlows "github.com/netobserv/netobserv-ebpf-agent/pkg/ebpf/flows"
	exporterflows "github.com/netobserv/netobserv-ebpf-agent/pkg/exporter/flows"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/flow"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/ifaces"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/kernel"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/metrics"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/model"
	promo "github.com/netobserv/netobserv-ebpf-agent/pkg/prometheus"
	tracerflows "github.com/netobserv/netobserv-ebpf-agent/pkg/tracer/flows"

	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/gavv/monotime"
	ovnobserv "github.com/ovn-org/ovn-kubernetes/go-controller/observability-lib/sampledecoder"
	kafkago "github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/compress"
	"github.com/sirupsen/logrus"
)

var alog = logrus.WithField("component", "agent.Flows")

const (
	networkEventsDBPath    = "/var/run/ovn/ovnnb_db.sock"
	networkEventsOwnerName = "netobservAgent"
)

// Flows reporting agent
type Agent struct {
	cfg *config.Agent

	// input data providers
	informer      ifaces.Informer
	netnsResolver ifaces.NetnsResolver
	ebpf          ebpfFlowFetcher

	// processing nodes to be wired in the buildAndStartPipeline method
	mapTracer *flow.MapTracer
	rbTracer  *flow.RingBufTracer
	accounter *flow.Accounter
	limiter   *flow.CapacityLimiter
	exporter  node.TerminalFunc[[]*model.Record]

	status        common.Status
	promoServer   *http.Server
	sampleDecoder *ovnobserv.SampleDecoder

	metrics *metrics.Metrics
}

// ebpfFlowFetcher abstracts the interface of ebpf.FlowFetcher to allow dependency injection in tests
type ebpfFlowFetcher interface {
	io.Closer
	common.TCAttacher

	LookupAndDeleteMap(*metrics.Metrics) map[ebpfFlows.FlowsBpfFlowId]model.BpfFlowContent
	DeleteMapsStaleEntries(timeOut time.Duration)
	ReadRingBuf() (ringbuf.Record, error)
}

// New instantiates a new flow agent from configuration.
func New(cfg *config.Agent) (*Agent, error) {
	alog.Info("initializing Flows agent")

	// manage deprecated configs
	config.ManageDeprecatedConfigs(cfg)

	alog.Debug("acquiring Agent IP")
	agentIP, err := common.FetchAgentIP(cfg)
	if err != nil {
		return nil, fmt.Errorf("acquiring Agent IP: %w", err)
	}
	alog.Debug("agent IP: " + agentIP.String())

	// initialize metrics
	metricsSettings := &metrics.Settings{
		PromConnectionInfo: metrics.PromConnectionInfo{
			Address: cfg.MetricsServerAddress,
			Port:    cfg.MetricsPort,
		},
		Prefix: cfg.MetricsPrefix,
		Level:  metrics.Level(cfg.MetricsLevel),
	}
	if cfg.MetricsTLSCertPath != "" && cfg.MetricsTLSKeyPath != "" {
		metricsSettings.PromConnectionInfo.TLS = &metrics.PromTLS{
			CertPath: cfg.MetricsTLSCertPath,
			KeyPath:  cfg.MetricsTLSKeyPath,
		}
	}
	m := metrics.NewMetrics(metricsSettings)

	var s *ovnobserv.SampleDecoder
	if cfg.Flows.EnableNetworkEventsMonitoring || cfg.Flows.EnableUDNMapping {
		if !kernel.IsKernelOlderThan("5.14.0") {
			if s, err = ovnobserv.NewSampleDecoderWithDefaultCollector(context.Background(), networkEventsDBPath,
				networkEventsOwnerName, cfg.Flows.NetworkEventsMonitoringGroupID); err != nil {
				alog.Warnf("failed to create Network Events sample decoder: %v for id: %d", err, cfg.Flows.NetworkEventsMonitoringGroupID)
			} else {
				alog.Info("Network Events sample decoder successfully created")
			}
		} else {
			alog.Warn("old kernel doesn't support network events monitoring skip")
		}
	}

	// configure selected exporter
	exportFunc, err := buildFlowExporter(cfg, m)
	if err != nil {
		return nil, err
	}

	ingress, egress := common.FlowDirections(cfg)
	debug := cfg.LogLevel == logrus.TraceLevel.String() || cfg.LogLevel == logrus.DebugLevel.String()

	filterRules, err := common.ParseFlowFilterRules(cfg.FlowFilterRules)
	if err != nil {
		return nil, err
	}

	spec, err := btf.LoadKernelSpec()
	if err != nil {
		alog.WithError(err).Info("no kernel BTF available")
	}

	ebpfConfig := &tracerflows.FetcherConfig{
		Agent:                *cfg,
		EnableIngress:        ingress,
		EnableEgress:         egress,
		Debug:                debug,
		FilterConfig:         filterRules,
		IsNetNSCookieEnabled: cfg.Common.EnableSecondaryNetworks && isNetNSCookieSupported(spec),
	}

	fetcher, err := tracerflows.NewFetcher(ebpfConfig, m)
	if err != nil {
		return nil, err
	}

	dropReasons := loadDropReasons(spec)
	return newAgent(ebpfConfig, m, fetcher, exportFunc, agentIP, s, dropReasons)
}

// newAgent is a private constructor with injectable dependencies, usable for tests.
func newAgent(
	cfg *tracerflows.FetcherConfig,
	m *metrics.Metrics,
	fetcher ebpfFlowFetcher,
	exporter node.TerminalFunc[[]*model.Record],
	agentIP net.IP,
	s *ovnobserv.SampleDecoder,
	dropReasons map[uint32]string,
) (*Agent, error) {
	model.SetGlobalIP(agentIP)

	var promoServer *http.Server
	if cfg.MetricsEnable {
		promoServer = promo.InitializePrometheus(m.Settings)
	}

	samplingGauge := m.CreateSamplingInterval()
	samplingGauge.Set(float64(cfg.Sampling))

	mapCapacityGauge := m.CreateBPFMapCapacity()
	mapCapacityGauge.Set(float64(cfg.CacheMaxFlows))

	mapTracer := flow.NewMapTracer(fetcher, cfg.CacheActiveTimeout, cfg.Flows.StaleEntriesEvictTimeout, m, s, cfg.Flows.EnableUDNMapping, dropReasons)
	var rbTracer *flow.RingBufTracer
	if cfg.Flows.EnableFlowsRingbufFallback {
		rbTracer = flow.NewRingBufTracer(fetcher, mapTracer, cfg.CacheActiveTimeout, m)
	}

	var accounter *flow.Accounter
	if rbTracer != nil {
		accounter = flow.NewAccounter(cfg.CacheMaxFlows, cfg.CacheActiveTimeout, time.Now, monotime.Now, m, s, cfg.Flows.EnableUDNMapping, dropReasons)
	}
	limiter := flow.NewCapacityLimiter(m)

	netnsResolver := ifaces.NewNetnsResolver(cfg.Common.EnableSecondaryNetworks, cfg.IsNetNSCookieEnabled)
	informer := common.CreateInformer(&cfg.Agent, netnsResolver, m)

	return &Agent{
		ebpf:          fetcher,
		exporter:      exporter,
		cfg:           &cfg.Agent,
		mapTracer:     mapTracer,
		rbTracer:      rbTracer,
		accounter:     accounter,
		limiter:       limiter,
		informer:      informer,
		netnsResolver: netnsResolver,
		promoServer:   promoServer,
		metrics:       m,
		sampleDecoder: s,
	}, nil
}

func buildFlowExporter(cfg *config.Agent, m *metrics.Metrics) (node.TerminalFunc[[]*model.Record], error) {
	switch cfg.Export {
	case "grpc":
		return buildGRPCExporter(cfg, m)
	case "kafka":
		return buildKafkaExporter(cfg, m)
	case "ipfix+udp":
		return buildIPFIXExporter(cfg, "udp")
	case "ipfix+tcp":
		return buildIPFIXExporter(cfg, "tcp")
	case "direct-flp":
		return buildFlowDirectFLPExporter(cfg)
	default:
		return nil, fmt.Errorf("wrong flow export type %s", cfg.Export)
	}
}

func buildGRPCExporter(cfg *config.Agent, m *metrics.Metrics) (node.TerminalFunc[[]*model.Record], error) {
	if cfg.TargetHost == "" || cfg.TargetPort == 0 {
		return nil, fmt.Errorf("missing target host or port: %s:%d",
			cfg.TargetHost, cfg.TargetPort)
	}
	grpcExporter, err := exporterflows.StartGRPCProto(cfg, m)
	if err != nil {
		return nil, err
	}
	return grpcExporter.ExportFlows, nil
}

func buildFlowDirectFLPExporter(cfg *config.Agent) (node.TerminalFunc[[]*model.Record], error) {
	flpExporter, err := exporterflows.StartDirectFLP(cfg.FLPConfig, cfg.BuffersLength, 0)
	if err != nil {
		return nil, err
	}
	return flpExporter.ExportFlows, nil
}

func buildKafkaExporter(cfg *config.Agent, m *metrics.Metrics) (node.TerminalFunc[[]*model.Record], error) {
	if len(cfg.Flows.KafkaBrokers) == 0 {
		return nil, errors.New("at least one Kafka broker is needed")
	}
	var compression compress.Compression
	if err := compression.UnmarshalText([]byte(cfg.Flows.KafkaCompression)); err != nil {
		return nil, fmt.Errorf("wrong Kafka compression value %s. Admitted values are "+
			"none, gzip, snappy, lz4, zstd: %w", cfg.Flows.KafkaCompression, err)
	}
	transport := kafkago.Transport{}
	if cfg.Flows.KafkaEnableTLS {
		tlsConfig, err := common.BuildTLSConfig(cfg)
		if err != nil {
			return nil, err
		}
		transport.TLS = tlsConfig
	}
	if cfg.Flows.KafkaEnableSASL {
		mechanism, err := common.BuildSASLConfig(cfg)
		if err != nil {
			return nil, err
		}
		transport.SASL = mechanism
	}
	return (&exporterflows.KafkaProto{
		Writer: &kafkago.Writer{
			Addr:      kafkago.TCP(cfg.Flows.KafkaBrokers...),
			Topic:     cfg.Flows.KafkaTopic,
			BatchSize: cfg.Flows.KafkaBatchMessages,
			// Assigning KafkaBatchSize to BatchBytes instead of BatchSize might be confusing here.
			// The reason is that the "standard" Kafka name for this variable is "batch.size",
			// which specifies the size of messages in terms of bytes, and not in terms of entries.
			// We have decided to hide this library implementation detail and expose to the
			// customer the common, standard name and meaning for batch.size
			BatchBytes: int64(cfg.Flows.KafkaBatchSize),
			// Segmentio's Kafka-go does not behave as standard Kafka library, and would
			// throttle any Write invocation until reaching the timeout.
			// Since we invoke write once each CacheActiveTimeout, we can safely disable this
			// timeout throttling
			// https://github.com/netobserv/flowlogs-pipeline/pull/233#discussion_r897830057
			BatchTimeout: time.Nanosecond,
			Async:        cfg.Flows.KafkaAsync,
			Compression:  compression,
			Transport:    &transport,
			Balancer:     &kafkago.Hash{},
		},
		Metrics: m,
	}).ExportFlows, nil
}

func buildIPFIXExporter(cfg *config.Agent, proto string) (node.TerminalFunc[[]*model.Record], error) {
	if cfg.TargetHost == "" || cfg.TargetPort == 0 {
		return nil, fmt.Errorf("missing target host or port: %s:%d",
			cfg.TargetHost, cfg.TargetPort)
	}
	ipfix, err := exporterflows.StartIPFIXExporter(cfg.TargetHost, cfg.TargetPort, proto)
	if err != nil {
		return nil, err
	}
	return ipfix.ExportFlows, nil
}

// Run a Flows agent. The function will keep running in the same thread
// until the passed context is canceled
func (a *Agent) Run(ctx context.Context) error {
	a.status = common.StatusStarting
	alog.Info("starting Flows agent")
	graph, err := a.buildAndStartPipeline(ctx)
	if err != nil {
		return fmt.Errorf("starting processing graph: %w", err)
	}

	a.status = common.StatusStarted
	alog.Info("Flows agent successfully started")
	<-ctx.Done()

	a.status = common.StatusStopping
	alog.Info("stopping Flows agent")
	if err := a.ebpf.Close(); err != nil {
		alog.WithError(err).Warn("eBPF resources not correctly closed")
	}

	alog.Debug("waiting for all nodes to finish their pending work")
	<-graph.Done()
	if a.promoServer != nil {
		alog.Debug("closing prometheus server")
		if err := a.promoServer.Close(); err != nil {
			alog.WithError(err).Warn("error when closing prometheus server")
		}
	}
	if a.sampleDecoder != nil {
		a.sampleDecoder.Shutdown()
	}
	a.status = common.StatusStopped
	alog.Info("Flows agent stopped")
	return nil
}

func (a *Agent) Status() common.Status {
	return a.status
}

// buildAndStartPipeline creates the ETL flow processing graph.
// For a more visual view, check the docs/architecture.md document.
func (a *Agent) buildAndStartPipeline(ctx context.Context) (*node.Terminal[[]*model.Record], error) {

	if !a.cfg.EbpfProgramManagerMode {
		alog.Debug("registering interfaces listener in background")
		err := common.StartInterfaceListener(ctx, a.ebpf, a.cfg, a.informer, a.metrics)
		if err != nil {
			return nil, err
		}
	}
	alog.Debug("connecting flows processing graph")
	mapTracer := node.AsStart(a.mapTracer.TraceLoop(ctx, a.cfg.Flows.ForceGC))
	var rbTracer *node.Start[*model.RawRecord]
	if a.rbTracer != nil {
		rbTracer = node.AsStart(a.rbTracer.TraceLoop(ctx))
	}

	var accounter *node.Middle[*model.RawRecord, []*model.Record]
	if a.accounter != nil {
		accounter = node.AsMiddle(a.accounter.Account, node.ChannelBufferLen(a.cfg.BuffersLength))
	}

	limiter := node.AsMiddle(a.limiter.Limit, node.ChannelBufferLen(a.cfg.BuffersLength))

	ebl := a.cfg.ExporterBufferLength
	if ebl == 0 {
		ebl = a.cfg.BuffersLength
	}

	export := node.AsTerminal(a.exporter, node.ChannelBufferLen(ebl))

	if rbTracer != nil && accounter != nil {
		rbTracer.SendsTo(accounter)
	}

	mapTracer.SendsTo(limiter)
	if accounter != nil {
		accounter.SendsTo(limiter)
	}
	limiter.SendsTo(export)

	alog.Debug("starting graph")
	mapTracer.Start()
	if rbTracer != nil {
		rbTracer.Start()
	}
	return export, nil
}

// isNetNSCookieSupported resolves whether netns-cookie interface attribution should be enabled.
// The eBPF side reads the device's namespace via bpf_cast_to_kern_ctx (kernel 6.3+) followed by
// CO-RE reads of net_device.nd_net and net.net_cookie, so all three must be present in kernel BTF.
// Probing BTF rather than comparing kernel versions means distro backports are picked up too.
func isNetNSCookieSupported(spec *btf.Spec) bool {
	if spec == nil {
		alog.Info("disabling netns cookie interface attribution due to missing BTF information")
		return false
	}
	var fn *btf.Func
	if err := spec.TypeByName("bpf_cast_to_kern_ctx", &fn); err != nil {
		alog.WithError(err).Info("bpf_cast_to_kern_ctx not found, disabling netns cookie interface attribution")
		return false
	}
	for _, f := range []struct{ structName, field string }{
		{"net_device", "nd_net"},
		{"net", "net_cookie"},
	} {
		if !btfStructHasField(spec, f.structName, f.field) {
			alog.Infof("%s.%s not found in kernel BTF, disabling netns cookie interface attribution", f.structName, f.field)
			return false
		}
	}
	return true
}

func btfStructHasField(spec *btf.Spec, structName, field string) bool {
	var st *btf.Struct
	if err := spec.TypeByName(structName, &st); err != nil {
		return false
	}
	for i := range st.Members {
		if st.Members[i].Name == field {
			return true
		}
	}
	return false
}

func loadDropReasons(spec *btf.Spec) map[uint32]string {
	if spec == nil {
		alog.Info("using legacy drop reasons due to missing BTF information")
		return nil
	}
	var enum *btf.Enum
	if err := spec.TypeByName("skb_drop_reason", &enum); err != nil {
		alog.WithError(err).Info("using legacy drop reasons due to missing skb_drop_reason in BTF")
		return nil
	}
	m := make(map[uint32]string, len(enum.Values))
	for _, v := range enum.Values { // btf.EnumValue{Name string, Value uint64}
		m[uint32(v.Value)] = v.Name
	}
	return m
}
