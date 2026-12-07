package metrics

import (
	"errors"
	"strconv"
	"time"

	"github.com/netobserv/netobserv-ebpf-agent/pkg/model"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"
)

type MetricDefinition struct {
	Name   string
	Help   string
	Type   metricType
	Labels []string
}

type PromTLS struct {
	CertPath string
	KeyPath  string
}

type PromConnectionInfo struct {
	Address string
	Port    int
	TLS     *PromTLS
}

type Level string

const (
	LevelTrace Level = "trace!" // exclamation mark mean "warning" (avoid using for too long, unbounded cardinality)
	LevelDebug Level = "debug"
	LevelInfo  Level = "info"
)

type Settings struct {
	PromConnectionInfo
	Prefix string
	Level  Level
}

type metricType string

const (
	TypeCounter   metricType = "counter"
	TypeGauge     metricType = "gauge"
	TypeHistogram metricType = "histogram"
)

var allMetrics = []MetricDefinition{}

func defineMetric(name, help string, t metricType, labels ...string) MetricDefinition {
	def := MetricDefinition{
		Name:   name,
		Help:   help,
		Type:   t,
		Labels: labels,
	}
	allMetrics = append(allMetrics, def)
	return def
}

var (
	evictionsTotal = defineMetric(
		"evictions_total",
		"Number of eviction events",
		TypeCounter,
		"source",
		"reason",
	)
	evictedFlowsTotal = defineMetric(
		"evicted_flows_total",
		"Number of evicted flows",
		TypeCounter,
		"source",
		"reason",
	)
	evictedPktTotal = defineMetric(
		"evicted_packets_total",
		"Number of evicted packets",
		TypeCounter,
		"source",
		"reason",
	)
	lookupAndDeleteMapDurationSeconds = defineMetric(
		"lookup_and_delete_map_duration_seconds",
		"Lookup and delete map duration in seconds",
		TypeHistogram,
	)
	droppedFlows = defineMetric(
		"dropped_flows_total",
		"Number of dropped flows",
		TypeCounter,
		"source",
		"reason",
	)
	filteredPackets = defineMetric(
		"filtered_packets_total",
		"Number of filtered packets",
		TypeCounter,
		"source",
		"reason",
	)
	networkEvents = defineMetric(
		"network_events_total",
		"Number of Network Events flows",
		TypeCounter,
		"source",
		"reason",
	)
	flowBufferSize = defineMetric(
		"buffer_size",
		"Flow buffer size",
		TypeGauge,
		"name",
	)
	ifaceBufferSize = defineMetric(
		"iface_buffer_size",
		"Interface buffer size",
		TypeGauge,
		"name",
	)
	flowBatchInFlightBytes = defineMetric(
		"flow_batch_in_flight_bytes",
		"Estimated bytes held by queued or currently exported flow batches",
		TypeGauge,
	)
	flowBatchInFlightBatches = defineMetric(
		"flow_batch_in_flight_batches",
		"Number of queued or currently exported flow batches",
		TypeGauge,
	)
	droppedFlowBatches = defineMetric(
		"dropped_flow_batches_total",
		"Number of flow batches rejected by the in-flight memory budget or exporter queue",
		TypeCounter,
		"reason",
	)
	exportedBatchCounterTotal = defineMetric(
		"exported_batch_total",
		"Exported batches",
		TypeCounter,
		"exporter",
	)
	protoConversionBytesTotal = defineMetric(
		"proto_conversion_bytes_total",
		"Serialized protobuf bytes produced by flow conversion",
		TypeCounter,
		"exporter",
	)
	protoConversionRecordsTotal = defineMetric(
		"proto_conversion_records_total",
		"Flow records converted to protobuf",
		TypeCounter,
		"exporter",
	)
	protoConversionDurationSeconds = defineMetric(
		"proto_conversion_duration_seconds",
		"Time spent converting flow records to protobuf",
		TypeHistogram,
		"exporter",
	)
	flowBatchAdmissionWaiters = defineMetric(
		"flow_batch_admission_waiters",
		"Flow batches currently waiting for byte-budget admission",
		TypeGauge,
	)
	flowBatchAdmissionDurationSeconds = defineMetric(
		"flow_batch_admission_duration_seconds",
		"Time spent deciding flow-batch byte-budget admission",
		TypeHistogram,
	)
	samplingInterval = defineMetric(
		"sampling_rate",
		"Configured sampling interval",
		TypeGauge,
	)
	bpfMapCapacity = defineMetric(
		"bpf_map_capacity",
		"Configured BPF maximum map size (CACHE_MAX_FLOWS)",
		TypeGauge,
	)
	errorsCounter = defineMetric(
		"errors_total",
		"Errors counter",
		TypeCounter,
		"component",
		"error",
		"severity",
	)
	interfaceEventsCounter = defineMetric(
		"interface_events_total",
		"Interface watching events",
		TypeCounter,
		"type",
		"ifname",
		"ifindex",
		"netns",
		"mac",
		"retries",
	)
	opensslDataEventsCounter = defineMetric(
		"openssl_data_events_total",
		"Number of OpenSSL data events",
		TypeCounter,
		"openssl_type",
	)
)

func (def *MetricDefinition) mapLabels(labels []string) prometheus.Labels {
	if len(labels) != len(def.Labels) {
		logrus.Errorf("Could not map labels, length differ in def %s [%v / %v]", def.Name, def.Labels, labels)
	}
	labelsMap := prometheus.Labels{}
	for i, label := range labels {
		labelsMap[def.Labels[i]] = label
	}
	return labelsMap
}

func verifyMetricType(def *MetricDefinition, t metricType) {
	if def.Type != t {
		logrus.Panicf("operational metric %q is of type %q but is being registered as %q", def.Name, def.Type, t)
	}
}

func verifyMetricTypeAndLabels(def *MetricDefinition, t metricType, labelValues ...string) {
	verifyMetricType(def, t)
	if len(labelValues) != len(def.Labels) {
		logrus.Panicf("operational metric %s has wrong labels configuration: %d labels, %d values", def.Name, len(def.Labels), len(labelValues))
	}
}

type Metrics struct {
	Settings *Settings

	// Shared metrics:
	EvictionCounter            *EvictionCounter
	EvictedFlowsCounter        *EvictionCounter
	EvictedPacketsCounter      *EvictionCounter
	DroppedFlowsCounter        *EvictionCounter
	FilteredPacketsCounter     *EvictionCounter
	NetworkEventsCounter       *EvictionCounter
	FlowBufferSizeGauge        *FlowBufferSizeGauge
	FlowBatchInFlightBytes     prometheus.Gauge
	FlowBatchInFlightBatches   prometheus.Gauge
	DroppedFlowBatches         *prometheus.CounterVec
	Errors                     *ErrorCounter
	InterfaceEventsCounter     *InterfaceEventsCounter
	OpenSSLDataEventsCounter   *OpenSSLDataEventsCounter
	ProtoConversionBytes       *prometheus.CounterVec
	ProtoConversionRecords     *prometheus.CounterVec
	ProtoConversionDuration    *prometheus.HistogramVec
	FlowBatchAdmissionWaiters  prometheus.Gauge
	FlowBatchAdmissionDuration prometheus.Histogram
}

func NewMetrics(settings *Settings) *Metrics {
	m := &Metrics{
		Settings: settings,
	}
	m.EvictionCounter = &EvictionCounter{vec: m.NewCounterVec(&evictionsTotal)}
	m.EvictedFlowsCounter = &EvictionCounter{vec: m.NewCounterVec(&evictedFlowsTotal)}
	m.EvictedPacketsCounter = &EvictionCounter{vec: m.NewCounterVec(&evictedPktTotal)}
	m.DroppedFlowsCounter = &EvictionCounter{vec: m.NewCounterVec(&droppedFlows)}
	m.FilteredPacketsCounter = &EvictionCounter{vec: m.NewCounterVec(&filteredPackets)}
	m.NetworkEventsCounter = &EvictionCounter{vec: m.NewCounterVec(&networkEvents)}
	m.FlowBufferSizeGauge = &FlowBufferSizeGauge{vec: m.NewGaugeVec(&flowBufferSize)}
	m.FlowBatchInFlightBytes = m.NewGauge(&flowBatchInFlightBytes)
	m.FlowBatchInFlightBatches = m.NewGauge(&flowBatchInFlightBatches)
	m.DroppedFlowBatches = m.NewCounterVec(&droppedFlowBatches)
	m.Errors = &ErrorCounter{vec: m.NewCounterVec(&errorsCounter)}
	m.InterfaceEventsCounter = newInterfaceEventsCounter(m.NewCounterVec(&interfaceEventsCounter), settings.Level)
	m.OpenSSLDataEventsCounter = &OpenSSLDataEventsCounter{vec: m.NewCounterVec(&opensslDataEventsCounter)}
	m.ProtoConversionBytes = m.NewCounterVec(&protoConversionBytesTotal)
	m.ProtoConversionRecords = m.NewCounterVec(&protoConversionRecordsTotal)
	m.ProtoConversionDuration = m.NewHistogramVec(&protoConversionDurationSeconds, nil)
	m.FlowBatchAdmissionWaiters = m.NewGauge(&flowBatchAdmissionWaiters)
	m.FlowBatchAdmissionDuration = m.NewHistogram(&flowBatchAdmissionDurationSeconds, nil)
	return m
}

func NoOp() *Metrics {
	return NewMetrics(&Settings{Level: LevelInfo})
}

// register will register against the default registry. May panic or not depending on settings
func (m *Metrics) register(c prometheus.Collector, name string) {
	err := prometheus.DefaultRegisterer.Register(c)
	if err != nil {
		if errors.As(err, &prometheus.AlreadyRegisteredError{}) {
			logrus.Warningf("metrics registration error [%s]: %v", name, err)
		} else {
			logrus.Panicf("metrics registration error [%s]: %v", name, err)
		}
	}
}

func (m *Metrics) NewCounter(def *MetricDefinition, labels ...string) prometheus.Counter {
	verifyMetricType(def, TypeCounter)
	fullName := m.Settings.Prefix + def.Name
	c := prometheus.NewCounter(prometheus.CounterOpts{
		Name:        fullName,
		Help:        def.Help,
		ConstLabels: def.mapLabels(labels),
	})
	m.register(c, fullName)
	return c
}

func (m *Metrics) NewCounterVec(def *MetricDefinition) *prometheus.CounterVec {
	verifyMetricType(def, TypeCounter)
	fullName := m.Settings.Prefix + def.Name
	c := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: fullName,
		Help: def.Help,
	}, def.Labels)
	m.register(c, fullName)
	return c
}

func (m *Metrics) NewGauge(def *MetricDefinition, labels ...string) prometheus.Gauge {
	verifyMetricType(def, TypeGauge)
	fullName := m.Settings.Prefix + def.Name
	c := prometheus.NewGauge(prometheus.GaugeOpts{
		Name:        fullName,
		Help:        def.Help,
		ConstLabels: def.mapLabels(labels),
	})
	m.register(c, fullName)
	return c
}

func (m *Metrics) NewGaugeVec(def *MetricDefinition) *prometheus.GaugeVec {
	verifyMetricType(def, TypeGauge)
	fullName := m.Settings.Prefix + def.Name
	g := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: fullName,
		Help: def.Help,
	}, def.Labels)
	m.register(g, fullName)
	return g
}

func (m *Metrics) NewGaugeFunc(def *MetricDefinition, function func() float64, labelValues ...string) {
	verifyMetricTypeAndLabels(def, TypeGauge, labelValues...)
	fullName := m.Settings.Prefix + def.Name

	labels := prometheus.Labels{}
	for i, key := range def.Labels {
		labels[key] = labelValues[i]
	}
	g := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name:        fullName,
		Help:        def.Help,
		ConstLabels: labels,
	}, function)
	m.register(g, fullName)
}

func (m *Metrics) NewHistogram(def *MetricDefinition, buckets []float64, labels ...string) prometheus.Histogram {
	verifyMetricType(def, TypeHistogram)
	fullName := m.Settings.Prefix + def.Name
	c := prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:        fullName,
		Help:        def.Help,
		Buckets:     buckets,
		ConstLabels: def.mapLabels(labels),
	})
	m.register(c, fullName)
	return c
}

func (m *Metrics) NewHistogramVec(def *MetricDefinition, buckets []float64) *prometheus.HistogramVec {
	verifyMetricType(def, TypeHistogram)
	fullName := m.Settings.Prefix + def.Name
	h := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    fullName,
		Help:    def.Help,
		Buckets: buckets,
	}, def.Labels)
	m.register(h, fullName)
	return h
}

// EvictionCounter provides syntactic sugar hidding prom's counter for eviction purpose
type EvictionCounter struct {
	vec *prometheus.CounterVec
}

func (c *EvictionCounter) WithSourceAndReason(source, reason string) prometheus.Counter {
	return c.vec.WithLabelValues(source, reason)
}

func (c *EvictionCounter) WithSource(source string) prometheus.Counter {
	return c.vec.WithLabelValues(source, "")
}

type InterfaceEventsCounter struct {
	Increase func(typez, ifname string, ifindex int, netns string, mac [6]uint8, retries int)
}

type OpenSSLDataEventsCounter struct {
	vec *prometheus.CounterVec
}

func (c *OpenSSLDataEventsCounter) Increase(sslType string) {
	c.vec.WithLabelValues(sslType).Inc()
}

func newInterfaceEventsCounter(vec *prometheus.CounterVec, lvl Level) *InterfaceEventsCounter {
	switch lvl {
	case LevelTrace:
		return &InterfaceEventsCounter{
			Increase: func(typez, ifname string, ifindex int, netns string, mac [6]uint8, retries int) {
				mMac := model.MacAddr(mac)
				vec.WithLabelValues(typez, ifname, strconv.Itoa(ifindex), netns, mMac.String(), strconv.Itoa(retries)).Inc()
				// since it has unbounded cardinality, set up an expiration timeout in case of delete event
				// expire after 5 minutes
				go func() {
					time.Sleep(5 * time.Minute)
					vec.DeleteLabelValues(typez, ifname, strconv.Itoa(ifindex), netns, mMac.String(), strconv.Itoa(retries))
				}()
			},
		}
	case LevelDebug:
		return &InterfaceEventsCounter{
			Increase: func(typez, _ string, _ int, _ string, _ [6]uint8, retries int) {
				vec.WithLabelValues(typez, "", "", "", "", strconv.Itoa(retries)).Inc()
			},
		}
	case LevelInfo:
		return &InterfaceEventsCounter{
			Increase: func(typez, _ string, _ int, _ string, _ [6]uint8, _ int) {
				vec.WithLabelValues(typez, "", "", "", "", "").Inc()
			},
		}
	default:
		logrus.Panicf("invalid metrics level: %s", lvl)
		return nil
	}
}

func (m *Metrics) CreateTimeSpendInLookupAndDelete() prometheus.Histogram {
	return m.NewHistogram(&lookupAndDeleteMapDurationSeconds, []float64{.001, .01, .1, 1, 10, 100, 1000, 10000})
}

// FlowBufferSizeGauge provides syntactic sugar hidding prom's gauge tailored for flows buffer size, backed by GaugeVec
type FlowBufferSizeGauge struct {
	vec *prometheus.GaugeVec
}

func (g *FlowBufferSizeGauge) WithBufferName(bufferName string) prometheus.Gauge {
	return g.vec.WithLabelValues(bufferName)
}

func (m *Metrics) CreateBatchCounter(exporter string) prometheus.Counter {
	return m.NewCounter(&exportedBatchCounterTotal, exporter)
}

func (m *Metrics) CreateSamplingInterval() prometheus.Gauge {
	return m.NewGauge(&samplingInterval)
}

func (m *Metrics) CreateBPFMapCapacity() prometheus.Gauge {
	return m.NewGauge(&bpfMapCapacity)
}

func (m *Metrics) CreateInterfaceBufferGauge(name string, f func() float64) {
	m.NewGaugeFunc(&ifaceBufferSize, f, name)
}

type ErrorCounter struct {
	vec *prometheus.CounterVec
}

type ErrorSeverity string

const (
	HighSeverity   ErrorSeverity = "high"
	MediumSeverity ErrorSeverity = "medium"
	LowSeverity    ErrorSeverity = "low"
)

func (c *ErrorCounter) WithErrorName(component, errName string, severity ErrorSeverity) prometheus.Counter {
	return c.vec.WithLabelValues(component, errName, string(severity))
}
