package flow

import (
	"maps"
	"time"

	ebpf "github.com/netobserv/netobserv-ebpf-agent/pkg/ebpf/flows"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/metrics"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/model"

	ovnobserv "github.com/ovn-org/ovn-kubernetes/go-controller/observability-lib/sampledecoder"
	"github.com/sirupsen/logrus"
)

// Accounter accumulates flows metrics in memory and eventually evicts them via an evictor channel.
// The accounting process is usually done at kernel-space. This type reimplements it at userspace
// for the edge case where packets are submitted directly via ring-buffer because the kernel-side
// accounting map is full.
type Accounter struct {
	maxEntries   int
	evictTimeout time.Duration
	entries      map[ebpf.FlowsBpfFlowId]*ebpf.FlowsBpfFlowMetrics
	clock        func() time.Time
	monoClock    func() time.Duration
	metrics      *metrics.Metrics
	s            *ovnobserv.SampleDecoder
	udnEnabled   bool
	dropReasons  map[uint32]string
}

var alog = logrus.WithField("component", "flow/Accounter")

// NewAccounter creates a new Accounter.
// The cache has no limit and it's assumed that eviction is done by the caller.
func NewAccounter(
	maxEntries int, evictTimeout time.Duration,
	clock func() time.Time,
	monoClock func() time.Duration,
	m *metrics.Metrics,
	s *ovnobserv.SampleDecoder,
	udnEnabled bool,
	dropReasons map[uint32]string,
) *Accounter {
	acc := Accounter{
		maxEntries:   maxEntries,
		evictTimeout: evictTimeout,
		entries:      map[ebpf.FlowsBpfFlowId]*ebpf.FlowsBpfFlowMetrics{},
		clock:        clock,
		monoClock:    monoClock,
		metrics:      m,
		s:            s,
		udnEnabled:   udnEnabled,
		dropReasons:  dropReasons,
	}
	return &acc
}

// Account runs in a new goroutine. It reads all the records from the input channel
// and accumulate their metrics internally. Once the metrics have reached their max size
// or the eviction times out, it evicts all the accumulated flows by the returned channel.
func (c *Accounter) Account(in <-chan *model.RawRecord, out chan<- []*model.Record) {
	evictTick := time.NewTicker(c.evictTimeout)
	defer evictTick.Stop()
	for {
		select {
		case <-evictTick.C:
			if len(c.entries) == 0 {
				break
			}
			evictingEntries := c.entries
			c.entries = map[ebpf.FlowsBpfFlowId]*ebpf.FlowsBpfFlowMetrics{}
			logrus.WithField("flows", len(evictingEntries)).
				Debug("evicting flows from userspace accounter on timeout")
			c.evict(evictingEntries, out, "timeout")
		case record, ok := <-in:
			if !ok {
				alog.Debug("input channel closed. Evicting entries")
				// if the records channel is closed, we evict the entries in the
				// same goroutine to wait for all the entries to be sent before
				// closing the channel
				c.evict(c.entries, out, "closing")
				alog.Debug("exiting account routine")
				return
			}
			if stored, ok := c.entries[record.Id]; ok {
				model.AccumulateBase(stored, &record.Metrics)
			} else {
				if len(c.entries) >= c.maxEntries {
					evictingEntries := c.entries
					c.entries = map[ebpf.FlowsBpfFlowId]*ebpf.FlowsBpfFlowMetrics{}
					logrus.WithField("flows", len(evictingEntries)).
						Debug("evicting flows from userspace accounter after reaching cache max length")
					c.evict(evictingEntries, out, "full")
					// Since we will evict flows because we reached to cacheMaxFlows then reset
					// evictTimer to avoid unnecessary another eviction when timer expires.
					evictTick.Reset(c.evictTimeout)
				}
				c.entries[record.Id] = &record.Metrics
			}
		}
		c.metrics.FlowBufferSizeGauge.WithBufferName("accounter-entries").Set(float64(len(c.entries)))
	}
}

func (c *Accounter) evict(entries map[ebpf.FlowsBpfFlowId]*ebpf.FlowsBpfFlowMetrics, evictor chan<- []*model.Record, reason string) {
	now := c.clock()
	monotonicNow := uint64(c.monoClock())
	// Records are forwarded and released as a batch, so allocate their values and
	// common first-interface storage as contiguous blocks.
	recordsBacking := make([]model.Record, len(entries))
	interfacesBacking := make([]model.IntfDirUdn, len(entries))
	records := make([]*model.Record, 0, len(entries))
	udnCache := make(map[string]string)
	if c.s != nil && c.udnEnabled {
		udnsMap, err := c.s.GetInterfaceUDNs()
		if err != nil {
			alog.Errorf("failed to get udns to interfaces map : %v", err)
		} else {
			maps.Copy(udnCache, udnsMap)
			alog.Tracef("GetInterfaceUDNS map: %v", udnCache)
		}
	}
	i := 0
	for key, metrics := range entries {
		flowContent := model.NewBpfFlowContent(*metrics)
		recordsBacking[i].Interfaces = interfacesBacking[i : i : i+1]
		model.NewRecordInto(&recordsBacking[i], key, &flowContent, now, monotonicNow, c.s, udnCache, c.dropReasons)
		records = append(records, &recordsBacking[i])
		i++
	}
	c.metrics.EvictionCounter.WithSourceAndReason("accounter", reason).Inc()
	c.metrics.EvictedFlowsCounter.WithSourceAndReason("accounter", reason).Add(float64(len(records)))
	alog.WithField("numEntries", len(records)).Debug("records evicted from userspace accounter")
	evictor <- records
}
