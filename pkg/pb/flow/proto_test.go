package pbflow

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	ebpf "github.com/netobserv/netobserv-ebpf-agent/pkg/ebpf/flows"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/model"
)

func TestFlowToPB_PktDropLatestDropCause(t *testing.T) {
	recordWithDrop := func(causeStr string) *model.Record {
		return &model.Record{
			Metrics: model.BpfFlowContent{
				FlowsBpfFlowMetrics: &ebpf.FlowsBpfFlowMetrics{},
				PktDropMetrics: &ebpf.FlowsBpfPktDropMetrics{
					Bytes:           200,
					Packets:         20,
					LatestFlags:     1,
					LatestState:     2,
					LatestDropCause: 41,
				},
			},
			TimeFlowStart:          time.Now(),
			TimeFlowEnd:            time.Now(),
			PktDropLatestDropCause: causeStr,
		}
	}

	t.Run("agent-resolved cause is exported as a string", func(t *testing.T) {
		pb := FlowToPB(recordWithDrop("SKB_DROP_REASON_TCP_OLD_SEQUENCE"))

		assert.Equal(t, "SKB_DROP_REASON_TCP_OLD_SEQUENCE", pb.GetPktDropLatestDropCauseStr())
		// the numeric cause is always exported as well, so that consumers
		// resolving it on their side (e.g. older flowlogs-pipeline) keep working
		assert.Equal(t, uint32(41), pb.GetPktDropLatestDropCause())

		// and both survive the PB -> model round trip on the collector side
		back := PBToFlow(pb)
		assert.Equal(t, "SKB_DROP_REASON_TCP_OLD_SEQUENCE", back.PktDropLatestDropCause)
		assert.Equal(t, uint32(41), back.Metrics.PktDropMetrics.LatestDropCause)
	})

	t.Run("legacy cause is exported as a numeric value only", func(t *testing.T) {
		pb := FlowToPB(recordWithDrop(""))

		assert.Equal(t, uint32(41), pb.GetPktDropLatestDropCause())
		assert.Empty(t, pb.GetPktDropLatestDropCauseStr())

		back := PBToFlow(pb)
		assert.Equal(t, uint32(41), back.Metrics.PktDropMetrics.LatestDropCause)
		assert.Empty(t, back.PktDropLatestDropCause)
	})
}
