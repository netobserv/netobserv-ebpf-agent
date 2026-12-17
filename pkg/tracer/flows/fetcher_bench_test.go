//go:build linux && integration

package flows

import (
	"fmt"
	"testing"

	cilium "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	ebpf "github.com/netobserv/netobserv-ebpf-agent/pkg/ebpf/flows"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/metrics"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/tracer"
	"github.com/stretchr/testify/require"
)

// BenchmarkLookupAndDeleteAggregatedFlows includes the kernel walk and the
// userspace result map, which a pre-populated fake fetcher would bypass.
func BenchmarkLookupAndDeleteAggregatedFlows(b *testing.B) {
	require.NoError(b, rlimit.RemoveMemlock())
	spec, err := ebpf.LoadFlowsBpf()
	require.NoError(b, err)
	const capacity = 100000
	ms := spec.Maps[ebpf.FlowsBpfMapAggregatedFlows]
	ms.Pinning = cilium.PinNone
	ms.MaxEntries = capacity
	m, err := cilium.NewMap(ms)
	require.NoError(b, err)
	b.Cleanup(func() { require.NoError(b, m.Close()) })
	f := Fetcher{config: &tracer.FetcherConfig{}, objects: &ebpf.FlowsBpfObjects{}}
	f.config.CacheMaxFlows = capacity
	f.objects.AggregatedFlows = m
	met := metrics.NoOp()
	for _, n := range []int{0, 1000, capacity} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.ReportAllocs()
			var key ebpf.FlowsBpfFlowId
			var value ebpf.FlowsBpfFlowMetrics
			for b.Loop() {
				b.StopTimer()
				for i := 0; i < n; i++ {
					key.SrcPort, key.DstPort = uint16(i), uint16(i>>16)
					if err := m.Put(&key, &value); err != nil {
						b.Fatal(err)
					}
				}
				b.StartTimer()
				got, ok := f.lookupAndDeleteAggregatedFlows(met)
				if !ok || len(got) != n {
					b.Fatalf("got %d flows, want %d (supported=%t)", len(got), n, ok)
				}
			}
		})
	}
}
