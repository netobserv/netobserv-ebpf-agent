package flows

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	ebpf "github.com/netobserv/netobserv-ebpf-agent/pkg/ebpf/flows"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/metrics"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/model"
	pbflow "github.com/netobserv/netobserv-ebpf-agent/pkg/pb/flow"

	kafkago "github.com/segmentio/kafka-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func ByteArrayFromNetIP(netIP net.IP) []uint8 {
	var arr [net.IPv6len]uint8
	copy(arr[:], (netIP)[0:net.IPv6len])
	return arr[:]
}

func TestProtoConversion(t *testing.T) {
	wc := writerCapturer{}
	m := metrics.NoOp()

	kj := KafkaProto{Writer: &wc, Metrics: m}
	input := make(chan []*model.Record, 11)
	record := model.Record{
		TimeFlowStart: time.Now().Add(-5 * time.Second),
		TimeFlowEnd:   time.Now(),
		ID: ebpf.FlowsBpfFlowId{
			SrcIp:             model.IPAddrFromNetIP(net.ParseIP("192.1.2.3")),
			DstIp:             model.IPAddrFromNetIP(net.ParseIP("127.3.2.1")),
			SrcPort:           4321,
			DstPort:           1234,
			IcmpType:          8,
			TransportProtocol: 210,
		},
		Metrics: model.BpfFlowContent{
			FlowsBpfFlowMetrics: &ebpf.FlowsBpfFlowMetrics{
				DirectionFirstSeen: 1,
				EthProtocol:        3,
				SrcMac:             [...]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff},
				DstMac:             [...]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66},
				Bytes:              789,
				Packets:            987,
				Flags:              uint16(1),
			},
		},
		Interfaces: []model.IntfDirUdn{model.NewIntfDirUdn("veth0", 0, nil), model.NewIntfDirUdn("abcde", 1, nil)},
	}

	input <- []*model.Record{&record}
	close(input)
	kj.ExportFlows(input)

	require.Len(t, wc.calls, 1)
	require.Len(t, wc.messages, 1)
	var r pbflow.Record
	require.NoError(t, proto.Unmarshal(wc.messages[0].Value, &r))
	assert.EqualValues(t, 3, r.EthProtocol)
	assert.EqualValues(t, 1, r.Direction)
	assert.Len(t, r.DupList, 2)
	assert.EqualValues(t, 0, r.DupList[0].Direction)
	assert.Equal(t, "veth0", r.DupList[0].Interface)
	assert.EqualValues(t, 1, r.DupList[1].Direction)
	assert.Equal(t, "abcde", r.DupList[1].Interface)
	assert.EqualValues(t, uint64(0xaabbccddeeff), r.DataLink.SrcMac)
	assert.EqualValues(t, uint64(0x112233445566), r.DataLink.DstMac)
	assert.EqualValues(t, uint64(0xC0010203) /* 192.1.2.3 */, r.Network.SrcAddr.GetIpv4())
	assert.EqualValues(t, 0x7F030201 /* 127.3.2.1 */, r.Network.DstAddr.GetIpv4())
	assert.EqualValues(t, 4321, r.Transport.SrcPort)
	assert.EqualValues(t, 1234, r.Transport.DstPort)
	assert.EqualValues(t, 210, r.Transport.Protocol)
	assert.EqualValues(t, 8, r.IcmpType)
	assert.Equal(t, record.TimeFlowStart.UnixMilli(), r.TimeFlowStart.AsTime().UnixMilli())
	assert.Equal(t, record.TimeFlowEnd.UnixMilli(), r.TimeFlowEnd.AsTime().UnixMilli())
	assert.EqualValues(t, 789, r.Bytes)
	assert.EqualValues(t, 987, r.Packets)
	assert.EqualValues(t, uint16(1), r.Flags)
	assert.Equal(t, ByteArrayFromNetIP(net.ParseIP("127.3.2.1")), wc.messages[0].Key[0:16])
	assert.Equal(t, ByteArrayFromNetIP(net.ParseIP("192.1.2.3")), wc.messages[0].Key[16:])
}

// A whole batch must be written in a single WriteMessages call; kafka-go's writer
// batches internally per partition, so splitting it here would only add round-trips.
func TestKafkaProto_SingleWritePerBatch(t *testing.T) {
	writer := &writerCapturer{}
	exporter := KafkaProto{Writer: writer, Metrics: metrics.NoOp()}
	records := make([]*model.Record, 5)
	for i := range records {
		records[i] = &model.Record{Metrics: model.BpfFlowContent{FlowsBpfFlowMetrics: &ebpf.FlowsBpfFlowMetrics{}}}
	}
	exporter.batchAndSubmit(records)
	assert.Equal(t, []int{5}, writer.calls)
	assert.Len(t, writer.messages, 5)
}

// The queue is finite and its worker writes batches in order; once the worker
// is blocked and the queue is full, the feeder must stop accepting batches
// instead of buffering without limit.
func TestKafkaProto_AsyncQueueIsBounded(t *testing.T) {
	writer := &blockingKafkaWriter{started: make(chan struct{}, 8), continueWrite: make(chan struct{})}
	exporter := KafkaProto{
		Writer:        writer,
		Metrics:       metrics.NoOp(),
		Async:         true,
		QueueCapacity: 2,
	}
	// Unbuffered input: the feeder holds at most one batch while enqueueing.
	input := make(chan []*model.Record)
	record := func() *model.Record {
		return &model.Record{Metrics: model.BpfFlowContent{FlowsBpfFlowMetrics: &ebpf.FlowsBpfFlowMetrics{}}}
	}
	done := make(chan struct{})
	go func() {
		exporter.ExportFlows(input)
		close(done)
	}()

	// First batch reaches the worker and blocks inside the write.
	input <- []*model.Record{record()}
	select {
	case <-writer.started:
	case <-time.After(time.Second):
		t.Fatal("Kafka write did not start")
	}
	// Fill the two queue slots.
	input <- []*model.Record{record()}
	input <- []*model.Record{record()}
	// The feeder accepts one more batch and blocks enqueueing it (queue full).
	input <- []*model.Record{record()}

	// The next send must not complete: the feeder is still blocked on the full queue.
	blocked := make(chan struct{})
	go func() {
		input <- []*model.Record{record()}
		close(blocked)
	}()
	select {
	case <-blocked:
		t.Fatal("exporter accepted a batch while the queue was full")
	case <-time.After(200 * time.Millisecond):
		// ok: bounded
	}

	// Release the writer: everything drains and ExportFlows finishes.
	close(writer.continueWrite)
	select {
	case <-blocked:
	case <-time.After(time.Second):
		t.Fatal("blocked send never completed after the writer was released")
	}
	close(input)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Kafka exporter did not drain and stop after input closed")
	}
	assert.Equal(t, 5, writer.writes())
}

type blockingKafkaWriter struct {
	started       chan struct{}
	continueWrite chan struct{}
	mu            sync.Mutex
	writeCount    int
}

func (w *blockingKafkaWriter) WriteMessages(context.Context, ...kafkago.Message) error {
	w.mu.Lock()
	w.writeCount++
	w.mu.Unlock()
	w.started <- struct{}{}
	<-w.continueWrite
	return nil
}

func (w *blockingKafkaWriter) writes() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writeCount
}

func TestIdenticalKeys(t *testing.T) {
	record := model.Record{
		TimeFlowStart: time.Now().Add(-5 * time.Second),
		TimeFlowEnd:   time.Now(),
		ID: ebpf.FlowsBpfFlowId{
			SrcIp:             model.IPAddrFromNetIP(net.ParseIP("192.1.2.3")),
			DstIp:             model.IPAddrFromNetIP(net.ParseIP("127.3.2.1")),
			SrcPort:           4321,
			DstPort:           1234,
			IcmpType:          8,
			TransportProtocol: 210,
		},
		Metrics: model.BpfFlowContent{
			FlowsBpfFlowMetrics: &ebpf.FlowsBpfFlowMetrics{
				DirectionFirstSeen: 1,
				EthProtocol:        3,
				SrcMac:             [...]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff},
				DstMac:             [...]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66},
				Bytes:              789,
				Packets:            987,
				Flags:              uint16(1),
			},
		},
		Interfaces: []model.IntfDirUdn{model.NewIntfDirUdn("veth0", 0, nil), model.NewIntfDirUdn("abcde", 1, nil)},
	}
	key1 := getFlowKey(&record)

	record.ID.SrcIp = model.IPAddrFromNetIP(net.ParseIP("127.3.2.1"))
	record.ID.DstIp = model.IPAddrFromNetIP(net.ParseIP("192.1.2.3"))
	key2 := getFlowKey(&record)

	// Both keys should be identical
	assert.Equal(t, key1, key2)

}

type writerCapturer struct {
	messages []kafkago.Message
	calls    []int
}

func (w *writerCapturer) WriteMessages(_ context.Context, msgs ...kafkago.Message) error {
	w.messages = append(w.messages, msgs...)
	w.calls = append(w.calls, len(msgs))
	return nil
}
