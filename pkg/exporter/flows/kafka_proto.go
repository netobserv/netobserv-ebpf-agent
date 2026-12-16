package flows

import (
	"context"
	"time"

	"github.com/netobserv/netobserv-ebpf-agent/pkg/metrics"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/model"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/pb/flow"

	kafkago "github.com/segmentio/kafka-go"
	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/proto"
)

var klog = logrus.WithField("component", "exporter/KafkaProto")

const componentKafka = "kafka"

type kafkaWriter interface {
	WriteMessages(ctx context.Context, msgs ...kafkago.Message) error
}

// KafkaProto exports flows over Kafka, encoded as a protobuf that is understandable by the
// Flowlogs-Pipeline collector
type KafkaProto struct {
	Writer        kafkaWriter
	Metrics       *metrics.Metrics
	Async         bool
	QueueCapacity int
}

func (kp *KafkaProto) ExportFlows(input <-chan []*model.Record) {
	klog.Info("starting Kafka exporter")
	if kp.Async {
		kp.exportFlowsAsync(input)
		return
	}
	for records := range input {
		kp.batchAndSubmit(records)
	}
}

// exportFlowsAsync submits batches to a finite agent-owned queue. The worker
// performs a single WriteMessages call per batch; whether that call blocks
// depends on the kafka-go writer's own Async configuration, while the queue
// bounds how many record batches can pile up in front of the exporter. When the
// queue is full, the upstream exporter channel backpressures and the capacity
// limiter drops new batches instead of letting memory grow unbounded.
func (kp *KafkaProto) exportFlowsAsync(input <-chan []*model.Record) {
	queueCapacity := kp.QueueCapacity
	if queueCapacity < 1 {
		queueCapacity = 1
	}
	queue := make(chan []*model.Record, queueCapacity)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		for records := range queue {
			kp.batchAndSubmit(records)
		}
	}()
	for records := range input {
		queue <- records
	}
	close(queue)
	<-workerDone
}

func getFlowKey(record *model.Record) []byte {
	// We are sorting IP address so flows from on ip to a second IP get the same key whatever the direction is
	for k := range record.ID.SrcIp {
		if record.ID.SrcIp[k] < record.ID.DstIp[k] {
			return append(record.ID.SrcIp[:], record.ID.DstIp[:]...)
		} else if record.ID.SrcIp[k] > record.ID.DstIp[k] {
			return append(record.ID.DstIp[:], record.ID.SrcIp[:]...)
		}
	}
	return append(record.ID.SrcIp[:], record.ID.DstIp[:]...)
}

func (kp *KafkaProto) batchAndSubmit(records []*model.Record) {
	klog.Debugf("sending %d records", len(records))
	conversionStarted := time.Now()
	msgs := make([]kafkago.Message, 0, len(records))
	for _, record := range records {
		pbBytes, err := proto.Marshal(pbflow.FlowToPB(record))
		if err != nil {
			klog.WithError(err).Debug("can't encode protobuf message. Ignoring")
			kp.Metrics.Errors.WithErrorName(componentKafka, "CannotEncodeMessage", metrics.HighSeverity).Inc()
			continue
		}
		kp.Metrics.ProtoConversionBytes.WithLabelValues(componentKafka).Add(float64(len(pbBytes)))
		kp.Metrics.ProtoConversionRecords.WithLabelValues(componentKafka).Inc()
		msgs = append(msgs, kafkago.Message{Value: pbBytes, Key: getFlowKey(record)})
	}
	kp.Metrics.ProtoConversionDuration.WithLabelValues(componentKafka).Observe(time.Since(conversionStarted).Seconds())

	// Single write per batch: kafka-go's writer already batches internally per
	// partition (BatchMessages/BatchSize), avoiding N round-trips per eviction.
	kp.writeMessages(msgs)
	kp.Metrics.EvictionCounter.WithSource(componentKafka).Inc()
	kp.Metrics.EvictedFlowsCounter.WithSource(componentKafka).Add(float64(len(records)))
}

func (kp *KafkaProto) writeMessages(msgs []kafkago.Message) {
	if len(msgs) == 0 {
		return
	}
	if err := kp.Writer.WriteMessages(context.TODO(), msgs...); err != nil {
		klog.WithError(err).Error("can't write flow messages into Kafka")
		kp.Metrics.Errors.WithErrorName(componentKafka, "CannotWriteMessage", metrics.HighSeverity).Inc()
	}
}

type JSONRecord struct {
	*model.Record
	TimeFlowStart   int64
	TimeFlowEnd     int64
	TimeFlowStartMs int64
	TimeFlowEndMs   int64
}
