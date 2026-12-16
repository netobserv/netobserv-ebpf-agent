package model

import (
	"bytes"
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"github.com/gavv/monotime"
	ovnmodel "github.com/ovn-org/ovn-kubernetes/go-controller/observability-lib/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ebpf "github.com/netobserv/netobserv-ebpf-agent/pkg/ebpf/flows"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/utils/networkevents"
)

func TestRecordBinaryEncoding(t *testing.T) {
	// Makes sure that we read the C *not packed* flow structure according
	// to the order defined in bpf/flow.h
	fr, err := ReadFrom(bytes.NewReader([]byte{
		// ID
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x06, 0x07, 0x08, 0x09, // network: u8[16] src_ip
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x0a, 0x0b, 0x0c, 0x0d, // network: u8[16] dst_ip
		0x0e, 0x0f, // transport: u16 src_port
		0x10, 0x11, // transport: u16 dst_port
		0x12, // transport: u8 transport_protocol
		0x00, // icmp: u8 icmp_type
		0x00, // icmp: u8 icmp_code
		0x00, // 1 byte padding
		// Metrics
		0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, // u64 flow_start_time
		0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, // u64 flow_end_time
		0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, // u64 bytes
		0x06, 0x07, 0x08, 0x09, // u32 packets
		0x01, 0x02, // u16 eth_protocol
		0x13, 0x14, // flags
		0x04, 0x05, 0x06, 0x07, 0x08, 0x09, // data_link: u8[6] src_mac
		0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, // data_link: u8[6] dst_mac
		0x13, 0x14, 0x15, 0x16, // u32 if_index_first_seen
		0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // u64 netns_cookie_first_seen
		// observed_netns_cookie[6]
		0xaa, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xbb, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, // u32 lock
		0x02, 0x00, 0x00, 0x00, // u32 sampling
		0x03,                               // u8 direction_first_seen
		0x33,                               // u8 errno
		0x60,                               // u8 dscp
		0x02,                               // u8 nb_observed_intf
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, // observed_direction[6]
		0x00, 0x00, // 2 bytes padding
		// observed_intf[6]
		0x07, 0x00, 0x00, 0x00,
		0x08, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x03, 0x03, // u16 ssl_version
		0x00, 0x00, // u16 tls_cipher_suite
		0x00, 0x00, // u16 tls_key_share
		0x21,                   // u8 tls_types
		0x00,                   // u8 misc_flags
		0x00, 0x00, 0x00, 0x00, // 4 bytes padding
	}))
	require.NoError(t, err)

	assert.Equal(t, RawRecord{
		Id: ebpf.FlowsBpfFlowId{
			SrcIp:             IPAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x06, 0x07, 0x08, 0x09},
			DstIp:             IPAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x0a, 0x0b, 0x0c, 0x0d},
			SrcPort:           0x0f0e,
			DstPort:           0x1110,
			TransportProtocol: 0x12,
			IcmpType:          0x00,
			IcmpCode:          0x00,
		},
		Metrics: ebpf.FlowsBpfFlowMetrics{
			DirectionFirstSeen:   0x03,
			IfIndexFirstSeen:     0x16151413,
			NetnsCookieFirstSeen: 0x1122334455667788,
			ObservedNetnsCookie:  [MaxObservedInterfaces]uint64{0xaa, 0xbb},
			EthProtocol:          0x0201,
			SrcMac:               MacAddr{0x04, 0x05, 0x06, 0x07, 0x08, 0x09},
			DstMac:               MacAddr{0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f},
			Packets:              0x09080706,
			Bytes:                0x1a19181716151413,
			StartMonoTimeTs:      0x1a19181716151413,
			EndMonoTimeTs:        0x1a19181716151413,
			Flags:                0x1413,
			Errno:                0x33,
			Dscp:                 0x60,
			Sampling:             0x02,
			NbObservedIntf:       2,
			ObservedIntf:         [MaxObservedInterfaces]uint32{7, 8},
			ObservedDirection:    [MaxObservedInterfaces]uint8{1, 0},
			SslVersion:           0x0303,
			TlsTypes:             0x21,
		},
	}, *fr)
	// assert that IP addresses are interpreted as IPv4 addresses
	assert.Equal(t, "6.7.8.9", IP(fr.Id.SrcIp).String())
	assert.Equal(t, "10.11.12.13", IP(fr.Id.DstIp).String())
	mac := MacAddr(fr.Metrics.SrcMac)
	assert.Equal(t, "04:05:06:07:08:09", mac.String())
}

type FakeSampleDecoder struct{}

func (d *FakeSampleDecoder) DecodeCookie8Bytes(cookie [8]byte) (ovnmodel.NetworkEvent, error) {
	if cookie[0] == 1 {
		return &ovnmodel.ACLEvent{
			Action:    "allow",
			Actor:     "NetworkPolicy",
			Name:      "policy-1",
			Namespace: "ns-1",
			Direction: "Ingress",
		}, nil
	}
	return &ovnmodel.ACLEvent{
		Action:    "drop",
		Actor:     "NetworkPolicy",
		Name:      "policy-1",
		Namespace: "ns-1",
		Direction: "Ingress",
	}, nil
}

func TestNewRecord_PktDropLatestDropCause(t *testing.T) {
	dropReasons := map[uint32]string{
		2:  "SKB_DROP_REASON_NOT_SPECIFIED",
		5:  "SKB_DROP_REASON_TCP_CSUM",
		41: "SKB_DROP_REASON_NEIGH_CREATEFAIL",
	}
	recordWithCause := func(cause uint32) *BpfFlowContent {
		return &BpfFlowContent{
			FlowsBpfFlowMetrics: &ebpf.FlowsBpfFlowMetrics{},
			PktDropMetrics: &ebpf.FlowsBpfPktDropMetrics{
				Bytes:           100,
				Packets:         10,
				LatestDropCause: cause,
			},
		}
	}

	t.Run("resolves the drop cause from the BTF reasons", func(t *testing.T) {
		r := NewRecord(ebpf.FlowsBpfFlowId{}, recordWithCause(5),
			time.Now(), uint64(monotime.Now()), nil, map[string]string{}, dropReasons)

		assert.Equal(t, "SKB_DROP_REASON_TCP_CSUM", r.PktDropLatestDropCause)
	})

	t.Run("unknown cause is left empty for legacy resolution", func(t *testing.T) {
		// e.g. a cause that is not in the node's skb_drop_reason enum
		r := NewRecord(ebpf.FlowsBpfFlowId{}, recordWithCause(9999),
			time.Now(), uint64(monotime.Now()), nil, map[string]string{}, dropReasons)

		assert.Empty(t, r.PktDropLatestDropCause)
	})

	t.Run("no drop reasons falls back to legacy behavior", func(t *testing.T) {
		r := NewRecord(ebpf.FlowsBpfFlowId{}, recordWithCause(5),
			time.Now(), uint64(monotime.Now()), nil, map[string]string{}, nil)

		assert.Empty(t, r.PktDropLatestDropCause)
	})

	t.Run("network events drop override is left for legacy resolution", func(t *testing.T) {
		// The OVN network event overrides the kernel drop cause with a code
		// that is not part of the node's skb_drop_reason enum.
		r := NewRecord(ebpf.FlowsBpfFlowId{}, &BpfFlowContent{
			FlowsBpfFlowMetrics: &ebpf.FlowsBpfFlowMetrics{},
			PktDropMetrics: &ebpf.FlowsBpfPktDropMetrics{
				LatestDropCause: 5,
			},
			NetworkEventsMetrics: &ebpf.FlowsBpfNetworkEventsMetrics{
				NetworkEvents:    [4][8]uint8{{2}, {1}},
				Bytes:            [4]uint16{20, 25},
				Packets:          [4]uint16{1, 2},
				NetworkEventsIdx: 2,
			},
		}, time.Now(), uint64(monotime.Now()), &FakeSampleDecoder{}, map[string]string{}, dropReasons)

		// merged cause is the OVN code, not resolvable from BTF
		assert.Equal(t, uint32(0x1000004), r.Metrics.PktDropMetrics.LatestDropCause)
		// so the BTF-resolved string is left empty, letting consumers fall
		// back to their legacy "NetworkEvent_*" resolution
		assert.Empty(t, r.PktDropLatestDropCause)
	})
}

func TestNewRecord_MergeNetworkEventsInEmptyDrops(t *testing.T) {
	r := NewRecord(ebpf.FlowsBpfFlowId{}, &BpfFlowContent{
		FlowsBpfFlowMetrics: &ebpf.FlowsBpfFlowMetrics{},
		NetworkEventsMetrics: &ebpf.FlowsBpfNetworkEventsMetrics{
			NetworkEvents:    [4][8]uint8{{1}, {2}},
			Bytes:            [4]uint16{20, 25},
			Packets:          [4]uint16{1, 2},
			NetworkEventsIdx: 2,
		},
	}, time.Now(), uint64(monotime.Now()), &FakeSampleDecoder{}, map[string]string{}, nil)

	assert.Equal(t, []map[string]string{
		{"Action": "allow", "Direction": "Ingress", "Feature": "acl", "Name": "policy-1", "Namespace": "ns-1", "Type": "NetworkPolicy"},
		{"Action": "drop", "Direction": "Ingress", "Feature": "acl", "Name": "policy-1", "Namespace": "ns-1", "Type": "NetworkPolicy"},
	}, r.NetworkMonitorEventsMD)
	assert.Equal(t, &ebpf.FlowsBpfPktDropMetrics{
		Bytes:           25,
		Packets:         2,
		LatestDropCause: 0x1000004,
	}, r.Metrics.PktDropMetrics)
	assert.Equal(t, "NetworkPolicy", networkevents.DropReasonCodeToString(r.Metrics.PktDropMetrics.LatestDropCause))
}

func TestNewRecord_MergeNetworkEventsInExistingDrops(t *testing.T) {
	r := NewRecord(ebpf.FlowsBpfFlowId{}, &BpfFlowContent{
		FlowsBpfFlowMetrics: &ebpf.FlowsBpfFlowMetrics{},
		PktDropMetrics: &ebpf.FlowsBpfPktDropMetrics{
			Bytes:           100,
			Packets:         10,
			LatestDropCause: 5,
			LatestFlags:     6,
			LatestState:     7,
		},
		NetworkEventsMetrics: &ebpf.FlowsBpfNetworkEventsMetrics{
			NetworkEvents:    [4][8]uint8{{2}, {1}},
			Bytes:            [4]uint16{20, 25},
			Packets:          [4]uint16{1, 2},
			NetworkEventsIdx: 2,
		},
	}, time.Now(), uint64(monotime.Now()), &FakeSampleDecoder{}, map[string]string{}, nil)

	assert.Equal(t, []map[string]string{
		{"Action": "drop", "Direction": "Ingress", "Feature": "acl", "Name": "policy-1", "Namespace": "ns-1", "Type": "NetworkPolicy"},
		{"Action": "allow", "Direction": "Ingress", "Feature": "acl", "Name": "policy-1", "Namespace": "ns-1", "Type": "NetworkPolicy"},
	}, r.NetworkMonitorEventsMD)
	assert.Equal(t, &ebpf.FlowsBpfPktDropMetrics{
		Bytes:           120,
		Packets:         11,
		LatestDropCause: 0x1000004,
		LatestFlags:     6,
		LatestState:     7,
	}, r.Metrics.PktDropMetrics)
	assert.Equal(t, "NetworkPolicy", networkevents.DropReasonCodeToString(r.Metrics.PktDropMetrics.LatestDropCause))
}

func TestParallelNewRecord(t *testing.T) {
	wg := sync.WaitGroup{}
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := NewRecord(ebpf.FlowsBpfFlowId{}, &BpfFlowContent{FlowsBpfFlowMetrics: &ebpf.FlowsBpfFlowMetrics{}}, time.Now(), uint64(monotime.Now()), nil, map[string]string{}, nil)
			assert.NotNil(t, r)
		}()
	}
	wg.Wait()
}

func TestNewRecordIntoReusesInterfaceCapacity(t *testing.T) {
	interfaceBacking := make([]IntfDirUdn, 2)
	records := make([]Record, 2)

	// Build the second record first so an extra interface added to the first
	// record would expose overlap between their backing slices.
	records[1].Interfaces = interfaceBacking[1:1:2]
	NewRecordInto(&records[1], ebpf.FlowsBpfFlowId{}, &BpfFlowContent{
		FlowsBpfFlowMetrics: &ebpf.FlowsBpfFlowMetrics{IfIndexFirstSeen: 20},
	}, time.Time{}, 0, nil, nil, nil)
	secondInterface := records[1].Interfaces[0]
	require.True(t, &records[1].Interfaces[0] == &interfaceBacking[1])

	records[0].Interfaces = interfaceBacking[0:0:1]
	NewRecordInto(&records[0], ebpf.FlowsBpfFlowId{}, &BpfFlowContent{
		FlowsBpfFlowMetrics: &ebpf.FlowsBpfFlowMetrics{
			IfIndexFirstSeen: 10,
			NbObservedIntf:   1,
			ObservedIntf:     [MaxObservedInterfaces]uint32{11},
		},
	}, time.Time{}, 0, nil, nil, nil)

	assert.Len(t, records[0].Interfaces, 2)
	assert.Equal(t, secondInterface, records[1].Interfaces[0])
	require.True(t, &records[1].Interfaces[0] == &interfaceBacking[1])
}

func TestDNSMetricsBinaryEncoding(t *testing.T) {
	// Makes sure that we read the C *not packed* additional metrics structure according
	// to the order defined in bpf/flow.h
	b := []byte{
		0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // u64 flow_start_time
		0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // u64 flow_end_time
		// dns_record structure
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, // latency
		01, 00, // id
		0x80, 00, // flags
		0x03, 0x00, // u16 eth_protocol
		0x00, // errno
		// name (32 bytes)
		't', 'e', 's', 't', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm',
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, // padding
	}
	var met ebpf.FlowsBpfDnsMetrics
	err := binary.Read(bytes.NewReader(b), binary.LittleEndian, &met)
	require.NoError(t, err)

	assert.Equal(t, ebpf.FlowsBpfDnsMetrics{
		StartMonoTimeTs: 0x10,
		EndMonoTimeTs:   0xFF,
		EthProtocol:     3,
		Id:              0x0001,
		Flags:           0x0080,
		Latency:         0x1817161514131211,
		Errno:           0,
		Name:            [32]int8{'t', 'e', 's', 't', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'},
	}, met)
}

func TestPktDropsMetricsBinaryEncoding(t *testing.T) {
	// Makes sure that we read the C *not packed* additional metrics structure according
	// to the order defined in bpf/flow.h
	b := []byte{
		0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // u64 flow_start_time
		0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // u64 flow_end_time
		// pkt_drops structure
		0x14, 0x15, // u16 bytes
		0x12, 0x13, // u16 packets
		0x11, 0, 0, 0, // cause
		0x1c, 0x1d, // flags
		0x03, 0x00, // u16 eth_protocol
		0x1e,             // state
		0x00, 0x00, 0x00, // padding
	}
	var met ebpf.FlowsBpfPktDropMetrics
	err := binary.Read(bytes.NewReader(b), binary.LittleEndian, &met)
	require.NoError(t, err)

	assert.Equal(t, ebpf.FlowsBpfPktDropMetrics{
		StartMonoTimeTs: 0x10,
		EndMonoTimeTs:   0xFF,
		EthProtocol:     3,
		Packets:         0x1312,
		Bytes:           0x1514,
		LatestFlags:     0x1d1c,
		LatestState:     0x1e,
		LatestDropCause: 0x11,
	}, met)
}

func TestNetworkEventsMetricsBinaryEncoding(t *testing.T) {
	// Makes sure that we read the C *not packed* additional metrics structure according
	// to the order defined in bpf/flow.h
	b := []byte{
		0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // u64 flow_start_time
		0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // u64 flow_end_time
		// u8 network_events[4][8]
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // u16 bytes[4]
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // u16 packets[4]
		0x03, 0x00, // u16 eth_protocol
		0x01,                         // u8 network_events_idx
		0x00, 0x00, 0x00, 0x00, 0x00, // padding
	}
	var met ebpf.FlowsBpfNetworkEventsMetrics
	err := binary.Read(bytes.NewReader(b), binary.LittleEndian, &met)
	require.NoError(t, err)

	assert.Equal(t, ebpf.FlowsBpfNetworkEventsMetrics{
		StartMonoTimeTs:  0x10,
		EndMonoTimeTs:    0xFF,
		EthProtocol:      3,
		NetworkEventsIdx: 1,
		NetworkEvents: [4][8]uint8{
			{
				0x0,
			},
		},
		Bytes:   [4]uint16{},
		Packets: [4]uint16{},
	}, met)
}

func TestXlatMetricsBinaryEncoding(t *testing.T) {
	// Makes sure that we read the C *not packed* additional metrics structure according
	// to the order defined in bpf/flow.h
	b := []byte{
		0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // u64 flow_start_time
		0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // u64 flow_end_time
		// translated flow
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00,
		0x00, 0x00,
		0x02, 0x00,
		0x03, 0x00, // u16 eth_protocol
	}
	var met ebpf.FlowsBpfXlatMetrics
	err := binary.Read(bytes.NewReader(b), binary.LittleEndian, &met)
	require.NoError(t, err)

	assert.Equal(t, ebpf.FlowsBpfXlatMetrics{
		StartMonoTimeTs: 0x10,
		EndMonoTimeTs:   0xFF,
		EthProtocol:     3,
		Saddr:           IPAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		Daddr:           IPAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		Sport:           0,
		Dport:           0,
		ZoneId:          2,
	}, met)
}

func TestAdditionalMetricsBinaryEncoding(t *testing.T) {
	// Makes sure that we read the C *not packed* additional metrics structure according
	// to the order defined in bpf/flow.h
	b := []byte{
		0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // u64 flow_start_time
		0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // u64 flow_end_time
		0xad, 0xde, 0xef, 0xbe, 0xef, 0xbe, 0xad, 0xde, // u64 flow_rtt
		0x01, 0x00, 0x00, 0x00, // int32 ipsec_encrypted_ret
		0x03, 0x00, // u16 eth_protocol
		0x01, // bool ipsec_encrypted
		0x00, // padding
	}
	var met ebpf.FlowsBpfAdditionalMetrics
	err := binary.Read(bytes.NewReader(b), binary.LittleEndian, &met)
	require.NoError(t, err)

	assert.Equal(t, ebpf.FlowsBpfAdditionalMetrics{
		StartMonoTimeTs:   0x10,
		EndMonoTimeTs:     0xFF,
		EthProtocol:       3,
		FlowRtt:           0xdeadbeefbeefdead,
		IpsecEncrypted:    true,
		IpsecEncryptedRet: 1,
	}, met)
}
