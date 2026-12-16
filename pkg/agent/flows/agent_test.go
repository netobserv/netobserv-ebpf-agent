//go:build !race

// (This test isn't thread-safe due to reading agent.status)

package flows

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/gavv/monotime"
	test2 "github.com/mariomac/guara/pkg/test"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/agent/common"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/config"
	ebpf "github.com/netobserv/netobserv-ebpf-agent/pkg/ebpf/flows"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/ifaces"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/metrics"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/model"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/test"
	"github.com/netobserv/netobserv-ebpf-agent/pkg/tracer/flows"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var agentIP = "192.168.1.13"

const timeout = 2 * time.Second

func TestNew_InvalidConfigs(t *testing.T) {
	for _, tc := range []struct {
		d string
		c config.Agent
	}{{
		d: "invalid export type",
		c: config.Agent{Common: config.Common{Export: "foo"}},
	}, {
		d: "GRPC: missing host",
		c: config.Agent{Common: config.Common{Export: "grpc", TargetPort: 3333}},
	}, {
		d: "GRPC: missing port",
		c: config.Agent{Common: config.Common{Export: "grpc", TargetHost: "flp"}},
	}, {
		d: "Kafka: missing brokers",
		c: config.Agent{Common: config.Common{Export: "kafka"}},
	}} {
		t.Run(tc.d, func(t *testing.T) {
			_, err := New(&tc.c)
			assert.Error(t, err)
		})
	}
}

func TestNewi_ParseFlowFilterRules(t *testing.T) {
	tests := []struct {
		name            string
		flowFilterRules string
		expectError     bool
		errorContains   string
		expectedCount   int
	}{
		{
			name:            "valid JSON configuration",
			flowFilterRules: `[{"action":"Accept","direction":"Ingress","protocol":"TCP","destination_port":80}]`,
			expectError:     false,
			expectedCount:   1,
		},
		{
			name:            "valid JSON with multiple rules",
			flowFilterRules: `[{"action":"Accept","direction":"Ingress","protocol":"TCP","destination_port":80},{"action":"Reject","direction":"Egress","protocol":"UDP","source_port":53}]`,
			expectError:     false,
			expectedCount:   2,
		},
		{
			name:            "empty JSON array",
			flowFilterRules: `[]`,
			expectError:     false,
			expectedCount:   0,
		},
		{
			name:            "empty string - no rules configured",
			flowFilterRules: "",
			expectError:     false,
			expectedCount:   0,
		},
		{
			name:            "invalid JSON - malformed",
			flowFilterRules: `[{"action":"Accept","direction":"Ingress"`,
			expectError:     true,
			errorContains:   "unexpected end of JSON input",
		},
		{
			name:            "invalid JSON - not an array",
			flowFilterRules: `{"action":"Accept","direction":"Ingress"}`,
			expectError:     true,
			errorContains:   "cannot unmarshal object into Go value of type",
		},
		{
			name:            "invalid JSON - completely malformed",
			flowFilterRules: `{invalid json}`,
			expectError:     true,
			errorContains:   "invalid character",
		},
		{
			name:            "valid JSON with complex filter",
			flowFilterRules: `[{"action":"Accept","direction":"Ingress","protocol":"TCP","destination_port":80,"peer_ip":"192.168.1.1","tcp_flags":"SYN","drops":true,"sample":100}]`,
			expectError:     false,
			expectedCount:   1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filterRules, err := common.ParseFlowFilterRules(tt.flowFilterRules)

			if tt.expectError {
				assert.Error(t, err, "Expected error for invalid JSON configuration")
				if tt.errorContains != "" {
					assert.Contains(t, err.Error(), tt.errorContains, "Error should contain expected text")
				}
				assert.Nil(t, filterRules, "Expected nil filter rules on error")
			} else {
				assert.NoError(t, err, "Expected no error for valid JSON configuration")
				assert.Len(t, filterRules, tt.expectedCount, "Expected correct number of filter rules")
			}
		})
	}
}

var (
	key1 = ebpf.FlowsBpfFlowId{
		SrcPort: 123,
		DstPort: 456,
	}
	key2 = ebpf.FlowsBpfFlowId{
		SrcPort: 333,
		DstPort: 532,
	}
)

func TestNew_Decoration(t *testing.T) {
	now := uint64(monotime.Now())
	metrics1 := model.BpfFlowContent{
		FlowsBpfFlowMetrics: &ebpf.FlowsBpfFlowMetrics{Packets: 3, Bytes: 44, StartMonoTimeTs: now + 1000, EndMonoTimeTs: now + 1_000_000_000,
			IfIndexFirstSeen:   1,
			DirectionFirstSeen: 1,
			NbObservedIntf:     1,
			ObservedIntf:       [model.MaxObservedInterfaces]uint32{3},
			ObservedDirection:  [model.MaxObservedInterfaces]uint8{0},
		},
	}
	metrics2 := model.BpfFlowContent{
		FlowsBpfFlowMetrics: &ebpf.FlowsBpfFlowMetrics{Packets: 7, Bytes: 33, StartMonoTimeTs: now, EndMonoTimeTs: now + 2_000_000_000,
			IfIndexFirstSeen:   4,
			DirectionFirstSeen: 0,
			NbObservedIntf:     2,
			ObservedIntf:       [model.MaxObservedInterfaces]uint32{1, 99},
			ObservedDirection:  [model.MaxObservedInterfaces]uint8{1, 1},
		},
	}
	flows := map[ebpf.FlowsBpfFlowId]model.BpfFlowContent{
		key1: metrics1,
		key2: metrics2,
	}

	exported := testAgent(t, flows)
	assert.Len(t, exported, 2)

	// Tests that the decoration stage has been properly executed. It should
	// add the interface name and the agent IP
	for _, f := range exported {
		assert.Equal(t, agentIP, f.AgentIP.String())
		switch f.ID {
		case key1:
			assert.Len(t, f.Interfaces, 2)
			assert.Equal(t, "eth0", f.Interfaces[0].Interface)
			assert.Equal(t, "foo", f.Interfaces[1].Interface)
		case key2:
			assert.Len(t, f.Interfaces, 3)
			assert.Equal(t, "bar", f.Interfaces[0].Interface)
			assert.Equal(t, "eth0", f.Interfaces[1].Interface)
			assert.Equal(t, "unknown", f.Interfaces[2].Interface)
		default:
			assert.Failf(t, "unexpected key", "key: %v", f.ID)
		}
	}
}

func testAgent(t *testing.T, fl map[ebpf.FlowsBpfFlowId]model.BpfFlowContent) []*model.Record {
	ebpfTracer := test.NewTracerFake()
	export := test.NewExporterFake()
	agent, err := newAgent(
		&flows.FetcherConfig{
			Agent: config.Agent{
				Common: config.Common{
					CacheActiveTimeout: 10 * time.Millisecond,
					CacheMaxFlows:      100,
				},
			},
		},
		metrics.NoOp(),
		ebpfTracer, export.Export,
		net.ParseIP(agentIP), nil, nil)
	require.NoError(t, err)

	agent.informer = test.SliceInformerFake{
		ifaces.NewInterface(1, "eth0", [6]uint8{}, 0, "", 0),
		ifaces.NewInterface(3, "foo", [6]uint8{}, 0, "", 0),
		ifaces.NewInterface(4, "bar", [6]uint8{}, 0, "", 0),
	}

	go func() {
		require.NoError(t, agent.Run(context.Background()))
	}()
	test2.Eventually(t, timeout, func(t require.TestingT) {
		require.Equal(t, common.StatusStarted, agent.status)
	})

	ebpfTracer.AppendLookupResults(fl)
	return export.Get(t, timeout)
}
