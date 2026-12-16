package flows

import (
	"testing"

	"github.com/cilium/ebpf/btf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildBTFSpec(t *testing.T, types ...btf.Type) *btf.Spec {
	t.Helper()
	b, err := btf.NewBuilder(types, nil)
	require.NoError(t, err)
	spec, err := b.Spec()
	require.NoError(t, err)
	return spec
}

var kernelLikeDropReasons = []btf.EnumValue{
	{Name: "SKB_NOT_DROPPED_YET", Value: 0},
	{Name: "SKB_CONSUMED", Value: 1},
	{Name: "SKB_DROP_REASON_NOT_SPECIFIED", Value: 2},
	{Name: "SKB_DROP_REASON_TCP_CSUM", Value: 5},
	{Name: "SKB_DROP_REASON_NEIGH_CREATEFAIL", Value: 41},
	{Name: "SKB_DROP_REASON_TCP_OLD_SEQUENCE", Value: 90},
}

func TestLoadDropReasonsFromBTF(t *testing.T) {
	spec := buildBTFSpec(t, &btf.Enum{
		Name:   "skb_drop_reason",
		Size:   4,
		Values: kernelLikeDropReasons,
	})

	reasons := loadDropReasons(spec)

	require.Len(t, reasons, len(kernelLikeDropReasons))
	assert.Equal(t, map[uint32]string{
		0:  "SKB_NOT_DROPPED_YET",
		1:  "SKB_CONSUMED",
		2:  "SKB_DROP_REASON_NOT_SPECIFIED",
		5:  "SKB_DROP_REASON_TCP_CSUM",
		41: "SKB_DROP_REASON_NEIGH_CREATEFAIL",
		90: "SKB_DROP_REASON_TCP_OLD_SEQUENCE",
	}, reasons)
}

func TestLoadDropReasonsWithoutEnumInBTF(t *testing.T) {
	// BTF available but skb_drop_reason is not defined (kernel < 5.17):
	// must fall back to the legacy hard-coded reasons.
	spec := buildBTFSpec(t, &btf.Int{Name: "unsigned int", Size: 4, Encoding: btf.Unsigned})

	assert.Nil(t, loadDropReasons(spec))
}

func TestLoadDropReasonsWithoutBTF(t *testing.T) {
	// No kernel BTF available at all: must fall back to the legacy reasons.
	assert.Nil(t, loadDropReasons(nil))
}
