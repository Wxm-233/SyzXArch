// Package xarch implements the SyzXArch single-manager, multi-architecture
// synchronous fuzzing engine (e.g., linux/amd64 + linux/arm64 + linux/riscv64).
//
// A single `syz-manager` process owns multiple heterogeneous ArchPools (each
// with its own vm.Pool, execbackend.Server, and arch-specific syz-executor),
// broadcasts the exact same serialized program to all architectures in parallel,
// and evaluates results using a 3-tier differential oracle.
package xarch

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/google/syzkaller/pkg/direct"
	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/prog"
)

// KCOV observation phase and flag constants (matching apply_kcov_patch.py).
const (
	ObsPhasePreArch  uint16 = 0
	ObsPhaseArchIn   uint16 = 1
	ObsPhaseArchOut  uint16 = 2
	ObsPhasePostArch uint16 = 3

	ObsFlagIsNull    uint16 = 1 << 0
	ObsFlagIsZero    uint16 = 1 << 1
	ObsFlagIsAligned uint16 = 1 << 2
	ObsFlagTruncated uint16 = 1 << 3
)

// VerdictTier classifies cross-arch differential outcomes (aligned with 11.26 design):
//   - Tier 1 (HardCrash):   Single-arch / subset crash, panic, KASAN, or hang -> direct bug report.
//   - Tier 2 (ObsMismatch): Stable boundary resource property violation -> semantic mismatch report + boost.
//   - Tier 3 (SoftBoost):   Errno / flags / post-hit divergence without crash -> boost mutation weight only.
type VerdictTier int

const (
	VerdictNone VerdictTier = iota
	VerdictSoftBoost
	VerdictObsMismatch
	VerdictHardCrash
)

func (v VerdictTier) String() string {
	switch v {
	case VerdictHardCrash:
		return "TIER1_HARD_CRASH"
	case VerdictObsMismatch:
		return "TIER2_OBS_MISMATCH"
	case VerdictSoftBoost:
		return "TIER3_SOFT_BOOST"
	default:
		return "NONE"
	}
}

// CallOutcome captures the per-call execution facts for one architecture.
type CallOutcome struct {
	CallName  string
	Errno     int32
	RetVal    uint64
	Flags     flatrpc.CallFlag
	MinDist   uint32
	HitCounts map[uint32]uint32
	ObsEvents []direct.ObsEvent
	SignalLen int
}

// ArchResult is the normalized execution outcome returned by one ArchExecutor.
type ArchResult struct {
	Arch        string
	Status      queue.Status
	Err         string
	CrashTitle  string
	Crashed     bool
	Hanged      bool
	DeserFailed bool
	Calls       []CallOutcome
	MinDist     uint32
	TargetHits  uint32 // hit count for the active hitIndex
	AllHits     map[uint32]uint32
	ObsEvents   []direct.ObsEvent
	ElapsedNS   uint64
}

// ArchExecutor abstracts one architecture's VM/executor pool so the Coordinator
// can run both against real QEMU execbackends and deterministic mock pools in tests.
type ArchExecutor interface {
	Name() string
	Target() *prog.Target
	EnabledCallNames() map[string]bool
	Execute(ctx context.Context, progBytes []byte) *ArchResult
}

// ObsPropertySummary distills raw ObsEvents for a given (ObsID) into an
// architecture-independent property vector to suppress legitimate arch diffs
// (e.g., raw kernel addresses, page sizes, or struct padding).
type ObsPropertySummary struct {
	ObsID          uint32 `json:"obs_id"`
	SawPre         bool   `json:"saw_pre"`
	SawPost        bool   `json:"saw_post"`
	PreIsNull      bool   `json:"pre_is_null"`
	PostIsNull     bool   `json:"post_is_null"`
	PreIsZero      bool   `json:"pre_is_zero"`
	PostIsZero     bool   `json:"post_is_zero"`
	PreIsAligned   bool   `json:"pre_is_aligned"`
	PostIsAligned  bool   `json:"post_is_aligned"`
	Truncated      bool   `json:"truncated"`
	ChangedAcross  bool   `json:"changed_across"` // true if val/flags changed between PRE and POST
	PreVal         uint64 `json:"pre_val"`
	PostVal        uint64 `json:"post_val"`
	PostAux        uint64 `json:"post_aux"`
}

// PropertySignature returns the architecture-invariant boolean property tuple
// compared across architectures (deliberately excludes raw pointer/hash values).
type PropertySignature struct {
	ObsID         uint32
	SawPre        bool
	SawPost       bool
	PreIsNull     bool
	PostIsNull    bool
	PreIsZero     bool
	PostIsZero    bool
	PreIsAligned  bool
	PostIsAligned bool
	Truncated     bool
	ChangedAcross bool
}

func (s ObsPropertySummary) Signature() PropertySignature {
	return PropertySignature{
		ObsID:         s.ObsID,
		SawPre:        s.SawPre,
		SawPost:       s.SawPost,
		PreIsNull:     s.PreIsNull,
		PostIsNull:    s.PostIsNull,
		PreIsZero:     s.PreIsZero,
		PostIsZero:    s.PostIsZero,
		PreIsAligned:  s.PreIsAligned,
		PostIsAligned: s.PostIsAligned,
		Truncated:     s.Truncated,
		ChangedAcross: s.ChangedAcross,
	}
}

// AttributionInfo classifies root-cause side/layer for a confirmed discrepancy.
type AttributionInfo struct {
	Category       string   `json:"category"`
	Side           string   `json:"side"`       // "producer", "consumer", "global", "unknown"
	LayerHint      string   `json:"layer_hint"` // "arch_layer", "common_layer", "boundary_unknown"
	AffectedArchs  []string `json:"affected_archs,omitempty"`
	NeedsLLMReview bool     `json:"needs_llm_review,omitempty"`
	Summary        string   `json:"summary"`
}

// DiffReport captures a confirmed cross-architecture discrepancy.
type DiffReport struct {
	Timestamp         time.Time                       `json:"timestamp"`
	Tier              string                          `json:"tier"`
	Reason            string                          `json:"reason"`
	HitIndex          uint32                          `json:"hit_index"`
	SiteRowNo         int                             `json:"site_row_no,omitempty"`
	SiteEngine        string                          `json:"site_engine,omitempty"`
	AllArchHit        bool                            `json:"all_arch_hit"`
	Prog              string                          `json:"prog"`
	ArchStatus        map[string]string               `json:"arch_status"`
	ArchMinDist       map[string]uint32               `json:"arch_min_dist"`
	ArchHits          map[string]uint32               `json:"arch_hits"`
	CallErrnos        map[string][]int32              `json:"call_errnos"`
	CallRetVals       map[string][]uint64             `json:"call_retvals,omitempty"`
	CheckerVerdicts   map[string]string               `json:"checker_verdicts,omitempty"`
	CheckerViolations map[string][]string             `json:"checker_violations,omitempty"`
	MissingInputs     map[string][]string             `json:"missing_inputs,omitempty"`
	SoftAdvisories    []string                        `json:"soft_advisories,omitempty"`
	ObsProps          map[string][]ObsPropertySummary `json:"obs_props,omitempty"`
	Attribution       *AttributionInfo                `json:"attribution,omitempty"`
}

// Stats tracks live cross-arch fuzzing progress.
type Stats struct {
	TotalExecs         atomic.Uint64
	AllArchHits        atomic.Uint64
	DeserSkips         atomic.Uint64
	TargetLossDrops    atomic.Uint64
	Tier1HardCrashes   atomic.Uint64
	Tier2ObsMismatch   atomic.Uint64
	Tier3SoftBoosts    atomic.Uint64
	FlakyFiltered      atomic.Uint64
	MinimizedSeeds     atomic.Uint64
	ProbedSeeds        atomic.Uint64
	HeuristicExecs     atomic.Uint64
	PrunedIntervals    atomic.Uint64
	CoupledGroupsFound atomic.Uint64
}
