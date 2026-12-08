package xarch

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/google/syzkaller/pkg/direct"
)

// MismatchType classifies the static-analysis mismatch hypothesis for a target site.
type MismatchType string

const (
	MismatchGeneric      MismatchType = "generic"
	MismatchWidthSign    MismatchType = "width_sign"    // 类型/位宽/符号扩展或截断失配
	MismatchMissingState MismatchType = "missing_state" // 特定路径资源状态缺失
)

// ObsCheckerSpec defines an explicit candidate-state predicate on an instrumented
// kernel resource observation (kcov_obs_scalar / kcov_obs_mem).
type ObsCheckerSpec struct {
	ObsID          uint32 `json:"obs_id"`
	Phase          string `json:"phase,omitempty"`           // "pre", "arch_in", "arch_out", "post", or ""/"any"
	Field          string `json:"field,omitempty"`           // "val" (default), "aux", "non_null", "is_zero", "non_zero", "is_aligned", "not_truncated"
	Op             string `json:"op,omitempty"`              // "==", "!=", "<", "<=", ">", ">=", "signed_ge_zero", "signed_lt_zero", "mask_set", "mask_clear", "bool"
	RHS            uint64 `json:"rhs,omitempty"`             // right-hand operand for comparison/mask ops
	RequirePresent bool   `json:"require_present,omitempty"` // fail if target hit occurred but this obs event was never emitted
	Desc           string `json:"desc,omitempty"`
}

// SiteSpec carries static-analysis metadata for one candidate cross-arch mismatch site.
type SiteSpec struct {
	Name           string           `json:"name,omitempty"`
	HitIndex       uint32           `json:"hit_index"`
	MismatchType   MismatchType     `json:"mismatch_type"`
	TargetBitwidth int              `json:"target_bitwidth,omitempty"` // e.g., 8, 16, 32, 64
	Signedness     bool             `json:"signedness,omitempty"`      // prioritize signed/unsigned split boundaries (e.g. 0x80000000)
	MissingHint    string           `json:"missing_hint,omitempty"`    // "branch", "loop", "error", or "" (try all)
	Thresholds     []uint64         `json:"thresholds,omitempty"`      // domain thresholds (e.g. MAX_PAGECACHE_ORDER=11, 4GB=0x100000000)
	Checkers       []ObsCheckerSpec `json:"checkers,omitempty"`
}

// LoadSiteSpec parses a JSON SiteSpec file produced by static analysis or user config.
func LoadSiteSpec(path string) (*SiteSpec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read site spec %s: %w", path, err)
	}
	var spec SiteSpec
	if err := json.Unmarshal(data, &spec); err != nil {
		return nil, fmt.Errorf("parse site spec %s: %w", path, err)
	}
	if spec.MismatchType == "" {
		spec.MismatchType = MismatchGeneric
	}
	return &spec, nil
}

func (c ObsCheckerSpec) matchesPhase(phase uint16) bool {
	switch strings.ToLower(strings.TrimSpace(c.Phase)) {
	case "", "any":
		return true
	case "pre", "pre_arch":
		return phase == ObsPhasePreArch
	case "in", "arch_in":
		return phase == ObsPhaseArchIn
	case "out", "arch_out":
		return phase == ObsPhaseArchOut
	case "post", "post_arch":
		return phase == ObsPhasePostArch
	default:
		return true
	}
}

func (c ObsCheckerSpec) isPrePhase() bool {
	switch strings.ToLower(strings.TrimSpace(c.Phase)) {
	case "pre", "pre_arch", "in", "arch_in":
		return true
	default:
		return false
	}
}

// CheckEvent evaluates whether a single matching ObsEvent satisfies the candidate-state predicate.
func (c ObsCheckerSpec) CheckEvent(ev direct.ObsEvent) bool {
	field := strings.ToLower(strings.TrimSpace(c.Field))
	switch field {
	case "non_null":
		return ev.Flags&ObsFlagIsNull == 0
	case "is_null":
		return ev.Flags&ObsFlagIsNull != 0
	case "is_zero":
		return ev.Flags&ObsFlagIsZero != 0 || ev.Val == 0
	case "non_zero":
		return ev.Flags&ObsFlagIsZero == 0 && ev.Val != 0
	case "is_aligned":
		return ev.Flags&ObsFlagIsAligned != 0
	case "not_truncated":
		return ev.Flags&ObsFlagTruncated == 0
	}

	lhs := ev.Val
	if field == "aux" {
		lhs = ev.Aux
	}

	switch strings.ToLower(strings.TrimSpace(c.Op)) {
	case "", "bool", "non_zero":
		return lhs != 0
	case "==":
		return lhs == c.RHS
	case "!=":
		return lhs != c.RHS
	case "<":
		return lhs < c.RHS
	case "<=":
		return lhs <= c.RHS
	case ">":
		return lhs > c.RHS
	case ">=":
		return lhs >= c.RHS
	case "signed_ge_zero":
		return int64(lhs) >= 0
	case "signed_gt_zero":
		return int64(lhs) > 0
	case "signed_lt_zero":
		return int64(lhs) < 0
	case "mask_set":
		return (lhs & c.RHS) == c.RHS
	case "mask_clear":
		return (lhs & c.RHS) == 0
	default:
		return lhs == c.RHS
	}
}

// CheckEvents evaluates this checker over all events from one architecture run.
func (c ObsCheckerSpec) CheckEvents(events []direct.ObsEvent, targetHit bool) (bool, string) {
	matched := 0
	for _, ev := range events {
		if ev.ObsID != c.ObsID || !c.matchesPhase(ev.Phase) {
			continue
		}
		matched++
		if !c.CheckEvent(ev) {
			return false, fmt.Sprintf("obs_id=%d phase=%d failed checker (%s %s %d): val=%d aux=%d flags=0x%x",
				ev.ObsID, ev.Phase, c.Field, c.Op, c.RHS, ev.Val, ev.Aux, ev.Flags)
		}
	}
	if matched == 0 && c.RequirePresent && targetHit {
		return false, fmt.Sprintf("obs_id=%d phase=%s missing despite target hit", c.ObsID, c.Phase)
	}
	return true, ""
}
