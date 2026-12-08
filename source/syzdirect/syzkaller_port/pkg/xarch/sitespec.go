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
	MismatchWidthSign    MismatchType = "width_sign"    // 类型或位宽失配 (WS/WT/EC-trunc/B1)
	MismatchMissingState MismatchType = "missing_state" // 资源状态失配 (P1/XV/EC/ORD/TLB/WK/XA/CTX)
)

// CheckerVerdict mirrors static_analyzer/go_checker.py v2 strict 4-state semantics.
type CheckerVerdict string

const (
	CheckerSatisfied     CheckerVerdict = "satisfied"
	CheckerViolated      CheckerVerdict = "violated"
	CheckerMissingInput  CheckerVerdict = "missing_input"
	CheckerNotApplicable CheckerVerdict = "not_applicable"
)

// CanonicalArch normalizes architecture / build names to (canonicalFamily, pointerBits),
// matching static_analyzer/go_checker.py CanonicalArch().
func CanonicalArch(arch string) (string, int) {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "i386", "i386am", "x86_32":
		return "i386", 32
	case "x86_64", "amd64":
		return "x86_64", 64
	case "x86":
		return "x86", 0
	case "arm", "arm32", "arm_lpae":
		return "arm", 32
	case "arm64", "aarch64":
		return "arm64", 64
	case "mips32":
		return "mips", 32
	case "mips64":
		return "mips", 64
	case "mips":
		return "mips", 0
	case "ppc32":
		return "powerpc", 32
	case "ppc64", "ppc64le", "powerpc64":
		return "powerpc", 64
	case "powerpc", "ppc":
		return "powerpc", 0
	case "rv32", "riscv32":
		return "riscv", 32
	case "riscv64":
		return "riscv", 64
	case "riscv":
		return "riscv", 0
	case "loongarch", "loongarch64":
		return "loongarch", 64
	case "loongarch32":
		return "loongarch", 32
	default:
		return strings.ToLower(strings.TrimSpace(arch)), 0
	}
}

// ApplicabilitySpec scopes a SiteSpec or checker to specific architectures and pointer widths.
type ApplicabilitySpec struct {
	Rev         string   `json:"rev,omitempty"`
	RowKey      string   `json:"row_key,omitempty"`
	Archs       []string `json:"archs,omitempty"`        // empty = all architectures
	PointerBits int      `json:"pointer_bits,omitempty"` // 0 = any, 32 = 32-bit only, 64 = 64-bit only
	BuildNote   string   `json:"build_note,omitempty"`
}

// Matches returns (true, "") if arch falls within this ApplicabilitySpec.
func (a *ApplicabilitySpec) Matches(arch string) (bool, string) {
	if a == nil {
		return true, ""
	}
	fam, bits := CanonicalArch(arch)
	if a.PointerBits != 0 && bits != 0 && bits != a.PointerBits {
		return false, fmt.Sprintf("arch %s (%d-bit) outside required pointer_bits=%d", arch, bits, a.PointerBits)
	}
	if len(a.Archs) > 0 {
		matched := false
		for _, allowed := range a.Archs {
			af, _ := CanonicalArch(allowed)
			if af == fam || strings.EqualFold(allowed, arch) {
				matched = true
				break
			}
		}
		if !matched {
			return false, fmt.Sprintf("arch %s (%s) not in applicable_archs=%v", arch, fam, a.Archs)
		}
	}
	return true, ""
}

// ObsBinding maps one KCOV numeric obs_id to a named static_analyzer ResourceObs field/key/slot.
type ObsBinding struct {
	ObsID uint32 `json:"obs_id"`
	Phase string `json:"phase,omitempty"` // "pre", "arch_in", "arch_out", "post", or ""/"any"
	Field string `json:"field"`           // "Val", "Signed", "Slot", "Aux", or "Flags"
	Key   string `json:"key,omitempty"`   // map key for Aux / Flags (e.g. "pud_leaf", "pte_present")
	Slot  int    `json:"slot,omitempty"`  // 0-based call argument slot for Field=="Slot"
	Desc  string `json:"desc,omitempty"`
}

// ObsCheckerSpec defines an explicit candidate-state predicate on an instrumented
// kernel resource observation (kcov_obs_scalar / kcov_obs_mem).
type ObsCheckerSpec struct {
	ID                 string             `json:"id,omitempty"`
	ObsID              uint32             `json:"obs_id"`
	Phase              string             `json:"phase,omitempty"` // "pre", "arch_in", "arch_out", "post", or ""/"any"
	Field              string             `json:"field,omitempty"` // "val" (default), "aux", "non_null", "is_zero", "non_zero", "is_aligned", "not_truncated"
	Op                 string             `json:"op,omitempty"`    // "==", "!=", "<", "<=", ">", ">=", "signed_ge_zero", "signed_lt_zero", "mask_set", "mask_clear", "fits_unsigned_bits", "fits_signed_bits", "is_valid_kernel_ptr", "is_aligned_mask", "le_aux", "expect_true", "expect_false", "bool"
	RHS                uint64             `json:"rhs,omitempty"`
	RequirePresent     bool               `json:"require_present,omitempty"`      // emit missing_input if target hit occurred without this obs
	MissingIsViolation bool               `json:"missing_is_violation,omitempty"` // treat missing observation as hard violation instead of missing_input
	Applicability      *ApplicabilitySpec `json:"applicability,omitempty"`
	Desc               string             `json:"desc,omitempty"`
}

// SiteSpec carries static-analysis metadata for one candidate cross-arch mismatch site
// (directly importable from static_analyzer table.json / ranked_queue.json / go_checkers).
type SiteSpec struct {
	Name             string             `json:"name,omitempty"`
	RowNo            int                `json:"row_no,omitempty"`
	RowKey           string             `json:"row_key,omitempty"`
	Rev              string             `json:"rev,omitempty"`
	Tier             string             `json:"tier,omitempty"`   // T1, T2a, T2b, T3, B1
	Rank             int                `json:"rank,omitempty"`
	Engine           string             `json:"engine,omitempty"` // P1, XV, EC, ORD, WS, WT, TLB, WK, XA, CTX, B1
	HitIndex         uint32             `json:"hit_index"`
	MismatchType     MismatchType       `json:"mismatch_type"`
	Direction        string             `json:"direction,omitempty"`       // "up", "down", "writeback"
	File             string             `json:"file,omitempty"`
	Line             int                `json:"line,omitempty"`
	Func             string             `json:"func,omitempty"`
	Sig              string             `json:"sig,omitempty"`
	Resource         string             `json:"resource,omitempty"`
	Prop             string             `json:"prop,omitempty"`
	TargetBitwidth   int                `json:"target_bitwidth,omitempty"` // e.g., 8, 16, 32, 64
	Signedness       bool               `json:"signedness,omitempty"`      // prioritize signed/unsigned split boundaries
	MissingHint      string             `json:"missing_hint,omitempty"`    // "branch", "loop", "error", or "" (try all)
	Thresholds       []uint64           `json:"thresholds,omitempty"`      // domain thresholds (e.g. MAX_PAGECACHE_ORDER=11, 4GB=0x100000000)
	NNeed            int                `json:"n_need,omitempty"`
	NeedArchs        []string           `json:"need_archs,omitempty"`
	RequiredKconfigs []string           `json:"required_kconfigs,omitempty"`
	Guards           []string           `json:"guards,omitempty"`
	Applicability    *ApplicabilitySpec `json:"applicability,omitempty"`
	ObsBindings      []ObsBinding       `json:"obs_bindings,omitempty"`
	Checkers         []ObsCheckerSpec   `json:"checkers,omitempty"`
	SoftAdvisories   []string           `json:"soft_advisories,omitempty"`

	// Optional in-process callback for plugging a generated static_analyzer
	// go_checkers.EvalRowXXXXX function directly into SyzXArch.
	CustomEval ResourceObsEvalFunc `json:"-"`
}

// LoadSiteSpec parses a JSON SiteSpec file produced by static analysis or xarch_bridge.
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
		spec.MismatchType = inferMismatchTypeFromEngine(spec.Engine)
	}
	return &spec, nil
}

func inferMismatchTypeFromEngine(engine string) MismatchType {
	switch strings.ToUpper(strings.TrimSpace(engine)) {
	case "WS", "WT", "B1":
		return MismatchWidthSign
	case "P1", "XV", "EC", "ORD", "TLB", "WK", "XA", "CTX":
		return MismatchMissingState
	default:
		return MismatchGeneric
	}
}

func matchesObsPhase(phaseSpec string, phase uint16) bool {
	switch strings.ToLower(strings.TrimSpace(phaseSpec)) {
	case "", "any":
		return true
	case "pre", "pre_arch", "before_call":
		return phase == ObsPhasePreArch
	case "in", "arch_in", "during_call":
		return phase == ObsPhaseArchIn
	case "out", "arch_out":
		return phase == ObsPhaseArchOut
	case "post", "post_arch", "after_call", "at_write", "at_use":
		return phase == ObsPhasePostArch
	default:
		return true
	}
}

func (c ObsCheckerSpec) isPrePhase() bool {
	switch strings.ToLower(strings.TrimSpace(c.Phase)) {
	case "pre", "pre_arch", "in", "arch_in", "before_call":
		return true
	default:
		return false
	}
}

// FitsUnsignedBits reports whether val fits without truncation in an unsigned integer of `bits` width.
func FitsUnsignedBits(val uint64, bits int) bool {
	if bits <= 0 || bits >= 64 {
		return true
	}
	return val < (uint64(1) << uint(bits))
}

// FitsSignedBits reports whether val (interpreted as signed int64) fits in a signed integer of `bits` width.
func FitsSignedBits(val int64, bits int) bool {
	if bits <= 0 || bits >= 64 {
		return true
	}
	minV := -(int64(1) << uint(bits-1))
	maxV := (int64(1) << uint(bits-1)) - 1
	return val >= minV && val <= maxV
}

// IsValidKernelPtr mirrors Linux !IS_ERR_OR_NULL(ptr) and go_checker.py's IsValidKernelPtr.
func IsValidKernelPtr(val uint64) bool {
	return val != 0 && val < ^uint64(4095)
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
	case "", "bool", "non_zero", "expect_true":
		return lhs != 0
	case "expect_false":
		return lhs == 0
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
	case "fits_unsigned_bits":
		return FitsUnsignedBits(lhs, int(c.RHS))
	case "fits_signed_bits":
		return FitsSignedBits(int64(lhs), int(c.RHS))
	case "is_valid_kernel_ptr":
		return IsValidKernelPtr(lhs)
	case "is_aligned_mask":
		return (lhs & c.RHS) == 0
	case "le_aux":
		return ev.Val <= ev.Aux
	default:
		return lhs == c.RHS
	}
}

// CheckEvents4 evaluates this checker with strict 4-state semantics matching static_analyzer/go_checker.py v2:
//   - CheckerNotApplicable: arch/pointer width outside applicability scope, or site not reached.
//   - CheckerMissingInput:  target hit occurred, RequirePresent=true, but no matching ObsEvent was emitted.
//   - CheckerViolated:      matching ObsEvent violated predicate (or MissingIsViolation=true).
//   - CheckerSatisfied:     applicable, inputs present, and all matching ObsEvents passed.
func (c ObsCheckerSpec) CheckEvents4(arch string, events []direct.ObsEvent, targetHit bool, siteApp *ApplicabilitySpec) (CheckerVerdict, string) {
	app := c.Applicability
	if app == nil {
		app = siteApp
	}
	if ok, reason := app.Matches(arch); !ok {
		return CheckerNotApplicable, reason
	}

	matched := 0
	for _, ev := range events {
		if ev.ObsID != c.ObsID || !matchesObsPhase(c.Phase, ev.Phase) {
			continue
		}
		matched++
		if !c.CheckEvent(ev) {
			label := c.ID
			if label == "" {
				label = fmt.Sprintf("%s %s %d", c.Field, c.Op, c.RHS)
			}
			return CheckerViolated, fmt.Sprintf("obs_id=%d phase=%d failed checker (%s): val=%d aux=%d flags=0x%x",
				ev.ObsID, ev.Phase, label, ev.Val, ev.Aux, ev.Flags)
		}
	}
	if matched == 0 {
		if c.RequirePresent && targetHit {
			msg := fmt.Sprintf("obs_id=%d phase=%s missing despite target hit", c.ObsID, c.Phase)
			if c.MissingIsViolation {
				return CheckerViolated, msg
			}
			return CheckerMissingInput, msg
		}
		return CheckerNotApplicable, ""
	}
	return CheckerSatisfied, ""
}

// CheckEvents provides a backward-compatible boolean wrapper (returns false only on CheckerViolated).
func (c ObsCheckerSpec) CheckEvents(events []direct.ObsEvent, targetHit bool) (bool, string) {
	v, msg := c.CheckEvents4("", events, targetHit, nil)
	if v == CheckerViolated {
		return false, msg
	}
	return true, ""
}
