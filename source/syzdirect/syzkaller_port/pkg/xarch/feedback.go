package xarch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/syzkaller/pkg/hash"
)

// FeedbackKind classifies dynamic validation feedback on static-analysis properties.
type FeedbackKind string

const (
	// StaticFPBenignViolation: a static-analysis property checker was VIOLATED, yet all
	// architectures completed cleanly with identical syscall outputs (no crash, no errno/retval diff).
	StaticFPBenignViolation FeedbackKind = "STATIC_FP_VIOLATED_BUT_BENIGN"

	// StaticFNSatisfiedButFault: all static-analysis property checkers were SATISFIED, yet
	// an architecture crashed/hanged or produced a stable architecture-specific output divergence.
	StaticFNSatisfiedButFault FeedbackKind = "STATIC_FN_SATISFIED_BUT_FAULT"

	// StaticTPConfirmed: both a static property violation AND a real fault/output divergence occurred.
	StaticTPConfirmed FeedbackKind = "STATIC_TP_VIOLATED_AND_DIVERGENT"

	// StaticMissingInput: target site was reached on an applicable architecture, but required
	// observation input was missing (instrumentation/binding gap).
	StaticMissingInput FeedbackKind = "STATIC_MISSING_INPUT"
)

// PropertyFeedbackCase records one concrete feedback example to return to static analysis / LLM refinement.
type PropertyFeedbackCase struct {
	Timestamp         time.Time           `json:"timestamp"`
	Kind              FeedbackKind        `json:"kind"`
	SiteRowNo         int                 `json:"site_row_no,omitempty"`
	SiteEngine        string              `json:"site_engine,omitempty"`
	SiteFile          string              `json:"site_file,omitempty"`
	SiteFunc          string              `json:"site_func,omitempty"`
	StaticProp        string              `json:"static_prop,omitempty"`
	Summary           string              `json:"summary"`
	CheckerVerdicts   map[string]string   `json:"checker_verdicts,omitempty"`
	CheckerViolations map[string][]string `json:"checker_violations,omitempty"`
	MissingInputs     map[string][]string `json:"missing_inputs,omitempty"`
	ArchStatus        map[string]string   `json:"arch_status"`
	ArchHits          map[string]uint32   `json:"arch_hits"`
	CallErrnos        map[string][]int32  `json:"call_errnos,omitempty"`
	CallRetVals       map[string][]uint64 `json:"call_retvals,omitempty"`
	Prog              string              `json:"prog"`
}

// PropertyFeedbackReport is persisted to <workdir>/xarch_reports/property_feedback.json.
type PropertyFeedbackReport struct {
	UpdatedAt        time.Time              `json:"updated_at"`
	SiteName         string                 `json:"site_name,omitempty"`
	SiteRowNo        int                    `json:"site_row_no,omitempty"`
	SiteEngine       string                 `json:"site_engine,omitempty"`
	Counts           map[string]uint64      `json:"counts"`
	SatisfiedBenign  uint64                 `json:"satisfied_and_benign_count"`
	Cases            []PropertyFeedbackCase `json:"cases"`
}

// PropertyFeedbackTracker evaluates each multi-arch run against static-analysis SiteSpec checkers
// to surface False Positives (violated property, benign run), False Negatives (satisfied property,
// real fault/divergence), True Positives, and Missing-Input instrumentation gaps.
type PropertyFeedbackTracker struct {
	mu               sync.Mutex
	spec             *SiteSpec
	maxCasesPerKind  int
	counts           map[FeedbackKind]uint64
	satisfiedBenign  uint64
	seenCaseSigs     map[string]bool
	casesByKind      map[FeedbackKind][]PropertyFeedbackCase
}

func NewPropertyFeedbackTracker(spec *SiteSpec, maxCasesPerKind int) *PropertyFeedbackTracker {
	if maxCasesPerKind <= 0 {
		maxCasesPerKind = 20
	}
	return &PropertyFeedbackTracker{
		spec:            spec,
		maxCasesPerKind: maxCasesPerKind,
		counts:          make(map[FeedbackKind]uint64),
		seenCaseSigs:    make(map[string]bool),
		casesByKind:     make(map[FeedbackKind][]PropertyFeedbackCase),
	}
}

// Observe classifies one evaluated multi-arch execution for static-analysis property feedback.
func (t *PropertyFeedbackTracker) Observe(progBytes []byte, results []*ArchResult, tier VerdictTier, rep *DiffReport) FeedbackKind {
	if t == nil || t.spec == nil || (len(t.spec.Checkers) == 0 && t.spec.CustomEval == nil) || len(results) < 2 {
		return ""
	}

	verdicts := make(map[string]string, len(results))
	violations := make(map[string][]string)
	missing := make(map[string][]string)
	anyViolated := false
	anySatisfied := false
	anyMissing := false
	anyCrashOrHang := false

	for _, r := range results {
		if r == nil || r.DeserFailed {
			return ""
		}
		if r.Crashed || r.Hanged {
			anyCrashOrHang = true
		}
		archV := CheckerNotApplicable
		for _, chk := range t.spec.Checkers {
			v, msg := chk.CheckEvents4(r.Arch, r.ObsEvents, r.TargetHits > 0, t.spec.Applicability)
			switch v {
			case CheckerViolated:
				archV = CheckerViolated
				violations[r.Arch] = append(violations[r.Arch], msg)
				anyViolated = true
			case CheckerMissingInput:
				missing[r.Arch] = append(missing[r.Arch], msg)
				if archV != CheckerViolated {
					archV = CheckerMissingInput
				}
				anyMissing = true
			case CheckerSatisfied:
				if archV == CheckerNotApplicable {
					archV = CheckerSatisfied
				}
				anySatisfied = true
			}
		}
		if t.spec.CustomEval != nil {
			snap := BuildResourceObs(r.Arch, "", r.ObsEvents, t.spec.ObsBindings)
			cres := t.spec.CustomEval(snap)
			switch cres.Verdict {
			case CheckerViolated:
				archV = CheckerViolated
				msg := cres.Reason
				if len(cres.FailedChecks) > 0 {
					msg = strings.Join(cres.FailedChecks, "; ")
				}
				violations[r.Arch] = append(violations[r.Arch], msg)
				anyViolated = true
			case CheckerMissingInput:
				missing[r.Arch] = append(missing[r.Arch], cres.MissingInputs...)
				if archV != CheckerViolated {
					archV = CheckerMissingInput
				}
				anyMissing = true
			case CheckerSatisfied:
				if archV == CheckerNotApplicable {
					archV = CheckerSatisfied
				}
				anySatisfied = true
			}
		}
		verdicts[r.Arch] = string(archV)
	}

	outputDiffReason, _, hasOutputDiff := compareSyscallOutputs(results)
	hasExternalSymptom := anyCrashOrHang || hasOutputDiff || tier == VerdictHardCrash

	var kind FeedbackKind
	var summary string

	switch {
	case anyViolated && hasExternalSymptom:
		kind = StaticTPConfirmed
		summary = fmt.Sprintf("static checker violated AND external divergence observed (crash=%v, output_diff=%q)", anyCrashOrHang, outputDiffReason)
	case anyViolated && !hasExternalSymptom:
		kind = StaticFPBenignViolation
		summary = "static property checker VIOLATED, but all architectures completed cleanly with identical syscall errno/retval (candidate static FP or latent unamplified mismatch)"
	case !anyViolated && anySatisfied && hasExternalSymptom:
		kind = StaticFNSatisfiedButFault
		summary = fmt.Sprintf("all static property checkers SATISFIED, yet fault/divergence occurred (crash=%v, output_diff=%q) -> candidate static FN / missing property", anyCrashOrHang, outputDiffReason)
	case anyMissing:
		kind = StaticMissingInput
		summary = "target site reached on applicable arch, but required checker input was missing (instrumentation/binding gap)"
	case anySatisfied && !hasExternalSymptom:
		t.mu.Lock()
		t.satisfiedBenign++
		t.mu.Unlock()
		return ""
	default:
		return ""
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	t.counts[kind]++

	sig := string(kind) + "|" + summary + "|" + hash.String(progBytes)[:12]
	if t.seenCaseSigs[sig] || len(t.casesByKind[kind]) >= t.maxCasesPerKind {
		return kind
	}
	t.seenCaseSigs[sig] = true

	fc := PropertyFeedbackCase{
		Timestamp:         time.Now(),
		Kind:              kind,
		SiteRowNo:         t.spec.RowNo,
		SiteEngine:        t.spec.Engine,
		SiteFile:          t.spec.File,
		SiteFunc:          t.spec.Func,
		StaticProp:        t.spec.Prop,
		Summary:           summary,
		CheckerVerdicts:   verdicts,
		CheckerViolations: violations,
		MissingInputs:     missing,
		ArchStatus:        make(map[string]string, len(results)),
		ArchHits:          make(map[string]uint32, len(results)),
		CallErrnos:        make(map[string][]int32, len(results)),
		CallRetVals:       make(map[string][]uint64, len(results)),
		Prog:              string(progBytes),
	}
	for _, r := range results {
		st := r.Status.String()
		if r.Crashed {
			st = "crashed"
			if r.CrashTitle != "" {
				st = "crashed:" + r.CrashTitle
			}
		} else if r.Hanged {
			st = "hanged"
		}
		fc.ArchStatus[r.Arch] = st
		fc.ArchHits[r.Arch] = r.TargetHits
		errnos := make([]int32, len(r.Calls))
		retvals := make([]uint64, len(r.Calls))
		for i, c := range r.Calls {
			errnos[i] = c.Errno
			retvals[i] = c.RetVal
		}
		fc.CallErrnos[r.Arch] = errnos
		fc.CallRetVals[r.Arch] = retvals
	}
	t.casesByKind[kind] = append(t.casesByKind[kind], fc)
	return kind
}

// Snapshot returns a JSON-serializable PropertyFeedbackReport.
func (t *PropertyFeedbackTracker) Snapshot() PropertyFeedbackReport {
	t.mu.Lock()
	defer t.mu.Unlock()

	counts := make(map[string]uint64, len(t.counts))
	for k, v := range t.counts {
		counts[string(k)] = v
	}
	var cases []PropertyFeedbackCase
	for _, k := range []FeedbackKind{
		StaticTPConfirmed,
		StaticFNSatisfiedButFault,
		StaticFPBenignViolation,
		StaticMissingInput,
	} {
		cases = append(cases, t.casesByKind[k]...)
	}
	rep := PropertyFeedbackReport{
		UpdatedAt:       time.Now(),
		Counts:          counts,
		SatisfiedBenign: t.satisfiedBenign,
		Cases:           cases,
	}
	if t.spec != nil {
		rep.SiteName = t.spec.Name
		rep.SiteRowNo = t.spec.RowNo
		rep.SiteEngine = t.spec.Engine
	}
	return rep
}

// Save writes property_feedback.json under <workdir>/xarch_reports/.
func (t *PropertyFeedbackTracker) Save(workdir string) error {
	if t == nil || workdir == "" {
		return nil
	}
	dir := filepath.Join(workdir, "xarch_reports")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(t.Snapshot(), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "property_feedback.json"), data, 0644)
}
