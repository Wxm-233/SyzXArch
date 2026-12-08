package xarch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/syzkaller/pkg/direct"
	"github.com/google/syzkaller/pkg/hash"
)

// SummarizeObsProperties groups ObsEvents by ObsID and computes architecture-
// independent property summaries across the PRE -> POST boundary.
func SummarizeObsProperties(events []direct.ObsEvent) []ObsPropertySummary {
	if len(events) == 0 {
		return nil
	}
	byID := make(map[uint32]*ObsPropertySummary)
	for _, ev := range events {
		s, ok := byID[ev.ObsID]
		if !ok {
			s = &ObsPropertySummary{ObsID: ev.ObsID}
			byID[ev.ObsID] = s
		}
		if ev.Flags&ObsFlagTruncated != 0 {
			s.Truncated = true
		}
		switch ev.Phase {
		case ObsPhasePreArch, ObsPhaseArchIn:
			if !s.SawPre {
				s.SawPre = true
				s.PreIsNull = ev.Flags&ObsFlagIsNull != 0
				s.PreIsZero = ev.Flags&ObsFlagIsZero != 0
				s.PreIsAligned = ev.Flags&ObsFlagIsAligned != 0
				s.PreVal = ev.Val
			}
		case ObsPhaseArchOut, ObsPhasePostArch:
			s.SawPost = true
			s.PostIsNull = ev.Flags&ObsFlagIsNull != 0
			s.PostIsZero = ev.Flags&ObsFlagIsZero != 0
			s.PostIsAligned = ev.Flags&ObsFlagIsAligned != 0
			s.PostVal = ev.Val
			s.PostAux = ev.Aux
		}
	}

	out := make([]ObsPropertySummary, 0, len(byID))
	for _, s := range byID {
		if s.SawPre && s.SawPost {
			s.ChangedAcross = (s.PreVal != s.PostVal) ||
				(s.PreIsZero != s.PostIsZero) ||
				(s.PreIsNull != s.PostIsNull) ||
				(s.PreIsAligned != s.PostIsAligned)
		}
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ObsID < out[j].ObsID })
	return out
}

// Evaluate applies the 3-tier cross-architecture differential oracle without a SiteSpec.
func Evaluate(progBytes []byte, results []*ArchResult, hitIndex uint32) (VerdictTier, *DiffReport) {
	return EvaluateWithSpec(progBytes, results, hitIndex, nil)
}

// EvaluateWithSpec applies the 3-layer cross-architecture check + automatic error attribution:
//   - Layer 1 (VerdictHardCrash):   Kernel fault signals (Crash / Panic / KASAN / WARN / Hang).
//   - Layer 2 (VerdictObsMismatch): Explicit SiteSpec.Checkers violation OR cross-arch ObsPropertySummary mismatch.
//   - Layer 3 (VerdictSoftBoost):   Syscall Errno / RetVal divergence -> boost mutation weight & attribute consumer assumptions.
func EvaluateWithSpec(progBytes []byte, results []*ArchResult, hitIndex uint32, spec *SiteSpec) (VerdictTier, *DiffReport) {
	if len(results) < 2 {
		return VerdictNone, nil
	}
	if spec != nil && spec.HitIndex != 0 && hitIndex == 0 {
		hitIndex = spec.HitIndex
	}

	report := &DiffReport{
		Timestamp:         time.Now(),
		HitIndex:          hitIndex,
		Prog:              string(progBytes),
		ArchStatus:        make(map[string]string, len(results)),
		ArchMinDist:       make(map[string]uint32, len(results)),
		ArchHits:          make(map[string]uint32, len(results)),
		CallErrnos:        make(map[string][]int32, len(results)),
		CallRetVals:       make(map[string][]uint64, len(results)),
		CheckerVerdicts:   make(map[string]string),
		CheckerViolations: make(map[string][]string),
		MissingInputs:     make(map[string][]string),
		ObsProps:          make(map[string][]ObsPropertySummary, len(results)),
	}
	if spec != nil {
		report.SiteRowNo = spec.RowNo
		report.SiteEngine = spec.Engine
		if len(spec.SoftAdvisories) > 0 {
			report.SoftAdvisories = append([]string(nil), spec.SoftAdvisories...)
		}
	}

	allHit := true
	crashArchs := []string{}
	okArchs := []string{}
	anyObs := false
	preViolation := false
	postViolation := false
	violatingArchSet := make(map[string]bool)

	for _, r := range results {
		if r == nil || r.DeserFailed {
			return VerdictNone, nil
		}
		statusStr := r.Status.String()
		if r.Crashed {
			statusStr = "crashed"
			if r.CrashTitle != "" {
				statusStr = "crashed:" + r.CrashTitle
			}
			crashArchs = append(crashArchs, r.Arch)
		} else if r.Hanged {
			statusStr = "hanged"
			crashArchs = append(crashArchs, r.Arch)
		} else {
			okArchs = append(okArchs, r.Arch)
		}
		report.ArchStatus[r.Arch] = statusStr
		report.ArchMinDist[r.Arch] = r.MinDist
		report.ArchHits[r.Arch] = r.TargetHits
		if r.TargetHits == 0 {
			allHit = false
		}

		errnos := make([]int32, len(r.Calls))
		retvals := make([]uint64, len(r.Calls))
		for i, c := range r.Calls {
			errnos[i] = c.Errno
			retvals[i] = c.RetVal
		}
		report.CallErrnos[r.Arch] = errnos
		report.CallRetVals[r.Arch] = retvals

		props := SummarizeObsProperties(r.ObsEvents)
		if len(props) > 0 {
			anyObs = true
			report.ObsProps[r.Arch] = props
		}

		if spec != nil && (len(spec.Checkers) > 0 || spec.CustomEval != nil) {
			archVerdict := CheckerNotApplicable
			for _, chk := range spec.Checkers {
				v, msg := chk.CheckEvents4(r.Arch, r.ObsEvents, r.TargetHits > 0, spec.Applicability)
				switch v {
				case CheckerViolated:
					archVerdict = CheckerViolated
					report.CheckerViolations[r.Arch] = append(report.CheckerViolations[r.Arch], msg)
					violatingArchSet[r.Arch] = true
					if chk.isPrePhase() {
						preViolation = true
					} else {
						postViolation = true
					}
				case CheckerMissingInput:
					report.MissingInputs[r.Arch] = append(report.MissingInputs[r.Arch], msg)
					if archVerdict != CheckerViolated {
						archVerdict = CheckerMissingInput
					}
				case CheckerSatisfied:
					if archVerdict == CheckerNotApplicable {
						archVerdict = CheckerSatisfied
					}
				}
			}
			if spec.CustomEval != nil {
				snap := BuildResourceObs(r.Arch, "", r.ObsEvents, spec.ObsBindings)
				cres := spec.CustomEval(snap)
				if len(cres.SoftAdvisories) > 0 {
					report.SoftAdvisories = append(report.SoftAdvisories, cres.SoftAdvisories...)
				}
				switch cres.Verdict {
				case CheckerViolated:
					archVerdict = CheckerViolated
					msg := cres.Reason
					if len(cres.FailedChecks) > 0 {
						msg = strings.Join(cres.FailedChecks, "; ")
					}
					report.CheckerViolations[r.Arch] = append(report.CheckerViolations[r.Arch], msg)
					violatingArchSet[r.Arch] = true
					postViolation = true
				case CheckerMissingInput:
					report.MissingInputs[r.Arch] = append(report.MissingInputs[r.Arch], cres.MissingInputs...)
					if archVerdict != CheckerViolated {
						archVerdict = CheckerMissingInput
					}
				case CheckerSatisfied:
					if archVerdict == CheckerNotApplicable {
						archVerdict = CheckerSatisfied
					}
				}
			}
			report.CheckerVerdicts[r.Arch] = string(archVerdict)
		}
	}
	report.AllArchHit = allHit

	var violatingArchs []string
	for _, r := range results {
		if violatingArchSet[r.Arch] {
			violatingArchs = append(violatingArchs, r.Arch)
		}
	}
	propMismatchReason := ""
	hasPropMismatch := false
	if anyObs {
		propMismatchReason, hasPropMismatch = compareObsProperties(results, report.ObsProps)
	}

	// --- Layer 1: Kernel Fault Signals (Crash / Panic / KASAN / WARN / Hang) ---
	if len(crashArchs) > 0 && len(okArchs) > 0 {
		report.Tier = VerdictHardCrash.String()
		report.Reason = fmt.Sprintf("asymmetric crash/hang: failed on [%s], succeeded on [%s]",
			strings.Join(crashArchs, ","), strings.Join(okArchs, ","))
		report.Attribution = attributeAsymmetricCrash(crashArchs, violatingArchSet, hasPropMismatch, preViolation, postViolation)
		return VerdictHardCrash, report
	}
	if len(crashArchs) == len(results) {
		report.Tier = VerdictHardCrash.String()
		if divergentCrashModes(results) {
			report.Reason = fmt.Sprintf("all architectures failed with divergent fault modes: [%s]",
				strings.Join(crashArchs, ","))
			report.Attribution = &AttributionInfo{
				Category:      "multi_arch_divergent_fault",
				Side:          "unknown",
				LayerHint:     "arch_layer",
				AffectedArchs: crashArchs,
				Summary:       "multiple architectures faulted with distinct crash/hang manifestations",
			}
		} else {
			report.Reason = fmt.Sprintf("all architectures crashed/hanged: [%s]", strings.Join(crashArchs, ","))
			report.Attribution = &AttributionInfo{
				Category:      "all_arch_global_or_branch_backtrack",
				Side:          "global",
				LayerHint:     "common_layer",
				AffectedArchs: crashArchs,
				Summary:       "all architectures faulted identically (global bug or challenge-2 branch backtrack candidate)",
			}
		}
		return VerdictHardCrash, report
	}

	// --- Layer 2: Explicit SiteSpec Checkers & Boundary ObsProperty Mismatch ---
	if len(violatingArchs) > 0 {
		firstArch := violatingArchs[0]
		report.Tier = VerdictObsMismatch.String()
		report.Reason = fmt.Sprintf("checker violated on [%s]: %s",
			strings.Join(violatingArchs, ","), report.CheckerViolations[firstArch][0])
		report.Attribution = attributeCheckerViolation(violatingArchs, len(results), preViolation, postViolation)
		return VerdictObsMismatch, report
	}
	if hasPropMismatch {
		report.Tier = VerdictObsMismatch.String()
		report.Reason = propMismatchReason
		report.Attribution = attributeObsPropertyDiff(results, report.ObsProps)
		return VerdictObsMismatch, report
	}

	// --- Layer 3: Soft Divergence (Syscall Errno / RetVal / Executed Call Count) ---
	if reason, outlierArchs, diff := compareSyscallOutputs(results); diff {
		report.Tier = VerdictSoftBoost.String()
		report.Reason = reason
		if allHit && len(outlierArchs) > 0 {
			report.Attribution = &AttributionInfo{
				Category:      "arch_specific_consumer_mismatch",
				Side:          "consumer",
				LayerHint:     "common_layer",
				AffectedArchs: outlierArchs,
				Summary:       "candidate resource states passed, but syscall outputs diverged across architectures (consumer assumption vs arch behavior)",
			}
		} else {
			report.Attribution = &AttributionInfo{
				Category:      "output_divergence_soft",
				Side:          "unknown",
				LayerHint:     "boundary_unknown",
				AffectedArchs: outlierArchs,
				Summary:       "syscall errno/retval diverged without crash; boosting mutation priority",
			}
		}
		return VerdictSoftBoost, report
	}

	return VerdictNone, nil
}

func divergentCrashModes(results []*ArchResult) bool {
	ref := results[0]
	for i := 1; i < len(results); i++ {
		cur := results[i]
		if cur.Hanged != ref.Hanged || cur.Crashed != ref.Crashed {
			return true
		}
		if ref.CrashTitle != "" && cur.CrashTitle != "" && ref.CrashTitle != cur.CrashTitle {
			return true
		}
	}
	return false
}

func attributeAsymmetricCrash(crashArchs []string, violating map[string]bool, hasPropMismatch, preViol, postViol bool) *AttributionInfo {
	crashedWithViolation := false
	for _, a := range crashArchs {
		if violating[a] {
			crashedWithViolation = true
			break
		}
	}
	if crashedWithViolation || hasPropMismatch {
		layer := "arch_layer"
		if preViol && !postViol {
			layer = "common_layer"
		}
		return &AttributionInfo{
			Category:      "arch_specific_producer_mismatch",
			Side:          "producer",
			LayerHint:     layer,
			AffectedArchs: crashArchs,
			Summary:       "architecture-specific fault accompanied by violated boundary resource state",
		}
	}
	// Document case: "一个架构触发内核错误，但内核资源满足状态 -> 反馈给LLM重新分析真正不一致的状态"
	return &AttributionInfo{
		Category:       "candidate_state_unobserved_needs_llm",
		Side:           "consumer",
		LayerHint:      "boundary_unknown",
		AffectedArchs:  crashArchs,
		NeedsLLMReview: true,
		Summary:        "specific architecture crashed while monitored candidate resource states appeared valid; export for LLM re-analysis of unmonitored state or consumer assumption",
	}
}

func attributeCheckerViolation(violatingArchs []string, totalArchs int, preViol, postViol bool) *AttributionInfo {
	if len(violatingArchs) == totalArchs {
		return &AttributionInfo{
			Category:      "all_arch_global_or_branch_backtrack",
			Side:          "global",
			LayerHint:     "common_layer",
			AffectedArchs: violatingArchs,
			Summary:       "all architectures violated candidate resource checker",
		}
	}
	layer := "arch_layer"
	summary := "producer failed to establish expected resource state before returning across arch boundary"
	if preViol && !postViol {
		layer = "common_layer"
		summary = "resource already violated candidate state at common-layer entry before arch call"
	}
	return &AttributionInfo{
		Category:      "arch_specific_producer_mismatch",
		Side:          "producer",
		LayerHint:     layer,
		AffectedArchs: violatingArchs,
		Summary:       summary,
	}
}

func attributeObsPropertyDiff(results []*ArchResult, propsByArch map[string][]ObsPropertySummary) *AttributionInfo {
	// Identify minority/outlier architecture(s) if len(results) >= 3.
	sigCount := make(map[string]int)
	archSig := make(map[string]string, len(results))
	for _, r := range results {
		b, _ := json.Marshal( summarizeSigs(propsByArch[r.Arch]) )
		s := string(b)
		archSig[r.Arch] = s
		sigCount[s]++
	}
	var outliers []string
	for _, r := range results {
		if sigCount[archSig[r.Arch]] == 1 && len(results) >= 3 {
			outliers = append(outliers, r.Arch)
		}
	}
	if len(outliers) == 0 {
		outliers = []string{results[len(results)-1].Arch}
	}
	return &AttributionInfo{
		Category:      "arch_specific_producer_mismatch",
		Side:          "producer",
		LayerHint:     "arch_layer",
		AffectedArchs: outliers,
		Summary:       "architecture-invariant boundary observation signature diverged across architectures",
	}
}

func summarizeSigs(props []ObsPropertySummary) []PropertySignature {
	out := make([]PropertySignature, len(props))
	for i, p := range props {
		out[i] = p.Signature()
	}
	return out
}

func compareObsProperties(results []*ArchResult, propsByArch map[string][]ObsPropertySummary) (string, bool) {
	sigMaps := make([]map[uint32]PropertySignature, len(results))
	allIDs := make(map[uint32]bool)
	for i, r := range results {
		m := make(map[uint32]PropertySignature)
		for _, p := range propsByArch[r.Arch] {
			m[p.ObsID] = p.Signature()
			allIDs[p.ObsID] = true
		}
		sigMaps[i] = m
	}

	var sortedIDs []uint32
	for id := range allIDs {
		sortedIDs = append(sortedIDs, id)
	}
	sort.Slice(sortedIDs, func(i, j int) bool { return sortedIDs[i] < sortedIDs[j] })

	for _, id := range sortedIDs {
		refSig, refOK := sigMaps[0][id]
		for i := 1; i < len(results); i++ {
			curSig, curOK := sigMaps[i][id]
			if refOK != curOK {
				return fmt.Sprintf("obs_id=%d recorded on %s (%v) vs %s (%v)",
					id, results[0].Arch, refOK, results[i].Arch, curOK), true
			}
			if refOK && refSig != curSig {
				return fmt.Sprintf("obs_id=%d property mismatch between %s %+v and %s %+v",
					id, results[0].Arch, refSig, results[i].Arch, curSig), true
			}
		}
	}
	return "", false
}

// isAddressOrHandleCall returns true for syscalls whose non-error return value
// is a virtual address or dynamically allocated kernel handle/fd that naturally
// varies across architectures or VM boots.
func isAddressOrHandleCall(callName string) bool {
	base := callName
	if idx := strings.IndexByte(callName, '$'); idx >= 0 {
		base = callName[:idx]
	}
	switch base {
	case "mmap", "mmap2", "mremap", "shmat", "brk",
		"shmget", "msgget", "semget",
		"open", "openat", "openat2", "creat", "memfd_create", "memfd_secret",
		"socket", "accept", "accept4", "dup", "dup2", "dup3",
		"epoll_create", "epoll_create1", "eventfd", "eventfd2",
		"signalfd", "signalfd4", "timerfd_create", "userfaultfd",
		"inotify_init", "inotify_init1", "fanotify_init", "pidfd_open",
		"io_uring_setup", "bpf", "perf_event_open", "getpid", "gettid":
		return true
	default:
		return false
	}
}

func compareSyscallOutputs(results []*ArchResult) (string, []string, bool) {
	ref := results[0]
	for i := 1; i < len(results); i++ {
		cur := results[i]
		if len(ref.Calls) != len(cur.Calls) {
			return fmt.Sprintf("executed call count differs: %s=%d vs %s=%d",
				ref.Arch, len(ref.Calls), cur.Arch, len(cur.Calls)), []string{cur.Arch}, true
		}
	}

	for cIdx := range ref.Calls {
		// 1. Check Errno across architectures.
		for i := 1; i < len(results); i++ {
			cur := results[i]
			if ref.Calls[cIdx].Errno != cur.Calls[cIdx].Errno {
				outliers := findErrnoOutliers(results, cIdx)
				return fmt.Sprintf("call #%d (%s) errno differs: %s=%d vs %s=%d",
					cIdx, ref.Calls[cIdx].CallName,
					ref.Arch, ref.Calls[cIdx].Errno,
					cur.Arch, cur.Calls[cIdx].Errno), outliers, true
			}
		}

		// 2. Check scalar RetVal when all archs succeeded (Errno == 0) and call is non-address/handle.
		callName := ref.Calls[cIdx].CallName
		if ref.Calls[cIdx].Errno == 0 && !isAddressOrHandleCall(callName) {
			for i := 1; i < len(results); i++ {
				cur := results[i]
				r0, r1 := ref.Calls[cIdx].RetVal, cur.Calls[cIdx].RetVal
				// Skip pointer-range values (>= 256MB) unless one is zero and the other is non-zero.
				if (r0 >= 0x10000000 && r1 >= 0x10000000) || r0 == r1 {
					continue
				}
				outliers := findRetValOutliers(results, cIdx)
				return fmt.Sprintf("call #%d (%s) retval differs: %s=0x%x vs %s=0x%x",
					cIdx, callName, ref.Arch, r0, cur.Arch, r1), outliers, true
			}
		}
	}
	return "", nil, false
}

func findErrnoOutliers(results []*ArchResult, cIdx int) []string {
	counts := make(map[int32]int)
	for _, r := range results {
		counts[r.Calls[cIdx].Errno]++
	}
	var out []string
	for _, r := range results {
		if len(results) >= 3 && counts[r.Calls[cIdx].Errno] == 1 {
			out = append(out, r.Arch)
		}
	}
	if len(out) == 0 {
		out = []string{results[len(results)-1].Arch}
	}
	return out
}

func findRetValOutliers(results []*ArchResult, cIdx int) []string {
	counts := make(map[uint64]int)
	for _, r := range results {
		counts[r.Calls[cIdx].RetVal]++
	}
	var out []string
	for _, r := range results {
		if len(results) >= 3 && counts[r.Calls[cIdx].RetVal] == 1 {
			out = append(out, r.Arch)
		}
	}
	if len(out) == 0 {
		out = []string{results[len(results)-1].Arch}
	}
	return out
}

// SaveDiffReport persists a Tier 1 or Tier 2 report deduplicated by (tier + reason + prog hash).
func SaveDiffReport(workdir string, tier VerdictTier, rep *DiffReport) (string, error) {
	if workdir == "" || rep == nil {
		return "", nil
	}
	sub := "other"
	switch tier {
	case VerdictHardCrash:
		sub = "tier1_crashes"
	case VerdictObsMismatch:
		sub = "tier2_obs_mismatch"
	case VerdictSoftBoost:
		sub = "tier3_soft_signals"
	}
	dir := filepath.Join(workdir, "xarch_reports", sub)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	sig := hash.String([]byte(rep.Tier + "\n" + rep.Reason + "\n" + rep.Prog))
	outPath := filepath.Join(dir, sig[:16]+".json")
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(outPath, data, 0644); err != nil {
		return "", err
	}
	return outPath, nil
}
