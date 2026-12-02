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

// Evaluate applies the 3-tier cross-architecture differential oracle:
//   - Tier 1 (VerdictHardCrash):   Subset crash or hang -> immediate bug.
//   - Tier 2 (VerdictObsMismatch): All archs hit boundary (or emitted obs) and
//                                  disagree on architecture-invariant ObsPropertySummary.
//   - Tier 3 (VerdictSoftBoost):   Errno / execution flag divergence -> boost mutation weight.
func Evaluate(progBytes []byte, results []*ArchResult, hitIndex uint32) (VerdictTier, *DiffReport) {
	if len(results) < 2 {
		return VerdictNone, nil
	}

	report := &DiffReport{
		Timestamp:   time.Now(),
		HitIndex:    hitIndex,
		Prog:        string(progBytes),
		ArchStatus:  make(map[string]string, len(results)),
		ArchMinDist: make(map[string]uint32, len(results)),
		ArchHits:    make(map[string]uint32, len(results)),
		CallErrnos:  make(map[string][]int32, len(results)),
		ObsProps:    make(map[string][]ObsPropertySummary, len(results)),
	}

	allHit := true
	crashArchs := []string{}
	okArchs := []string{}
	anyObs := false

	for _, r := range results {
		if r == nil || r.DeserFailed {
			return VerdictNone, nil
		}
		statusStr := r.Status.String()
		if r.Crashed {
			statusStr = "crashed"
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
		for i, c := range r.Calls {
			errnos[i] = c.Errno
		}
		report.CallErrnos[r.Arch] = errnos

		props := SummarizeObsProperties(r.ObsEvents)
		if len(props) > 0 {
			anyObs = true
			report.ObsProps[r.Arch] = props
		}
	}
	report.AllArchHit = allHit

	// --- Tier 1: Asymmetric Crash / Warning / Hang ---
	if len(crashArchs) > 0 && len(okArchs) > 0 {
		report.Tier = VerdictHardCrash.String()
		report.Reason = fmt.Sprintf("asymmetric crash/hang: failed on [%s], succeeded on [%s]",
			strings.Join(crashArchs, ","), strings.Join(okArchs, ","))
		return VerdictHardCrash, report
	}
	// If ALL architectures crashed, still record as hard crash (could be shared/common bug).
	if len(crashArchs) == len(results) {
		report.Tier = VerdictHardCrash.String()
		report.Reason = fmt.Sprintf("all architectures crashed/hanged: [%s]", strings.Join(crashArchs, ","))
		return VerdictHardCrash, report
	}

	// --- Tier 2: Boundary Resource Property Mismatch (ObsEvents) ---
	if anyObs {
		if reason, mismatch := compareObsProperties(results, report.ObsProps); mismatch {
			report.Tier = VerdictObsMismatch.String()
			report.Reason = reason
			return VerdictObsMismatch, report
		}
	}

	// --- Tier 3: Soft Divergence (Errno / CallFlags / asymmetric target hit) ---
	// Per 11.26 decision: do NOT treat errno/path differences as hard bugs directly;
	// use them to boost mutation priority to trigger a real Tier 1/2 fault.
	if reason, diff := compareErrnosAndFlags(results); diff {
		report.Tier = VerdictSoftBoost.String()
		report.Reason = reason
		return VerdictSoftBoost, report
	}

	return VerdictNone, nil
}

func compareObsProperties(results []*ArchResult, propsByArch map[string][]ObsPropertySummary) (string, bool) {
	// Build signature map per arch: obsID -> PropertySignature.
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

func compareErrnosAndFlags(results []*ArchResult) (string, bool) {
	ref := results[0]
	for i := 1; i < len(results); i++ {
		cur := results[i]
		if len(ref.Calls) != len(cur.Calls) {
			return fmt.Sprintf("executed call count differs: %s=%d vs %s=%d",
				ref.Arch, len(ref.Calls), cur.Arch, len(cur.Calls)), true
		}
		for cIdx := range ref.Calls {
			if ref.Calls[cIdx].Errno != cur.Calls[cIdx].Errno {
				return fmt.Sprintf("call #%d (%s) errno differs: %s=%d vs %s=%d",
					cIdx, ref.Calls[cIdx].CallName,
					ref.Arch, ref.Calls[cIdx].Errno,
					cur.Arch, cur.Calls[cIdx].Errno), true
			}
		}
	}
	return "", false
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
