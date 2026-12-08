package xarch

import (
	"context"
	"math"
	"strings"

	"github.com/google/syzkaller/prog"
)

// RunHeuristicCampaign executes Phase-2 difference-oriented heuristic mutations on a
// minimized, dynamically probed SeedProfile according to SiteSpec.Engine and MismatchType.
func (c *Coordinator) RunHeuristicCampaign(ctx context.Context, profile *SeedProfile) {
	if profile == nil || ctx.Err() != nil {
		return
	}
	mtype := MismatchGeneric
	engine := ""
	if c.cfg.SiteSpec != nil {
		if c.cfg.SiteSpec.MismatchType != "" {
			mtype = c.cfg.SiteSpec.MismatchType
		}
		engine = strings.ToUpper(strings.TrimSpace(c.cfg.SiteSpec.Engine))
	}

	// Build target mutation contexts:
	// 1. Standalone sensitive parameters on BaseProg.
	// 2. Coupled parameter groups discovered by Pairwise + Delta Debugging (gating flags active).
	type mutTarget struct {
		baseProg *prog.Prog
		paramIdx int
	}
	var targets []mutTarget
	seenTarget := make(map[int]bool)

	for _, grp := range profile.CoupledGroups {
		gatedBase := profile.BaseProg.Clone()
		for k, pIdx := range grp.ParamIndices {
			SetParamVal(gatedBase, profile.Params[pIdx].Ref, grp.TriggerVals[k])
		}
		for _, pIdx := range grp.ParamIndices {
			targets = append(targets, mutTarget{baseProg: gatedBase, paramIdx: pIdx})
			seenTarget[pIdx] = true
		}
	}

	for idx, pp := range profile.Params {
		if pp.Role == ParamResourceSensitive && !seenTarget[idx] {
			targets = append(targets, mutTarget{baseProg: profile.BaseProg, paramIdx: idx})
			seenTarget[idx] = true
		}
	}
	// Fallback: if probing found no explicit ObsEvent change yet (e.g. uninstrumented internal
	// state), allow heuristic boundary probes on non-pinned parameters.
	if len(targets) == 0 {
		for idx, pp := range profile.Params {
			if pp.Role != ParamControlCritical {
				targets = append(targets, mutTarget{baseProg: profile.BaseProg, paramIdx: idx})
				if len(targets) >= 6 {
					break
				}
			}
		}
	}

	for _, tgt := range targets {
		if ctx.Err() != nil {
			return
		}
		pp := &profile.Params[tgt.paramIdx]
		dict := engineAwareMutationValues(pp.Ref, c.cfg.SiteSpec, engine, mtype)

		for _, val := range dict {
			if ctx.Err() != nil {
				return
			}
			val = maskToBitSize(val, pp.Ref.BitSize)
			if val == pp.Ref.OrigVal {
				continue
			}
			cand := tgt.baseProg.Clone()
			if !SetParamVal(cand, pp.Ref, val) || !c.validAcrossArchTargets(cand) {
				continue
			}
			_, res, allHit := c.execForProbe(ctx, cand)
			if allHit && res != nil {
				pp.Samples = append(pp.Samples, extractPrimaryObsSample(val, res))
			}
		}

		// Directional / Binary-Search Pruning for scalar parameters on width/sign, ORD, or generic targets.
		if !pp.Ref.IsFlags && (mtype == MismatchWidthSign || mtype == MismatchGeneric || engine == "ORD" || engine == "WS" || engine == "WT" || engine == "B1") {
			c.directionalSearchParam(ctx, tgt.baseProg, pp)
		}
	}
}

// engineAwareMutationValues combines static_analyzer engine-specific domain values
// (ORD hugepage orders, P1/XV/EC/XA non-present/PROT_NONE/swap transitions, WS/WT/B1
// cross-boundary bitwidth truncation) with the 2-class heuristic dictionaries.
func engineAwareMutationValues(ref ParamRef, spec *SiteSpec, engine string, mtype MismatchType) []uint64 {
	var vals []uint64
	switch engine {
	case "ORD":
		// Page-size-derived hugepage allocation & split boundaries (4K/16K/64K/2M/512M/1G + split flags).
		if ref.IsFlags {
			for _, v := range []uint64{
				0x0, 0x3, // FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE
				4, 9, 14, 21, // MADV_DONTNEED, MADV_REMOVE, MADV_HUGEPAGE, MADV_PAGEOUT
				0x21, // MAP_SHARED | MAP_ANONYMOUS
			} {
				vals = appendUniqueU64(vals, v)
			}
		} else if !ref.IsLen {
			for _, v := range []uint64{0x10000, 0x200000, 0x400000, 0x20000000, 0x40000000} {
				vals = appendUniqueU64(vals, v)
			}
		}
		for _, v := range widthSignMutationValues(ref, spec) {
			vals = appendUniqueU64(vals, v)
		}
		return trimU64(vals, 16)

	case "P1", "XV", "EC", "XA":
		// Page-table state transitions producing PROT_NONE / non-present / swap / hugepage entries.
		if ref.IsFlags {
			for _, v := range []uint64{
				0,            // PROT_NONE
				1, 3, 5, 7,   // PROT_READ / RW / RX / RWX
				4, 9, 14, 21, // MADV_DONTNEED, MADV_REMOVE, MADV_HUGEPAGE, MADV_PAGEOUT
			} {
				vals = appendUniqueU64(vals, v)
			}
		}
		for _, v := range missingStateMutationValues(ref, spec) {
			vals = appendUniqueU64(vals, v)
		}
		return trimU64(vals, 16)

	case "WS", "WT", "B1":
		// Explicit >4GB / 32-bit sign & truncation stress (e.g. 0x140000000 for LPAE 64->32 truncation).
		if !ref.IsFlags && !ref.IsLen {
			for _, v := range []uint64{0x7fffffff, 0x80000000, 0xffffffff, 0x100000000, 0x140000000} {
				vals = appendUniqueU64(vals, v)
			}
		}
		for _, v := range widthSignMutationValues(ref, spec) {
			vals = appendUniqueU64(vals, v)
		}
		return trimU64(vals, 16)
	}

	switch mtype {
	case MismatchWidthSign:
		return widthSignMutationValues(ref, spec)
	case MismatchMissingState:
		return missingStateMutationValues(ref, spec)
	default:
		for _, v := range widthSignMutationValues(ref, spec) {
			vals = appendUniqueU64(vals, v)
		}
		for _, v := range missingStateMutationValues(ref, spec) {
			vals = appendUniqueU64(vals, v)
		}
		return trimU64(vals, 18)
	}
}

// widthSignMutationValues generates critical values for bitwidth truncation, overflow,
// alignment/page boundaries, and signed/unsigned interpretation splits (e.g., 0x80000000).
func widthSignMutationValues(ref ParamRef, spec *SiteSpec) []uint64 {
	var vals []uint64
	if ref.IsFlags {
		// Sign bit / high bit in 16-bit and 32-bit flag words.
		vals = appendUniqueU64(vals, ref.OrigVal|0x8000)
		vals = appendUniqueU64(vals, ref.OrigVal|0x80000000)
		return vals
	}

	if ref.IsLen {
		// Keep VMA-coupled lengths within valid page-aligned ranges across 4K and 64K kernels.
		for _, v := range []uint64{0x1000, 0xffff, 0x10000, 0x10001, 0x200000, 0x800000} {
			vals = appendUniqueU64(vals, v)
		}
		return vals
	}

	bw := 32
	if spec != nil && spec.TargetBitwidth > 0 {
		bw = spec.TargetBitwidth
	}

	// Prioritize exact target bitwidth signed/unsigned & truncation boundaries first.
	switch bw {
	case 8:
		for _, v := range []uint64{0x7f, 0x80, 0xff, 0x100} {
			vals = appendUniqueU64(vals, v)
		}
	case 16:
		for _, v := range []uint64{0x7fff, 0x8000, 0xffff, 0x10000} {
			vals = appendUniqueU64(vals, v)
		}
	default:
		// 32-bit signed/unsigned split (0x7fffffff / 0x80000000) + 64->32 truncation (0xffffffff / 0x100000000).
		for _, v := range []uint64{
			0x7fffffff, 0x80000000, 0x80000001,
			0xffffffff, 0x100000000, 0x100001000,
		} {
			vals = appendUniqueU64(vals, v)
		}
	}

	// Page-size & PMD hugepage boundaries (4K, 64K, 2MB, 512MB) + all-ones (-1).
	for _, v := range []uint64{
		0x1000, 0x10000, 0x200000, 0x20000000, ^uint64(0),
	} {
		vals = appendUniqueU64(vals, v)
	}

	if spec != nil {
		for _, th := range spec.Thresholds {
			if th > 0 {
				vals = appendUniqueU64(vals, th-1)
			}
			vals = appendUniqueU64(vals, th)
			vals = appendUniqueU64(vals, th+1)
			// Also include page-shifted sizes when threshold is a page order (e.g. order 11..13).
			if th <= 20 {
				vals = appendUniqueU64(vals, uint64(4096)<<th)
				vals = appendUniqueU64(vals, uint64(65536)<<th)
			}
		}
	}
	return trimU64(vals, 14)
}

// missingStateMutationValues targets uninitialized/skipped-state bugs across:
//   1. Conditional branches (clearing/toggling flag bits)
//   2. Loops (count/size = 0 or 1 to skip loop body)
//   3. Error-handling paths (out-of-range sizes / invalid flag combinations)
func missingStateMutationValues(ref ParamRef, spec *SiteSpec) []uint64 {
	hint := ""
	if spec != nil {
		hint = spec.MissingHint
	}
	var vals []uint64

	if ref.IsFlags {
		// 1. Branch-skipping: clear everything, clear each active bit, try single known bits.
		if hint == "" || hint == "branch" {
			vals = appendUniqueU64(vals, 0)
			for b := 0; b < 64; b++ {
				bit := uint64(1) << b
				if ref.OrigVal&bit != 0 {
					vals = appendUniqueU64(vals, ref.OrigVal&^bit)
				}
			}
			for _, fv := range ref.FlagVals {
				if len(vals) < 8 {
					vals = appendUniqueU64(vals, fv)
				}
			}
		}
		// 3. Error-path forcing: combine all known flags + inject undefined high flag bit.
		if hint == "" || hint == "error" {
			var allKnown uint64
			for _, fv := range ref.FlagVals {
				allKnown |= fv
			}
			if allKnown != 0 {
				vals = appendUniqueU64(vals, allKnown)
			}
			vals = appendUniqueU64(vals, ref.OrigVal|(uint64(1)<<30))
			vals = appendUniqueU64(vals, ^uint64(0))
		}
		return trimU64(vals, 12)
	}

	// 2. Loop-skipping: 0 and 1 iterations/bytes.
	if hint == "" || hint == "loop" {
		vals = appendUniqueU64(vals, 0)
		vals = appendUniqueU64(vals, 1)
	}
	// 1. Branch-skipping on scalar boolean/mode args.
	if hint == "" || hint == "branch" {
		if ref.OrigVal == 0 {
			vals = appendUniqueU64(vals, 1)
		} else {
			vals = appendUniqueU64(vals, 0)
		}
	}
	// 3. Error-path forcing: oversized / unaligned / negative requests.
	if (hint == "" || hint == "error") && !ref.IsLen {
		vals = appendUniqueU64(vals, 0x7fffffff)
		vals = appendUniqueU64(vals, 0x80000000)
		vals = appendUniqueU64(vals, ^uint64(0))
	}
	return trimU64(vals, 10)
}

// directionalSearchParam implements discrete gradient-like pruning & binary/doubling search:
//   - Prunes parameter intervals [p_a, p_b] where observed kernel resource values show Δr == 0
//     across all architectures (avoiding combinatorial explosion).
//   - Adaptively steps/bisects along directions where Δr moves toward target thresholds or
//     increases cross-architecture resource divergence.
func (c *Coordinator) directionalSearchParam(ctx context.Context, baseProg *prog.Prog, pp *ProbedParam) {
	if len(pp.Samples) < 2 {
		return
	}

	goals := []uint64{0x80000000}
	if c.cfg.SiteSpec != nil && len(c.cfg.SiteSpec.Thresholds) > 0 {
		goals = c.cfg.SiteSpec.Thresholds
	} else if c.cfg.SiteSpec != nil && c.cfg.SiteSpec.TargetBitwidth == 16 {
		goals = []uint64{0x8000}
	}

	scoreSample := func(s ObsSample) float64 {
		// Lower score = closer to triggering threshold or larger cross-arch divergence.
		bestDist := math.MaxFloat64
		var minV uint64 = ^uint64(0)
		var maxV uint64 = 0
		count := 0
		for _, v := range s.ArchObsVal {
			count++
			if v < minV {
				minV = v
			}
			if v > maxV {
				maxV = v
			}
			for _, g := range goals {
				d := math.Abs(float64(v) - float64(g))
				if d < bestDist {
					bestDist = d
				}
			}
		}
		if count == 0 {
			return math.MaxFloat64
		}
		spreadBonus := float64(maxV - minV)
		return bestDist - spreadBonus*2
	}

	// Check existing samples: prune flat intervals (Δr == 0 across all archs) and pick steepest pair.
	bestScore := math.MaxFloat64
	var bestS, prevS ObsSample
	foundSlope := false

	for i := 0; i < len(pp.Samples); i++ {
		sc := scoreSample(pp.Samples[i])
		if sc < bestScore {
			bestScore = sc
		}
		for j := i + 1; j < len(pp.Samples); j++ {
			a, b := pp.Samples[i], pp.Samples[j]
			if a.ParamVal == b.ParamVal {
				continue
			}
			if sameArchObs(a.ArchObsVal, b.ArchObsVal) {
				// Zero resource sensitivity across this interval -> prune!
				c.stats.PrunedIntervals.Add(1)
				continue
			}
			scA, scB := scoreSample(a), scoreSample(b)
			if scB < scA && (!foundSlope || scB <= bestScore) {
				prevS, bestS = a, b
				bestScore = scB
				foundSlope = true
			} else if scA < scB && (!foundSlope || scA <= bestScore) {
				prevS, bestS = b, a
				bestScore = scA
				foundSlope = true
			}
		}
	}
	if !foundSlope {
		return
	}

	// Step up to 5 adaptive iterations along the improving parameter direction (doubling then bisecting).
	curP := bestS.ParamVal
	prevP := prevS.ParamVal
	tested := make(map[uint64]bool, len(pp.Samples)+6)
	for _, s := range pp.Samples {
		tested[s.ParamVal] = true
	}

	for step := 0; step < 5 && ctx.Err() == nil; step++ {
		var nextP uint64
		if curP > prevP {
			delta := curP - prevP
			if ^uint64(0)-curP < delta {
				nextP = ^uint64(0)
			} else {
				nextP = curP + delta
			}
		} else if prevP > curP {
			delta := prevP - curP
			if delta >= curP {
				nextP = curP / 2
			} else {
				nextP = curP - delta
			}
		} else {
			break
		}
		nextP = maskToBitSize(nextP, pp.Ref.BitSize)
		if tested[nextP] {
			// Try midpoint bisection between prevP and curP.
			mid := prevP/2 + curP/2
			mid = maskToBitSize(mid, pp.Ref.BitSize)
			if tested[mid] {
				break
			}
			nextP = mid
		}
		tested[nextP] = true

		cand := baseProg.Clone()
		if !SetParamVal(cand, pp.Ref, nextP) || !c.validAcrossArchTargets(cand) {
			break
		}
		_, res, allHit := c.execForProbe(ctx, cand)
		if !allHit || res == nil {
			// Overshot valid domain -> bisect back toward curP on next iteration.
			prevP = nextP
			continue
		}
		sample := extractPrimaryObsSample(nextP, res)
		pp.Samples = append(pp.Samples, sample)
		if sameArchObs(sample.ArchObsVal, bestS.ArchObsVal) {
			c.stats.PrunedIntervals.Add(1)
			break
		}
		sc := scoreSample(sample)
		if sc < bestScore {
			prevP = curP
			curP = nextP
			bestS = sample
			bestScore = sc
		} else {
			// Passed optimal region -> bisect between curP and nextP.
			prevP = nextP
		}
	}
}

func sameArchObs(a, b map[string]uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || va != vb {
			return false
		}
	}
	return true
}
