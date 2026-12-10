package xarch

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/google/syzkaller/pkg/direct"
	"github.com/google/syzkaller/prog"
)

// ParamRole classifies how a syscall scalar/flag parameter affects the target site.
type ParamRole int

const (
	ParamInert             ParamRole = iota // neither loses target hit nor alters observed resource state
	ParamControlCritical                    // changing it loses target hit on >=1 arch -> pin original value
	ParamResourceSensitive                  // preserves target hit on all archs AND alters observed resource state
)

func (r ParamRole) String() string {
	switch r {
	case ParamControlCritical:
		return "control_critical"
	case ParamResourceSensitive:
		return "resource_sensitive"
	default:
		return "inert"
	}
}

// ParamRef uniquely addresses a mutable scalar/flag *prog.ConstArg within a *prog.Prog.
type ParamRef struct {
	CallIdx  int
	ArgSeq   int // ordinal index among mutable ConstArgs inside Calls[CallIdx]
	CallName string
	IsFlags  bool
	IsLen    bool
	BitSize  uint64
	FlagVals []uint64
	OrigVal  uint64
}

// ObsSample records one parameter value and the resulting per-arch primary ObsEvent value
// for directional/binary-search pruning.
type ObsSample struct {
	ParamVal   uint64
	ArchObsVal map[string]uint64
}

// ProbedParam holds single-parameter perturbation findings for one ParamRef.
type ProbedParam struct {
	Ref          ParamRef
	Role         ParamRole
	TriggerVals  []uint64            // values that preserved allHit and changed resource state
	ValidByArch  map[string][]uint64 // per-arch values that hit target on that specific architecture
	Samples      []ObsSample         // (paramVal -> per-arch obs.Val) pairs for directional pruning
}

// CoupledParamGroup is a 1-minimal set of parameters (extracted via Pairwise + Delta Debugging)
// that must change together to produce a new resource state transition.
type CoupledParamGroup struct {
	ParamIndices []int    // indices into SeedProfile.Params
	TriggerVals  []uint64 // corresponding parameter values
	ObsSignature string
}

// SeedProfile summarizes the minimized base seed and its dynamically mapped parameters.
type SeedProfile struct {
	BaseProg      *prog.Prog
	BaseObsKey    string
	Params        []ProbedParam
	CoupledGroups []CoupledParamGroup
}

// ExtractMutableParams collects all mutable scalar and flag ConstArgs in p
// (skipping fixed magic ConstType IDs, checksums, resource refs, and pointer contents).
func ExtractMutableParams(p *prog.Prog) []ParamRef {
	var out []ParamRef
	for cIdx, c := range p.Calls {
		seq := 0
		prog.ForeachArg(c, func(arg prog.Arg, _ *prog.ArgCtx) {
			ca, ok := arg.(*prog.ConstArg)
			if !ok || ca.Dir() == prog.DirOut {
				return
			}
			ref := ParamRef{
				CallIdx:  cIdx,
				ArgSeq:   seq,
				CallName: c.Meta.Name,
				BitSize:  ca.Type().TypeBitSize(),
				OrigVal:  ca.Val,
			}
			switch t := ca.Type().(type) {
			case *prog.FlagsType:
				ref.IsFlags = true
				ref.FlagVals = append([]uint64(nil), t.Vals...)
			case *prog.IntType:
			case *prog.LenType:
				ref.IsLen = true
			default:
				return
			}
			if ref.BitSize == 0 {
				ref.BitSize = 64
			}
			out = append(out, ref)
			seq++
		})
	}
	return out
}

// SetParamVal mutates a single addressed ConstArg on a cloned program, masked to its bit width.
func SetParamVal(p *prog.Prog, ref ParamRef, val uint64) bool {
	if ref.CallIdx < 0 || ref.CallIdx >= len(p.Calls) {
		return false
	}
	val = maskToBitSize(val, ref.BitSize)
	c := p.Calls[ref.CallIdx]
	seq := 0
	applied := false
	prog.ForeachArg(c, func(arg prog.Arg, _ *prog.ArgCtx) {
		ca, ok := arg.(*prog.ConstArg)
		if !ok || ca.Dir() == prog.DirOut {
			return
		}
		switch ca.Type().(type) {
		case *prog.FlagsType, *prog.IntType, *prog.LenType:
		default:
			return
		}
		if seq == ref.ArgSeq {
			ca.Val = val
			applied = true
		}
		seq++
	})
	return applied
}

// RestorePinnedParams restores all control-flow-critical parameters on a mutated clone
// if it still shares the same call layout as profile.BaseProg.
func RestorePinnedParams(p *prog.Prog, profile *SeedProfile) {
	if profile == nil || len(p.Calls) != len(profile.BaseProg.Calls) {
		return
	}
	for i := range p.Calls {
		if p.Calls[i].Meta.Name != profile.BaseProg.Calls[i].Meta.Name {
			return
		}
	}
	for _, pp := range profile.Params {
		if pp.Role == ParamControlCritical {
			SetParamVal(p, pp.Ref, pp.Ref.OrigVal)
		}
	}
}

func maskToBitSize(v uint64, bits uint64) uint64 {
	if bits >= 64 || bits == 0 {
		return v
	}
	return v & ((uint64(1) << bits) - 1)
}

// MinimizeTargetSeed removes redundant calls (back-to-front) while preserving target
// reachability across ALL architectures, drastically reducing parameter probing cost.
func (c *Coordinator) MinimizeTargetSeed(ctx context.Context, base *prog.Prog) *prog.Prog {
	cur := base.Clone()
	if len(cur.Calls) <= 1 {
		return cur
	}
	const maxMinTrials = 24
	trials := 0
	changed := false
	for idx := len(cur.Calls) - 1; idx >= 0 && len(cur.Calls) > 1 && trials < maxMinTrials; idx-- {
		if ctx.Err() != nil {
			break
		}
		cand := cur.Clone()
		cand.RemoveCall(idx)
		if !c.validAcrossArchTargets(cand) {
			continue
		}
		trials++
		_, results, allHit := c.execForProbe(ctx, cand)
		if allHit && results != nil {
			cur = cand
			changed = true
		}
	}
	if changed {
		c.stats.MinimizedSeeds.Add(1)
	}
	return cur
}

// ProbeSeedParams executes single-parameter perturbation followed by t=2 pairwise
// covering-array probing and 1-minimal Delta Debugging (ddmin) to map parameters to kernel resources.
func (c *Coordinator) ProbeSeedParams(ctx context.Context, minimized *prog.Prog) *SeedProfile {
	params := ExtractMutableParams(minimized)
	_, baseRes, baseAllHit := c.execForProbe(ctx, minimized)
	if !baseAllHit || baseRes == nil {
		return nil
	}
	baseKey := buildResourceStateKey(baseRes)
	baseSample := extractPrimaryObsSample(0, baseRes)

	profile := &SeedProfile{
		BaseProg:   minimized.Clone(),
		BaseObsKey: baseKey,
		Params:     make([]ProbedParam, len(params)),
	}
	seenObsKeys := map[string]bool{baseKey: true}

	// --- Phase 1: Single-parameter perturbation ---
	const maxProbedParams = 16
	for idx, ref := range params {
		pp := ProbedParam{
			Ref:         ref,
			Role:        ParamInert,
			ValidByArch: make(map[string][]uint64),
			Samples: []ObsSample{{
				ParamVal:   ref.OrigVal,
				ArchObsVal: baseSample.ArchObsVal,
			}},
		}
		for _, a := range c.archs {
			pp.ValidByArch[a.Name()] = []uint64{ref.OrigVal}
		}

		if idx >= maxProbedParams || ctx.Err() != nil {
			profile.Params[idx] = pp
			continue
		}

		probeVals := singleParamProbeValues(ref, c.cfg.SiteSpec)
		tested := 0
		anyAllHit := false
		changedObs := false

		for _, val := range probeVals {
			if val == ref.OrigVal || ctx.Err() != nil {
				continue
			}
			cand := minimized.Clone()
			if !SetParamVal(cand, ref, val) || !c.validAcrossArchTargets(cand) {
				continue
			}
			tested++
			_, res, allHit := c.execForProbe(ctx, cand)
			if res == nil {
				continue
			}
			// Track per-architecture valid values independently.
			for _, r := range res {
				if r.TargetHits > 0 {
					pp.ValidByArch[r.Arch] = appendUniqueU64(pp.ValidByArch[r.Arch], maskToBitSize(val, ref.BitSize))
				}
			}
			if !allHit {
				continue
			}
			anyAllHit = true
			pp.Samples = append(pp.Samples, extractPrimaryObsSample(maskToBitSize(val, ref.BitSize), res))
			obsKey := buildResourceStateKey(res)
			seenObsKeys[obsKey] = true
			if obsKey != baseKey {
				changedObs = true
				pp.TriggerVals = appendUniqueU64(pp.TriggerVals, maskToBitSize(val, ref.BitSize))
			}
		}

		if tested > 0 && !anyAllHit {
			pp.Role = ParamControlCritical
		} else if changedObs {
			pp.Role = ParamResourceSensitive
		}
		profile.Params[idx] = pp
	}

	// --- Phase 2: Pairwise (t=2) Combinatorial Probing + 1-Minimal Delta Debugging ---
	c.runPairwiseAndDeltaDebug(ctx, profile, seenObsKeys)
	c.stats.ProbedSeeds.Add(1)
	return profile
}

func (c *Coordinator) runPairwiseAndDeltaDebug(ctx context.Context, profile *SeedProfile, seenObsKeys map[string]bool) {
	// Select up to 6 non-pinned parameters for pairwise interaction testing.
	var candIndices []int
	var levels [][]uint64
	for i, pp := range profile.Params {
		if pp.Role == ParamControlCritical {
			continue
		}
		vals := pairwiseCandidateValues(pp, c.cfg.SiteSpec)
		if len(vals) < 2 {
			continue
		}
		candIndices = append(candIndices, i)
		levels = append(levels, vals)
		if len(candIndices) >= 6 {
			break
		}
	}
	if len(candIndices) < 2 {
		return
	}

	rows := GeneratePairwiseArray(levels, 24)
	for _, row := range rows {
		if ctx.Err() != nil {
			return
		}
		// Skip rows where <= 1 parameter differs from OrigVal (already covered in single-param phase).
		diffCount := 0
		for col, val := range row {
			if val != profile.Params[candIndices[col]].Ref.OrigVal {
				diffCount++
			}
		}
		if diffCount < 2 {
			continue
		}

		cand := profile.BaseProg.Clone()
		for col, val := range row {
			SetParamVal(cand, profile.Params[candIndices[col]].Ref, val)
		}
		if !c.validAcrossArchTargets(cand) {
			continue
		}

		_, res, allHit := c.execForProbe(ctx, cand)
		if !allHit || res == nil {
			continue
		}
		obsKey := buildResourceStateKey(res)
		if seenObsKeys[obsKey] {
			continue
		}
		seenObsKeys[obsKey] = true

		// Novel multi-parameter resource change observed -> run 1-minimal Delta Debugging!
		minIdx, minVals := c.deltaDebugMinimalCombo(ctx, profile, candIndices, row, obsKey)
		if len(minIdx) >= 2 {
			profile.CoupledGroups = append(profile.CoupledGroups, CoupledParamGroup{
				ParamIndices: minIdx,
				TriggerVals:  minVals,
				ObsSignature: obsKey,
			})
			for _, pIdx := range minIdx {
				if profile.Params[pIdx].Role == ParamInert {
					profile.Params[pIdx].Role = ParamResourceSensitive
				}
			}
			c.stats.CoupledGroupsFound.Add(1)
		}
	}
}

// deltaDebugMinimalCombo applies Zeller's ddmin reduction to isolate a 1-minimal
// subset of changed parameters whose simultaneous modification is required to sustain targetObsKey.
func (c *Coordinator) deltaDebugMinimalCombo(ctx context.Context, profile *SeedProfile,
	candIndices []int, row []uint64, targetObsKey string) ([]int, []uint64) {
	type change struct {
		pIdx int
		val  uint64
	}
	var active []change
	for col, val := range row {
		pIdx := candIndices[col]
		if val != profile.Params[pIdx].Ref.OrigVal {
			active = append(active, change{pIdx: pIdx, val: val})
		}
	}
	if len(active) <= 1 {
		return nil, nil
	}

	sustainsPhenomenon := func(subset []change) bool {
		if ctx.Err() != nil {
			return false
		}
		cand := profile.BaseProg.Clone()
		for _, ch := range subset {
			SetParamVal(cand, profile.Params[ch.pIdx].Ref, ch.val)
		}
		if !c.validAcrossArchTargets(cand) {
			return false
		}
		_, res, allHit := c.execForProbe(ctx, cand)
		if !allHit || res == nil {
			return false
		}
		return buildResourceStateKey(res) == targetObsKey
	}

	// Chunked ddmin followed by 1-minimal single-element sweep.
	n := 2
	for len(active) >= 2 {
		if n > len(active) {
			n = len(active)
		}
		reduced := false
		chunkSize := (len(active) + n - 1) / n
		for start := 0; start < len(active); start += chunkSize {
			end := start + chunkSize
			if end > len(active) {
				end = len(active)
			}
			// Complement: revert active[start:end] back to initial seed values.
			complement := make([]change, 0, len(active)-(end-start))
			complement = append(complement, active[:start]...)
			complement = append(complement, active[end:]...)
			if len(complement) >= 1 && sustainsPhenomenon(complement) {
				active = complement
				if n > 2 {
					n--
				}
				reduced = true
				break
			}
		}
		if !reduced {
			if n == len(active) {
				break
			}
			n *= 2
		}
	}

	outIdx := make([]int, len(active))
	outVal := make([]uint64, len(active))
	for i, ch := range active {
		outIdx[i] = ch.pIdx
		outVal[i] = ch.val
	}
	return outIdx, outVal
}

// GeneratePairwiseArray builds a compact 2-way (pairwise) covering array over parameter value levels
// using a deterministic greedy pair-coverage heuristic (Kuhn t=2 covering array).
func GeneratePairwiseArray(levels [][]uint64, maxRows int) [][]uint64 {
	k := len(levels)
	if k < 2 {
		return nil
	}
	type pairKey struct {
		c1, c2 int
		v1, v2 int
	}
	uncovered := make(map[pairKey]bool)
	for i := 0; i < k; i++ {
		for j := i + 1; j < k; j++ {
			for vi := range levels[i] {
				for vj := range levels[j] {
					uncovered[pairKey{i, j, vi, vj}] = true
				}
			}
		}
	}

	var rows [][]uint64
	for len(uncovered) > 0 && (maxRows <= 0 || len(rows) < maxRows) {
		rowIdx := make([]int, k)
		for i := range rowIdx {
			rowIdx[i] = -1
		}

		// Pick the first uncovered pair (with lowest column indices for determinism).
		var seedPair pairKey
		first := true
		for pk := range uncovered {
			if first || pk.c1 < seedPair.c1 || (pk.c1 == seedPair.c1 && pk.c2 < seedPair.c2) ||
				(pk.c1 == seedPair.c1 && pk.c2 == seedPair.c2 && pk.v1 < seedPair.v1) ||
				(pk.c1 == seedPair.c1 && pk.c2 == seedPair.c2 && pk.v1 == seedPair.v1 && pk.v2 < seedPair.v2) {
				seedPair = pk
				first = false
			}
		}
		rowIdx[seedPair.c1] = seedPair.v1
		rowIdx[seedPair.c2] = seedPair.v2

		// Greedily fill remaining columns to cover the maximum number of uncovered pairs.
		for col := 0; col < k; col++ {
			if rowIdx[col] != -1 {
				continue
			}
			bestV := 0
			bestGain := -1
			for v := range levels[col] {
				gain := 0
				for prev := 0; prev < k; prev++ {
					if rowIdx[prev] == -1 {
						continue
					}
					c1, v1, c2, v2 := prev, rowIdx[prev], col, v
					if c1 > c2 {
						c1, v1, c2, v2 = c2, v2, c1, v1
					}
					if uncovered[pairKey{c1, c2, v1, v2}] {
						gain++
					}
				}
				if gain > bestGain {
					bestGain = gain
					bestV = v
				}
			}
			rowIdx[col] = bestV
		}

		row := make([]uint64, k)
		for i, vi := range rowIdx {
			row[i] = levels[i][vi]
		}
		for i := 0; i < k; i++ {
			for j := i + 1; j < k; j++ {
				delete(uncovered, pairKey{i, j, rowIdx[i], rowIdx[j]})
			}
		}
		rows = append(rows, row)
	}
	return rows
}

func singleParamProbeValues(ref ParamRef, spec *SiteSpec) []uint64 {
	var vals []uint64
	if ref.IsFlags {
		vals = appendUniqueU64(vals, 0)
		// Enumerate clearing individual set bits and setting individual known flag bits (capped to 4).
		for _, fv := range ref.FlagVals {
			if fv != 0 && fv != ref.OrigVal && len(vals) < 5 {
				vals = appendUniqueU64(vals, fv)
				vals = appendUniqueU64(vals, ref.OrigVal|fv)
			}
		}
		if ref.OrigVal != 0 {
			lowBit := ref.OrigVal & (-ref.OrigVal)
			vals = appendUniqueU64(vals, ref.OrigVal&^lowBit)
		}
		return trimU64(vals, 5)
	}

	// Scalar / Len parameter probe values: zero, small delta, page/bitwidth critical point.
	vals = appendUniqueU64(vals, 0)
	vals = appendUniqueU64(vals, 1)
	if ref.OrigVal >= 0x1000 {
		vals = appendUniqueU64(vals, ref.OrigVal*2)
	} else {
		vals = appendUniqueU64(vals, 0x10000)
	}
	bw := 32
	if spec != nil && spec.TargetBitwidth > 0 {
		bw = spec.TargetBitwidth
	}
	if !ref.IsLen {
		if bw <= 32 {
			vals = appendUniqueU64(vals, 0x80000000)
		} else {
			vals = appendUniqueU64(vals, 0x100000000)
		}
	}
	return trimU64(vals, 4)
}

func pairwiseCandidateValues(pp ProbedParam, spec *SiteSpec) []uint64 {
	vals := []uint64{pp.Ref.OrigVal}
	for _, tv := range pp.TriggerVals {
		vals = appendUniqueU64(vals, tv)
	}
	if pp.Ref.IsFlags {
		vals = appendUniqueU64(vals, 0)
		for _, fv := range pp.Ref.FlagVals {
			if fv != 0 && len(vals) < 4 {
				vals = appendUniqueU64(vals, fv)
			}
		}
		return trimU64(vals, 3)
	}
	vals = appendUniqueU64(vals, 0)
	if !pp.Ref.IsLen {
		if spec != nil && spec.TargetBitwidth == 16 {
			vals = appendUniqueU64(vals, 0x8000)
		} else {
			vals = appendUniqueU64(vals, 0x80000000)
		}
	} else {
		vals = appendUniqueU64(vals, 0x10000)
	}
	return trimU64(vals, 3)
}

// execForProbe runs p across all architectures AND passes results through the
// full 3-tier oracle + stability confirmation so any bug hit during probing is captured.
func (c *Coordinator) execForProbe(ctx context.Context, p *prog.Prog) (VerdictTier, []*ArchResult, bool) {
	progBytes := p.Serialize()
	results := c.ExecuteAll(ctx, progBytes)
	if ctx.Err() != nil {
		return VerdictNone, nil, false
	}
	c.stats.TotalExecs.Add(1)
	c.stats.HeuristicExecs.Add(1)
	c.portability.Record(progBytes, results)

	for _, r := range results {
		if r == nil || r.DeserFailed {
			c.stats.DeserSkips.Add(1)
			return VerdictNone, nil, false
		}
	}
	combinedDist, allHit := c.recordExecutionMetrics(p, results)
	if !allHit {
		c.feedback.Observe(progBytes, results, VerdictNone, nil)
		return VerdictNone, results, false
	}

	tier, rep := c.evaluateAndConfirm(ctx, progBytes, results)
	if ctx.Err() != nil {
		return VerdictNone, nil, false
	}
	c.feedback.Observe(progBytes, results, tier, rep)
	c.handleVerdict(tier, rep, p, combinedDist, allHit)
	return tier, results, allHit
}

func (c *Coordinator) validAcrossArchTargets(p *prog.Prog) bool {
	raw := p.Serialize()
	for _, a := range c.archs {
		ap, err := a.Target().Deserialize(raw, prog.NonStrict)
		if err != nil || ap == nil || len(ap.Calls) == 0 {
			return false
		}
	}
	return true
}

func buildResourceStateKey(results []*ArchResult) string {
	var sb strings.Builder
	for _, r := range results {
		sb.WriteString(r.Arch)
		sb.WriteByte(':')
		if r.Crashed || r.Hanged {
			sb.WriteString("FAULT;")
			continue
		}
		events := append([]direct.ObsEvent(nil), r.ObsEvents...)
		sort.Slice(events, func(i, j int) bool {
			if events[i].ObsID != events[j].ObsID {
				return events[i].ObsID < events[j].ObsID
			}
			return events[i].Phase < events[j].Phase
		})
		for _, ev := range events {
			fmt.Fprintf(&sb, "%d/%d/0x%x/0x%x/0x%x,", ev.ObsID, ev.Phase, ev.Flags, ev.Val, ev.Aux)
		}
		sb.WriteByte(';')
	}
	return sb.String()
}

func extractPrimaryObsSample(paramVal uint64, results []*ArchResult) ObsSample {
	m := make(map[string]uint64, len(results))
	for _, r := range results {
		for _, ev := range r.ObsEvents {
			m[r.Arch] = ev.Val
			if ev.Phase == ObsPhasePostArch || ev.Phase == ObsPhaseArchOut {
				break
			}
		}
	}
	return ObsSample{ParamVal: paramVal, ArchObsVal: m}
}

func appendUniqueU64(slice []uint64, v uint64) []uint64 {
	for _, cur := range slice {
		if cur == v {
			return slice
		}
	}
	return append(slice, v)
}

func trimU64(slice []uint64, maxLen int) []uint64 {
	if len(slice) <= maxLen {
		return slice
	}
	return slice[:maxLen]
}
