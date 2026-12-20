package xarch

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/google/syzkaller/pkg/direct"
	"github.com/google/syzkaller/pkg/hash"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/prog"
)

// CoordinatorConfig tunes the cross-architecture synchronous fuzzing engine.
type CoordinatorConfig struct {
	Workdir          string
	CallFile         string    // optional SyzDirect inp_<xidx>.json
	SiteSpecPath     string    // optional JSON file specifying mismatch_type, thresholds, checkers
	SiteSpec         *SiteSpec // optional in-memory SiteSpec (loaded from SiteSpecPath if nil)
	HitIndex         uint32    // target kcov_mark_block index
	Workers          int       // concurrent synchronous multi-arch fuzz loops
	StabilityReruns  int       // reruns to confirm Tier 2/3 stability (default 2)
	MaxCorpus        int       // cap on in-memory corpus entries
	DisableHeuristic bool      // disable Phase-2 heuristic probing/mutation when true
	SeedDir            string    // optional directory of initial .prog seeds to replay first
	SeedOnly           bool      // stop cleanly after evaluating SeedDir (and optional Phase-2 on hits)
	RewriteLegacySeeds bool      // auto-rewrite legacy x86_64 syscalls (open/pipe/lstat/inotify_init/...) to asm-generic equivalents
	Logf               func(level int, msg string, args ...any)
}

type corpusEntry struct {
	prog     *prog.Prog
	minDist  uint32 // worst (max) distance across architectures to pull lagging archs closer
	weight   int
	isTarget bool         // true if all architectures hit hitIndex
	profile  *SeedProfile // optional Phase-2 parameter-to-resource profile
}

// Coordinator orchestrates synchronous multi-architecture execution across N
// heterogeneous ArchExecutors from inside a single syz-manager process.
type Coordinator struct {
	cfg     CoordinatorConfig
	archs   []ArchExecutor
	primary     ArchExecutor // reference prog.Target used for generation/mutation
	ct          *prog.ChoiceTable
	direct      *direct.Controller
	stats       Stats
	portability *PortabilityMonitor
	feedback    *PropertyFeedbackTracker

	mu              sync.RWMutex
	corpus          []*corpusEntry
	corpusHashes    map[hash.Sig]bool
	targetCorpus    []*corpusEntry // Phase B seeds: hit target on ALL architectures
	unprobedTargets []*corpusEntry // FIFO queue of new targetCorpus seeds awaiting Minimize+Probe+Heuristic
	probedSigs      map[hash.Sig]bool
	boostQueue      []*corpusEntry // Tier 2/3 high-priority seeds for semantic-mismatch escalation
	bestDistArch    map[string]uint32
	reportedSigs    map[string]bool
	noMutateCalls   map[int]bool
}

// NewCoordinator aligns syscalls across all architectures by name, builds the
// unified ChoiceTable & optional SyzDirect Controller, and prepares the 2-phase engine.
func NewCoordinator(cfg CoordinatorConfig, archs []ArchExecutor) (*Coordinator, error) {
	if len(archs) < 2 {
		return nil, fmt.Errorf("xarch: need at least 2 architectures, got %d", len(archs))
	}
	if cfg.SiteSpec == nil && cfg.SiteSpecPath != "" {
		spec, err := LoadSiteSpec(cfg.SiteSpecPath)
		if err != nil {
			return nil, fmt.Errorf("xarch: %w", err)
		}
		cfg.SiteSpec = spec
	}
	if cfg.SiteSpec != nil && cfg.HitIndex == 0 && cfg.SiteSpec.HitIndex != 0 {
		cfg.HitIndex = cfg.SiteSpec.HitIndex
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 4
	}
	if cfg.StabilityReruns <= 0 {
		cfg.StabilityReruns = 2
	}
	if cfg.MaxCorpus <= 0 {
		cfg.MaxCorpus = 4096
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Logf
	}

	// 1. Intersect enabled syscalls across all architectures BY SYSCALL NAME
	// (numeric syscall IDs differ across amd64, arm64, and riscv64).
	nameSets := make([]map[string]bool, len(archs))
	for i, a := range archs {
		nameSets[i] = a.EnabledCallNames()
	}
	commonNames := direct.IntersectSyscallsByName(nameSets)
	if removed := FilterCollidingSyscalls(archs, commonNames); len(removed) > 0 {
		cfg.Logf(0, "xarch: filtered %d NR-colliding legacy phantom syscalls: %v", len(removed), removed)
	}

	primary := archs[0]
	primaryTarget := primary.Target()
	enabledPrimary := make(map[*prog.Syscall]bool, len(commonNames))
	for name := range commonNames {
		if sc := primaryTarget.SyscallMap[name]; sc != nil {
			enabledPrimary[sc] = true
		}
	}
	if len(enabledPrimary) == 0 {
		return nil, fmt.Errorf("xarch: zero common enabled syscalls across architectures")
	}

	// Filter transitive resource dependencies on the primary target.
	enabledPrimary, _ = primaryTarget.TransitivelyEnabledCalls(enabledPrimary)
	ct := primaryTarget.BuildChoiceTable(nil, enabledPrimary)

	var dirCtrl *direct.Controller
	if cfg.CallFile != "" {
		var err error
		dirCtrl, err = direct.NewController(primaryTarget, cfg.CallFile, enabledPrimary, cfg.HitIndex)
		if err != nil {
			return nil, fmt.Errorf("xarch: init direct controller: %w", err)
		}
	}

	bestDist := make(map[string]uint32, len(archs))
	for _, a := range archs {
		bestDist[a.Name()] = direct.InvalidDist
	}

	c := &Coordinator{
		cfg:           cfg,
		archs:         archs,
		primary:       primary,
		ct:            ct,
		direct:        dirCtrl,
		portability:   NewPortabilityMonitor(25),
		feedback:      NewPropertyFeedbackTracker(cfg.SiteSpec, 25),
		corpusHashes:  make(map[hash.Sig]bool),
		probedSigs:    make(map[hash.Sig]bool),
		bestDistArch:  bestDist,
		reportedSigs:  make(map[string]bool),
		noMutateCalls: make(map[int]bool),
	}
	mtype := MismatchGeneric
	if cfg.SiteSpec != nil {
		mtype = cfg.SiteSpec.MismatchType
	}
	cfg.Logf(0, "xarch coordinator ready: archs=%d common_syscalls=%d directed=%v hitindex=%d mismatch_type=%s",
		len(archs), len(enabledPrimary), dirCtrl != nil, cfg.HitIndex, mtype)
	return c, nil
}

// Portability returns the live cross-arch execution portability monitor.
func (c *Coordinator) Portability() *PortabilityMonitor { return c.portability }

// Feedback returns the live static-analysis property feedback tracker.
func (c *Coordinator) Feedback() *PropertyFeedbackTracker { return c.feedback }

// Run launches the synchronous multi-arch fuzzing workers until ctx is canceled.
func (c *Coordinator) Run(ctx context.Context) {
	if c.cfg.SeedDir != "" {
		c.runSeedDir(ctx, c.cfg.SeedDir)
		c.logAndDumpStats()
		if c.cfg.SeedOnly || ctx.Err() != nil {
			return
		}
	}

	go c.statsLoop(ctx)

	var wg sync.WaitGroup
	for w := 0; w < c.cfg.Workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			rnd := rand.New(rand.NewSource(time.Now().UnixNano() + int64(workerID)*1_000_003))
			for {
				select {
				case <-ctx.Done():
					return
				default:
					c.fuzzOne(ctx, rnd)
				}
			}
		}(w)
	}
	wg.Wait()
}

func (c *Coordinator) runSeedDir(ctx context.Context, dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		c.cfg.Logf(0, "xarch: failed to read seed dir %s: %v", dir, err)
		return
	}
	var paths []string
	for _, e := range entries {
		if !e.IsDir() {
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		return
	}
	c.cfg.Logf(0, "xarch: replaying %d initial seeds from %s across %d architectures (workers=%d)...",
		len(paths), dir, len(c.archs), c.cfg.Workers)

	jobs := make(chan string, len(paths))
	for _, path := range paths {
		jobs <- path
	}
	close(jobs)

	var wg sync.WaitGroup
	workers := c.cfg.Workers
	if workers > len(paths) {
		workers = len(paths)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range jobs {
				if ctx.Err() != nil {
					return
				}
				raw, err := os.ReadFile(path)
				if err != nil || len(raw) == 0 {
					continue
				}
				c.EvaluateRawSeed(ctx, raw)
			}
		}()
	}
	wg.Wait()

	// If any initial seeds hit the target on all architectures and heuristic mode is enabled,
	// run Phase-2 on them before returning (or before entering the main fuzzing loop).
	if !c.cfg.DisableHeuristic && ctx.Err() == nil {
		for ctx.Err() == nil {
			entry := c.popUnprobedTarget()
			if entry == nil {
				break
			}
			profile := c.RunPhase2OnSeed(ctx, entry.prog)
			if profile != nil {
				c.mu.Lock()
				entry.prog = profile.BaseProg.Clone()
				entry.profile = profile
				c.mu.Unlock()
			}
		}
	}
	c.cfg.Logf(0, "xarch: finished replaying %d seeds from %s", len(paths), dir)
}

// EvaluateRawSeed broadcasts raw serialized prog bytes to all architectures without
// requiring pre-filtering, so cross-arch deserialization failures are also measured accurately.
func (c *Coordinator) EvaluateRawSeed(ctx context.Context, rawBytes []byte) (VerdictTier, *DiffReport) {
	if c.cfg.RewriteLegacySeeds {
		rawBytes, _ = RewriteLegacySyscallsText(rawBytes)
	}
	results := c.ExecuteAll(ctx, rawBytes)
	if ctx.Err() != nil {
		return VerdictNone, nil
	}
	c.stats.TotalExecs.Add(1)
	c.portability.Record(rawBytes, results)

	for _, r := range results {
		if r == nil || r.DeserFailed {
			c.stats.DeserSkips.Add(1)
			return VerdictNone, nil
		}
	}

	p, err := c.primary.Target().Deserialize(rawBytes, prog.NonStrict)
	if err != nil || p == nil || len(p.Calls) == 0 {
		return VerdictNone, nil
	}
	combinedDist, allHit := c.recordExecutionMetrics(p, results)
	tier, rep := c.evaluateAndConfirm(ctx, rawBytes, results)
	if ctx.Err() != nil {
		return VerdictNone, nil
	}
	c.feedback.Observe(rawBytes, results, tier, rep)
	c.handleVerdict(tier, rep, p, combinedDist, allHit)
	c.maybeAddToCorpus(p, combinedDist, allHit)
	return tier, rep
}

// ExecuteAll broadcasts the exact same serialized program to every architecture
// concurrently and waits for all results.
func (c *Coordinator) ExecuteAll(ctx context.Context, progBytes []byte) []*ArchResult {
	results := make([]*ArchResult, len(c.archs))
	var wg sync.WaitGroup
	wg.Add(len(c.archs))
	for i, arch := range c.archs {
		i, arch := i, arch
		go func() {
			defer wg.Done()
			results[i] = arch.Execute(ctx, progBytes)
		}()
	}
	wg.Wait()
	return results
}

// EvaluateProgram executes one program synchronously across all architectures,
// runs stability confirmation on Tier 2/3 divergences, updates two-phase queues,
// and returns the final verdict and report.
func (c *Coordinator) EvaluateProgram(ctx context.Context, p *prog.Prog, fromTargetPhase bool) (VerdictTier, *DiffReport) {
	progBytes := p.Serialize()
	results := c.ExecuteAll(ctx, progBytes)
	if ctx.Err() != nil {
		return VerdictNone, nil
	}
	c.stats.TotalExecs.Add(1)
	c.portability.Record(progBytes, results)

	// Abort if any architecture failed deserialization (arch-incompatible construct).
	for _, r := range results {
		if r == nil || r.DeserFailed {
			c.stats.DeserSkips.Add(1)
			return VerdictNone, nil
		}
	}

	// Update per-arch distance and SyzDirect controller feedback.
	combinedDist, allHit := c.recordExecutionMetrics(p, results)

	// Phase B rule (design doc): if a mutant derived from a Target Corpus seed
	// stops reaching the target boundary on any architecture, discard it.
	if fromTargetPhase && !allHit {
		c.feedback.Observe(progBytes, results, VerdictNone, nil)
		c.stats.TargetLossDrops.Add(1)
		return VerdictNone, nil
	}

	tier, rep := c.evaluateAndConfirm(ctx, progBytes, results)
	if ctx.Err() != nil {
		return VerdictNone, nil
	}
	c.feedback.Observe(progBytes, results, tier, rep)
	c.handleVerdict(tier, rep, p, combinedDist, allHit)

	// Add interesting / distance-improving / all-arch-hitting seeds to corpus.
	c.maybeAddToCorpus(p, combinedDist, allHit)
	return tier, rep
}

func (c *Coordinator) evaluateAndConfirm(ctx context.Context, progBytes []byte, results []*ArchResult) (VerdictTier, *DiffReport) {
	tier, rep := EvaluateWithSpec(progBytes, results, c.cfg.HitIndex, c.cfg.SiteSpec)
	// Confirm Tier 2 (ObsMismatch) and Tier 3 (SoftBoost) via reruns to filter flakiness.
	if tier == VerdictObsMismatch || tier == VerdictSoftBoost {
		stable := true
		for run := 0; run < c.cfg.StabilityReruns; run++ {
			if ctx.Err() != nil {
				return VerdictNone, nil
			}
			reRes := c.ExecuteAll(ctx, progBytes)
			reTier, _ := EvaluateWithSpec(progBytes, reRes, c.cfg.HitIndex, c.cfg.SiteSpec)
			if reTier != tier {
				stable = false
				break
			}
		}
		if !stable {
			c.stats.FlakyFiltered.Add(1)
			return VerdictNone, nil
		}
	}
	return tier, rep
}

func (c *Coordinator) handleVerdict(tier VerdictTier, rep *DiffReport, p *prog.Prog, combinedDist uint32, allHit bool) {
	switch tier {
	case VerdictHardCrash:
		c.stats.Tier1HardCrashes.Add(1)
		c.persistReportOnce(tier, rep)
	case VerdictObsMismatch:
		c.stats.Tier2ObsMismatch.Add(1)
		c.persistReportOnce(tier, rep)
		c.addBoostSeed(p, combinedDist, allHit)
	case VerdictSoftBoost:
		c.stats.Tier3SoftBoosts.Add(1)
		c.addBoostSeed(p, combinedDist, allHit)
	}
}

// RunPhase2OnSeed executes the full Phase-2 difference-oriented pipeline
// (Minimize -> Dynamic Param-Resource Probing + Pairwise/ddmin -> Typed Heuristic Mutation)
// on a target-hitting seed and returns its learned SeedProfile.
func (c *Coordinator) RunPhase2OnSeed(ctx context.Context, seed *prog.Prog) *SeedProfile {
	minProg := c.MinimizeTargetSeed(ctx, seed)
	profile := c.ProbeSeedParams(ctx, minProg)
	if profile != nil {
		c.RunHeuristicCampaign(ctx, profile)
	}
	return profile
}

func (c *Coordinator) fuzzOne(ctx context.Context, rnd *rand.Rand) {
	// Phase-2 difference-oriented pipeline: prioritize newly discovered targetCorpus seeds
	// for Minimize -> Param-Resource Probing -> Typed Heuristic Mutation.
	if !c.cfg.DisableHeuristic {
		if entry := c.popUnprobedTarget(); entry != nil {
			profile := c.RunPhase2OnSeed(ctx, entry.prog)
			if profile != nil {
				c.mu.Lock()
				entry.prog = profile.BaseProg.Clone()
				entry.profile = profile
				c.mu.Unlock()
			}
			return
		}
	}

	p, fromTargetPhase := c.nextProgram(rnd)
	if p == nil {
		return
	}
	c.EvaluateProgram(ctx, p, fromTargetPhase)
}

func (c *Coordinator) nextProgram(rnd *rand.Rand) (*prog.Prog, bool) {
	target := c.primary.Target()

	// 1. Prioritize Tier 2/3 boosted seeds (40% when non-empty) to escalate semantic mismatches.
	if boosted := c.popOrSampleBoost(rnd); boosted != nil && rnd.Intn(100) < 40 {
		m := boosted.prog.Clone()
		m.Mutate(rnd, prog.RecommendedCalls, c.ct, c.noMutateCalls, c.corpusProgs())
		RestorePinnedParams(m, boosted.profile)
		return m, boosted.isTarget
	}

	// 2. Phase B: once we have seeds hitting the target on ALL archs, spend 50% effort mutating them
	// while keeping control-flow-critical parameters pinned.
	if tSeed := c.sampleTargetSeed(rnd); tSeed != nil && rnd.Intn(100) < 50 {
		m := tSeed.prog.Clone()
		m.Mutate(rnd, prog.RecommendedCalls, c.ct, c.noMutateCalls, c.corpusProgs())
		RestorePinnedParams(m, tSeed.profile)
		return m, true
	}

	// 3. Phase A: mutate existing corpus weighted by distance, or generate new directed seed.
	if base := c.sampleCorpusSeed(rnd); base != nil && rnd.Intn(100) < 80 {
		m := base.prog.Clone()
		m.Mutate(rnd, prog.RecommendedCalls, c.ct, c.noMutateCalls, c.corpusProgs())
		RestorePinnedParams(m, base.profile)
		return m, base.isTarget
	}

	if c.direct != nil {
		tcall, rcall := c.direct.SelectCallPair(rnd)
		return target.GenerateDirected(rnd, prog.RecommendedCalls, c.ct, tcall, rcall), false
	}
	return target.Generate(rnd, prog.RecommendedCalls, c.ct), false
}

func (c *Coordinator) recordExecutionMetrics(p *prog.Prog, results []*ArchResult) (uint32, bool) {
	allHit := true
	var worstDist uint32 = 0
	anyValidDist := false
	mergedHits := make(direct.ProgHitCounts)

	c.mu.Lock()
	for _, r := range results {
		if r.TargetHits == 0 {
			allHit = false
		}
		if r.MinDist != direct.InvalidDist {
			anyValidDist = true
			if r.MinDist > worstDist {
				worstDist = r.MinDist
			}
			if r.MinDist < c.bestDistArch[r.Arch] {
				c.bestDistArch[r.Arch] = r.MinDist
			}
		}
		for xidx, cnt := range r.AllHits {
			item := mergedHits[xidx]
			item.Count += cnt
			mergedHits[xidx] = item
		}
	}
	c.mu.Unlock()

	combinedDist := direct.InvalidDist
	if anyValidDist {
		combinedDist = worstDist
	}
	if allHit {
		c.stats.AllArchHits.Add(1)
	}
	if c.direct != nil {
		c.direct.RecordFeedback(p, direct.CallFeedback{
			MinDist:   combinedDist,
			HitCounts: mergedHits,
		})
	}
	return combinedDist, allHit
}

func (c *Coordinator) maybeAddToCorpus(p *prog.Prog, dist uint32, allHit bool) {
	sig := hash.Hash(p.Serialize())
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.corpusHashes[sig] {
		return
	}
	if len(c.corpus) >= c.cfg.MaxCorpus && !allHit {
		return
	}
	if len(c.corpus) >= 64 && !allHit && dist == direct.InvalidDist {
		return
	}
	entry := &corpusEntry{
		prog:     p.Clone(),
		minDist:  dist,
		weight:   direct.ProgWeight(dist),
		isTarget: allHit,
	}
	c.corpusHashes[sig] = true
	c.corpus = append(c.corpus, entry)
	if allHit {
		c.targetCorpus = append(c.targetCorpus, entry)
		if !c.probedSigs[sig] && len(c.unprobedTargets) < 64 {
			c.probedSigs[sig] = true
			c.unprobedTargets = append(c.unprobedTargets, entry)
		}
	}
}

func (c *Coordinator) popUnprobedTarget() *corpusEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.unprobedTargets) == 0 {
		return nil
	}
	entry := c.unprobedTargets[0]
	c.unprobedTargets[0] = nil
	c.unprobedTargets = c.unprobedTargets[1:]
	return entry
}

func (c *Coordinator) addBoostSeed(p *prog.Prog, dist uint32, allHit bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.boostQueue) >= 256 {
		c.boostQueue = c.boostQueue[1:]
	}
	c.boostQueue = append(c.boostQueue, &corpusEntry{
		prog:     p.Clone(),
		minDist:  dist,
		weight:   direct.ProgWeight(dist) * 4,
		isTarget: allHit,
	})
}

func (c *Coordinator) popOrSampleBoost(rnd *rand.Rand) *corpusEntry {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.boostQueue) == 0 {
		return nil
	}
	return c.boostQueue[rnd.Intn(len(c.boostQueue))]
}

func (c *Coordinator) sampleTargetSeed(rnd *rand.Rand) *corpusEntry {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.targetCorpus) == 0 {
		return nil
	}
	return c.targetCorpus[rnd.Intn(len(c.targetCorpus))]
}

func (c *Coordinator) sampleCorpusSeed(rnd *rand.Rand) *corpusEntry {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.corpus) == 0 {
		return nil
	}
	totalW := 0
	for _, e := range c.corpus {
		totalW += e.weight
	}
	if totalW <= 0 {
		return c.corpus[rnd.Intn(len(c.corpus))]
	}
	pick := rnd.Intn(totalW)
	for _, e := range c.corpus {
		if e.weight > pick {
			return e
		}
		pick -= e.weight
	}
	return c.corpus[len(c.corpus)-1]
}

func (c *Coordinator) corpusProgs() []*prog.Prog {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]*prog.Prog, len(c.corpus))
	for i, e := range c.corpus {
		out[i] = e.prog
	}
	return out
}

func (c *Coordinator) persistReportOnce(tier VerdictTier, rep *DiffReport) {
	if rep == nil {
		return
	}
	key := rep.Tier + "|" + rep.Reason
	c.mu.Lock()
	if c.reportedSigs[key] {
		c.mu.Unlock()
		return
	}
	c.reportedSigs[key] = true
	c.mu.Unlock()

	path, err := SaveDiffReport(c.cfg.Workdir, tier, rep)
	if err != nil {
		c.cfg.Logf(0, "xarch: failed to save %s report: %v", tier, err)
		return
	}
	attrCat := ""
	if rep.Attribution != nil {
		attrCat = " (" + rep.Attribution.Category + ")"
	}
	c.cfg.Logf(0, "xarch: [%s]%s %s -> saved %s", tier, attrCat, rep.Reason, path)
}

func (c *Coordinator) statsLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			c.logAndDumpStats()
			return
		case <-ticker.C:
			c.logAndDumpStats()
		}
	}
}

func (c *Coordinator) logAndDumpStats() {
	c.mu.RLock()
	dists := make(map[string]uint32, len(c.bestDistArch))
	for k, v := range c.bestDistArch {
		dists[k] = v
	}
	corpusN := len(c.corpus)
	targetN := len(c.targetCorpus)
	boostN := len(c.boostQueue)
	c.mu.RUnlock()

	portSnap := c.portability.Snapshot()
	fbSnap := c.feedback.Snapshot()

	c.cfg.Logf(0, "xarch stats: execs=%d heur_execs=%d all_hit=%d corpus=%d target=%d min=%d probed=%d coupled=%d pruned=%d boost=%d tier1=%d tier2=%d tier3=%d flaky=%d nonport=%.1f%% dist=%v",
		c.stats.TotalExecs.Load(),
		c.stats.HeuristicExecs.Load(),
		c.stats.AllArchHits.Load(),
		corpusN, targetN,
		c.stats.MinimizedSeeds.Load(),
		c.stats.ProbedSeeds.Load(),
		c.stats.CoupledGroupsFound.Load(),
		c.stats.PrunedIntervals.Load(),
		boostN,
		c.stats.Tier1HardCrashes.Load(),
		c.stats.Tier2ObsMismatch.Load(),
		c.stats.Tier3SoftBoosts.Load(),
		c.stats.FlakyFiltered.Load(),
		portSnap.NonPortableRatePct,
		dists,
	)

	if c.cfg.Workdir != "" {
		snapshot := map[string]any{
			"total_execs":              c.stats.TotalExecs.Load(),
			"heuristic_execs":          c.stats.HeuristicExecs.Load(),
			"all_arch_hits":            c.stats.AllArchHits.Load(),
			"deser_skips":              c.stats.DeserSkips.Load(),
			"target_loss_drops":        c.stats.TargetLossDrops.Load(),
			"minimized_seeds":          c.stats.MinimizedSeeds.Load(),
			"probed_seeds":             c.stats.ProbedSeeds.Load(),
			"coupled_groups_found":     c.stats.CoupledGroupsFound.Load(),
			"pruned_intervals":         c.stats.PrunedIntervals.Load(),
			"tier1_hard_crashes":       c.stats.Tier1HardCrashes.Load(),
			"tier2_obs_mismatch":       c.stats.Tier2ObsMismatch.Load(),
			"tier3_soft_boosts":        c.stats.Tier3SoftBoosts.Load(),
			"flaky_filtered":           c.stats.FlakyFiltered.Load(),
			"corpus_size":              corpusN,
			"target_corpus_size":       targetN,
			"best_dist_per_arch":       dists,
			"non_portable_rate_pct":    portSnap.NonPortableRatePct,
			"portability_categories":   portSnap.CategoryCounts,
			"property_feedback_counts": fbSnap.Counts,
		}
		if data, err := json.MarshalIndent(snapshot, "", "  "); err == nil {
			_ = os.WriteFile(filepath.Join(c.cfg.Workdir, "xarch_stats.json"), data, 0644)
		}
		_ = c.portability.Save(c.cfg.Workdir)
		_ = c.feedback.Save(c.cfg.Workdir)
		if c.direct != nil {
			if data, err := c.direct.DumpHitLogJSON(); err == nil {
				_ = os.WriteFile(filepath.Join(c.cfg.Workdir, "hitLog.json"), data, 0644)
			}
		}
	}
}
