package xarch

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/pkg/direct"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/prog"
)

func makeHeuristicMocks(t *testing.T, handler func(arch string, p *prog.Prog) *ArchResult) []*mockArchExec {
	t.Helper()
	archs := []string{"amd64", "arm64", "riscv64"}
	mocks := make([]*mockArchExec, 0, len(archs))
	for _, a := range archs {
		tgt, err := prog.GetTarget("linux", a)
		if err != nil {
			t.Fatalf("GetTarget(linux/%s): %v", a, err)
		}
		enabled := map[string]bool{
			"memfd_create": true,
			"fallocate":    true,
			"ftruncate":    true,
			"write":        true,
			"close":        true,
		}
		mocks = append(mocks, &mockArchExec{
			name:    a,
			target:  tgt,
			enabled: enabled,
			handler: func(arch string, p *prog.Prog, _ int) *ArchResult {
				return handler(arch, p)
			},
		})
	}
	return mocks
}

func extractCallConstArgs(c *prog.Call) []uint64 {
	var vals []uint64
	prog.ForeachArg(c, func(arg prog.Arg, _ *prog.ArgCtx) {
		ca, ok := arg.(*prog.ConstArg)
		if !ok || ca.Dir() == prog.DirOut {
			return
		}
		switch ca.Type().(type) {
		case *prog.FlagsType, *prog.IntType, *prog.LenType:
			vals = append(vals, ca.Val)
		}
	})
	return vals
}

func TestPhase2MinimizeProbePairwiseDDMinAndWidthSignHeuristic(t *testing.T) {
	dir := t.TempDir()
	specPath := filepath.Join(dir, "site_spec.json")
	specJSON := `{
  "name": "fallocate_32bit_sign_truncation",
  "hit_index": 7,
  "mismatch_type": "width_sign",
  "target_bitwidth": 32,
  "signedness": true,
  "thresholds": [2147483648],
  "checkers": [
    {
      "obs_id": 42,
      "phase": "post",
      "field": "val",
      "op": "signed_ge_zero",
      "require_present": true
    }
  ]
}`
	if err := os.WriteFile(specPath, []byte(specJSON), 0644); err != nil {
		t.Fatal(err)
	}

	// Simulated cross-arch kernel behavior:
	// - Reaching target hitIndex=7 requires memfd_create(flags == 1) AND a subsequent fallocate call.
	//   -> memfd_create.flags is Control-Flow Critical (Pinned)!
	// - Inside fallocate(fd, mode, offset, len):
	//   * offset changes obs slightly ONLY when BOTH mode != 0 AND len == 0x80000000 (coupled gated path!),
	//     OR len directly scales obs.Val = len >> 12 when mode != 0.
	//   * On riscv64 ONLY: when mode != 0 AND int32(uint32(len)) < 0 (e.g. len == 0x80000000),
	//     32-bit sign extension produces negative obs.Val = 0xffffffffffff8000 (violating signed_ge_zero checker!).
	mocks := makeHeuristicMocks(t, func(arch string, p *prog.Prog) *ArchResult {
		hasValidMemfd := false
		var fallocArgs []uint64
		calls := make([]CallOutcome, len(p.Calls))
		for i, c := range p.Calls {
			calls[i] = CallOutcome{CallName: c.Meta.Name, Errno: 0, RetVal: 0}
			cargs := extractCallConstArgs(c)
			if c.Meta.Name == "memfd_create" && len(cargs) >= 1 && cargs[0] == 1 {
				hasValidMemfd = true
			}
			if c.Meta.Name == "fallocate" && len(cargs) >= 3 {
				fallocArgs = cargs
			}
		}

		if !hasValidMemfd || fallocArgs == nil {
			return &ArchResult{
				Arch:       arch,
				Status:     queue.Success,
				MinDist:    50,
				TargetHits: 0,
				Calls:      calls,
			}
		}

		mode, _, length := fallocArgs[0], fallocArgs[1], fallocArgs[2]
		obsVal := uint64(1)
		// Gated resource path: only when mode != 0 AND length >= 0x10000 does obsVal change!
		if mode != 0 && length >= 0x10000 {
			obsVal = length >> 12
			if arch == "riscv64" && uint32(length) >= 0x80000000 {
				// Simulated 32->64 sign-extension mismatch on riscv64!
				obsVal = uint64(int64(int32(uint32(length))))
			}
		}

		return &ArchResult{
			Arch:       arch,
			Status:     queue.Success,
			MinDist:    0,
			TargetHits: 1,
			AllHits:    map[uint32]uint32{7: 1},
			Calls:      calls,
			ObsEvents: []direct.ObsEvent{
				{ObsID: 42, Phase: ObsPhasePostArch, Val: obsVal, Aux: mode},
			},
		}
	})

	coord, err := NewCoordinator(CoordinatorConfig{
		Workdir:         dir,
		SiteSpecPath:    specPath,
		Workers:         1,
		StabilityReruns: 1,
		Logf:            func(int, string, ...any) {},
	}, asExecutors(mocks))
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	// Build a noisy 5-call seed (with 3 redundant ftruncate/close calls) where fallocate starts benign (mode=0, len=0x1000).
	const noisySeedText = `r0 = memfd_create(&(0x7f0000000000)='a\x00', 0x1)
ftruncate(r0, 0x2000)
fallocate(r0, 0x0, 0x1000, 0x1000)
ftruncate(r0, 0x4000)
close(r0)
`
	seed, err := mocks[0].Target().Deserialize([]byte(noisySeedText), prog.NonStrict)
	if err != nil {
		t.Fatalf("Deserialize noisy seed: %v", err)
	}

	ctx := context.Background()
	profile := coord.RunPhase2OnSeed(ctx, seed)
	if profile == nil {
		t.Fatalf("expected non-nil SeedProfile")
	}

	// 1. Verify Call Minimization stripped the 3 redundant ftruncate/close calls (5 -> 2 calls).
	if len(profile.BaseProg.Calls) != 2 {
		t.Fatalf("expected minimized seed to have 2 calls, got %d:\n%s",
			len(profile.BaseProg.Calls), string(profile.BaseProg.Serialize()))
	}
	if coord.stats.MinimizedSeeds.Load() != 1 {
		t.Fatalf("expected MinimizedSeeds=1, got %d", coord.stats.MinimizedSeeds.Load())
	}

	// 2. Verify memfd_create.flags (param 0) was identified as Control-Flow Critical and gets restored!
	if len(profile.Params) < 4 {
		t.Fatalf("expected >=4 mutable params on minimized seed, got %d", len(profile.Params))
	}
	if profile.Params[0].Role != ParamControlCritical {
		t.Fatalf("expected memfd_create.flags to be ParamControlCritical, got %s", profile.Params[0].Role)
	}
	tampered := profile.BaseProg.Clone()
	SetParamVal(tampered, profile.Params[0].Ref, 0)
	RestorePinnedParams(tampered, profile)
	if extractCallConstArgs(tampered.Calls[0])[0] != 1 {
		t.Fatalf("RestorePinnedParams failed to restore pinned control-flow parameter")
	}

	// 3. Verify Pairwise (t=2) + Delta Debugging (ddmin) isolated the 2-param coupled group (mode, len)
	//    while dropping the irrelevant 'offset' parameter!
	if len(profile.CoupledGroups) == 0 {
		t.Fatalf("expected Pairwise + ddmin to discover coupled (mode, len) group")
	}
	found2Minimal := false
	for _, g := range profile.CoupledGroups {
		if len(g.ParamIndices) == 2 {
			found2Minimal = true
		}
	}
	if !found2Minimal {
		t.Fatalf("expected 1-minimal coupled group of size 2, got %+v", profile.CoupledGroups)
	}

	// 4. Verify Phase-2 width_sign heuristic campaign triggered the 0x80000000 riscv64 sign-extension
	//    Checker violation (TIER2_OBS_MISMATCH) and persisted an attributed report!
	if coord.stats.Tier2ObsMismatch.Load() == 0 {
		t.Fatalf("expected width_sign heuristic campaign to trigger Tier2 checker violation")
	}
	entries, err := os.ReadDir(filepath.Join(dir, "xarch_reports", "tier2_obs_mismatch"))
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected saved tier2_obs_mismatch report, err=%v", err)
	}
	repBytes, err := os.ReadFile(filepath.Join(dir, "xarch_reports", "tier2_obs_mismatch", entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	repText := string(repBytes)
	if !containsAll(repText, "arch_specific_producer_mismatch", "riscv64", "failed checker") {
		t.Fatalf("unexpected attribution in report:\n%s", repText)
	}
}

func TestMissingStateAndAttributionEdgeCases(t *testing.T) {
	spec := &SiteSpec{
		Name:         "missing_cleanup_state",
		HitIndex:     3,
		MismatchType: MismatchMissingState,
		MissingHint:  "branch",
		Checkers: []ObsCheckerSpec{
			{ObsID: 9, Phase: "post", Field: "non_null", RequirePresent: true},
		},
	}

	// Case A: Single arch crashes while all monitored Checkers pass -> NeedsLLMReview = true!
	resCrashValidObs := []*ArchResult{
		{
			Arch: "amd64", Status: queue.Success, TargetHits: 1,
			Calls:     []CallOutcome{{CallName: "ftruncate", Errno: 0, RetVal: 0}},
			ObsEvents: []direct.ObsEvent{{ObsID: 9, Phase: ObsPhasePostArch, Flags: ObsFlagIsAligned, Val: 1}},
		},
		{
			Arch: "arm64", Status: queue.Crashed, Crashed: true, CrashTitle: "KASAN: slab-use-after-free", TargetHits: 1,
			Calls:     []CallOutcome{{CallName: "ftruncate", Errno: 0, RetVal: 0}},
			ObsEvents: []direct.ObsEvent{{ObsID: 9, Phase: ObsPhasePostArch, Flags: ObsFlagIsAligned, Val: 1}},
		},
		{
			Arch: "riscv64", Status: queue.Success, TargetHits: 1,
			Calls:     []CallOutcome{{CallName: "ftruncate", Errno: 0, RetVal: 0}},
			ObsEvents: []direct.ObsEvent{{ObsID: 9, Phase: ObsPhasePostArch, Flags: ObsFlagIsAligned, Val: 1}},
		},
	}
	tier, rep := EvaluateWithSpec([]byte("ftruncate()"), resCrashValidObs, 3, spec)
	if tier != VerdictHardCrash || rep == nil || rep.Attribution == nil {
		t.Fatalf("expected Tier1 crash with attribution, got tier=%v rep=%+v", tier, rep)
	}
	if !rep.Attribution.NeedsLLMReview || rep.Attribution.Category != "candidate_state_unobserved_needs_llm" {
		t.Fatalf("expected candidate_state_unobserved_needs_llm with NeedsLLMReview=true, got %+v", rep.Attribution)
	}

	// Case B: All archs hit target & pass Checkers, but scalar RetVal diverges on one arch
	// (while address-returning mmap RetVal differences are ignored!) -> consumer-side mismatch!
	resRetValDiff := []*ArchResult{
		{
			Arch: "amd64", Status: queue.Success, TargetHits: 1,
			Calls: []CallOutcome{
				{CallName: "mmap", Errno: 0, RetVal: 0x7f0000100000},
				{CallName: "write", Errno: 0, RetVal: 64},
			},
			ObsEvents: []direct.ObsEvent{{ObsID: 9, Phase: ObsPhasePostArch, Flags: ObsFlagIsAligned, Val: 1}},
		},
		{
			Arch: "arm64", Status: queue.Success, TargetHits: 1,
			Calls: []CallOutcome{
				{CallName: "mmap", Errno: 0, RetVal: 0xffff80100000}, // legitimate arch VMA diff -> must be ignored!
				{CallName: "write", Errno: 0, RetVal: 64},
			},
			ObsEvents: []direct.ObsEvent{{ObsID: 9, Phase: ObsPhasePostArch, Flags: ObsFlagIsAligned, Val: 1}},
		},
		{
			Arch: "riscv64", Status: queue.Success, TargetHits: 1,
			Calls: []CallOutcome{
				{CallName: "mmap", Errno: 0, RetVal: 0x3f0000100000},
				{CallName: "write", Errno: 0, RetVal: 32}, // actual scalar retval divergence!
			},
			ObsEvents: []direct.ObsEvent{{ObsID: 9, Phase: ObsPhasePostArch, Flags: ObsFlagIsAligned, Val: 1}},
		},
	}
	tier2, rep2 := EvaluateWithSpec([]byte("mmap()\nwrite()"), resRetValDiff, 3, spec)
	if tier2 != VerdictSoftBoost || rep2 == nil || rep2.Attribution == nil {
		t.Fatalf("expected VerdictSoftBoost for write retval divergence, got tier=%v", tier2)
	}
	if rep2.Attribution.Side != "consumer" || rep2.Attribution.Category != "arch_specific_consumer_mismatch" {
		t.Fatalf("expected consumer-side attribution, got %+v", rep2.Attribution)
	}

	// Case C: All archs crash with DIFFERENT fault modes -> multi_arch_divergent_fault.
	resMultiFault := []*ArchResult{
		{Arch: "amd64", Status: queue.Crashed, Crashed: true, CrashTitle: "BUG: unable to handle page fault", TargetHits: 1},
		{Arch: "arm64", Status: queue.Hanged, Hanged: true, TargetHits: 1},
		{Arch: "riscv64", Status: queue.Crashed, Crashed: true, CrashTitle: "WARNING in mm/mprotect.c", TargetHits: 1},
	}
	tier3, rep3 := EvaluateWithSpec([]byte("mprotect()"), resMultiFault, 3, nil)
	if tier3 != VerdictHardCrash || rep3.Attribution == nil || rep3.Attribution.Category != "multi_arch_divergent_fault" {
		t.Fatalf("expected multi_arch_divergent_fault, got %+v", rep3.Attribution)
	}
}

func TestStaticAnalyzer4StateCheckersAndResourceObsBridge(t *testing.T) {
	// 1. 32-bit WS truncation checker (FitsUnsignedBits(val, 32)) must return:
	//    - not_applicable on 64-bit amd64/arm64/riscv64
	//    - violated on 32-bit arm when val == 0x140000000 (>4GB)
	//    - satisfied on 32-bit arm when val == 0x40000000
	//    - missing_input on 32-bit arm when targetHit==true but ObsEvent was absent
	wsSpec := &SiteSpec{
		RowNo:        300,
		Engine:       "WS",
		MismatchType: MismatchWidthSign,
		Applicability: &ApplicabilitySpec{
			Archs:       []string{"arm"},
			PointerBits: 32,
		},
		Checkers: []ObsCheckerSpec{
			{
				ID:             "primary:fits_unsigned_32",
				ObsID:          1,
				Phase:          "pre",
				Field:          "val",
				Op:             "fits_unsigned_bits",
				RHS:            32,
				RequirePresent: true,
			},
		},
		SoftAdvisories: []string{"advisory: check caller bounds"},
	}

	if v, _ := wsSpec.Checkers[0].CheckEvents4("amd64", []direct.ObsEvent{{ObsID: 1, Phase: ObsPhasePreArch, Val: 0x140000000}}, true, wsSpec.Applicability); v != CheckerNotApplicable {
		t.Fatalf("expected not_applicable on 64-bit amd64, got %s", v)
	}
	if v, _ := wsSpec.Checkers[0].CheckEvents4("arm", nil, true, wsSpec.Applicability); v != CheckerMissingInput {
		t.Fatalf("expected missing_input on arm without obs, got %s", v)
	}
	if v, _ := wsSpec.Checkers[0].CheckEvents4("arm", []direct.ObsEvent{{ObsID: 1, Phase: ObsPhasePreArch, Val: 0x40000000}}, true, wsSpec.Applicability); v != CheckerSatisfied {
		t.Fatalf("expected satisfied on arm with 1GB addr, got %s", v)
	}
	if v, _ := wsSpec.Checkers[0].CheckEvents4("arm", []direct.ObsEvent{{ObsID: 1, Phase: ObsPhasePreArch, Val: 0x140000000}}, true, wsSpec.Applicability); v != CheckerViolated {
		t.Fatalf("expected violated on arm with 5GB addr, got %s", v)
	}

	// 2. Plug a static_analyzer go_checkers EvalRow00186-style CustomEval (riscv pud_leaf EC bug)
	//    via ObsBindings -> BuildResourceObs -> EvaluateWithSpec!
	ecSpec := &SiteSpec{
		RowNo:        186,
		Engine:       "EC",
		MismatchType: MismatchMissingState,
		ObsBindings: []ObsBinding{
			{ObsID: 5, Phase: "post", Field: "Flags", Key: "pud_leaf"},
		},
		CustomEval: func(obs ResourceObsSnapshot) ResourceCheckResult {
			fam, _ := CanonicalArch(obs.Arch)
			if fam != "riscv" {
				return ResourceCheckResult{RowNo: 186, Verdict: CheckerNotApplicable}
			}
			v, ok := obs.Flags["pud_leaf"]
			if !ok {
				return ResourceCheckResult{RowNo: 186, Verdict: CheckerMissingInput, MissingInputs: []string{"Flags:pud_leaf"}}
			}
			if !v {
				return ResourceCheckResult{
					RowNo:        186,
					Verdict:      CheckerViolated,
					FailedChecks: []string{"primary:ec_expect_true:pud_leaf"},
				}
			}
			return ResourceCheckResult{RowNo: 186, Verdict: CheckerSatisfied, OK: true}
		},
	}

	ecResults := []*ArchResult{
		{
			Arch: "amd64", Status: queue.Success, TargetHits: 1,
			Calls:     []CallOutcome{{CallName: "mprotect", Errno: 0}},
			ObsEvents: []direct.ObsEvent{{ObsID: 5, Phase: ObsPhasePostArch, Val: 1}},
		},
		{
			Arch: "arm64", Status: queue.Success, TargetHits: 1,
			Calls:     []CallOutcome{{CallName: "mprotect", Errno: 0}},
			ObsEvents: []direct.ObsEvent{{ObsID: 5, Phase: ObsPhasePostArch, Val: 1}},
		},
		{
			Arch: "riscv64", Status: queue.Success, TargetHits: 1,
			Calls:     []CallOutcome{{CallName: "mprotect", Errno: 0}},
			ObsEvents: []direct.ObsEvent{{ObsID: 5, Phase: ObsPhasePostArch, Flags: ObsFlagIsZero, Val: 0}},
		},
	}
	tier, rep := EvaluateWithSpec([]byte("mprotect()"), ecResults, 0, ecSpec)
	if tier != VerdictObsMismatch || rep == nil {
		t.Fatalf("expected VerdictObsMismatch from CustomEval EvalRow00186, got tier=%v", tier)
	}
	if rep.SiteRowNo != 186 || rep.SiteEngine != "EC" {
		t.Fatalf("expected SiteRowNo=186 SiteEngine=EC, got %d %q", rep.SiteRowNo, rep.SiteEngine)
	}
	if rep.CheckerVerdicts["amd64"] != string(CheckerNotApplicable) || rep.CheckerVerdicts["riscv64"] != string(CheckerViolated) {
		t.Fatalf("unexpected 4-state verdicts: %+v", rep.CheckerVerdicts)
	}
	if rep.Attribution == nil || rep.Attribution.Category != "arch_specific_producer_mismatch" {
		t.Fatalf("unexpected attribution: %+v", rep.Attribution)
	}
}

func TestPortabilityMonitorAndPropertyFeedback(t *testing.T) {
	// 1. PortabilityMonitor classification across all major non-portability causes.
	pm := NewPortabilityMonitor(10)

	// (a) Fully portable
	if cat := pm.Record([]byte("getpid()"), []*ArchResult{
		{Arch: "amd64", Status: queue.Success, TargetHits: 1, Calls: []CallOutcome{{CallName: "getpid", Errno: 0}}},
		{Arch: "arm64", Status: queue.Success, TargetHits: 1, Calls: []CallOutcome{{CallName: "getpid", Errno: 0}}},
		{Arch: "riscv64", Status: queue.Success, TargetHits: 1, Calls: []CallOutcome{{CallName: "getpid", Errno: 0}}},
	}); cat != PortabilityOK {
		t.Fatalf("expected PortabilityOK, got %s", cat)
	}

	// (b) Deserialization failure
	if cat := pm.Record([]byte("arch_prctl()"), []*ArchResult{
		{Arch: "amd64", Status: queue.Success},
		{Arch: "arm64", DeserFailed: true, Err: "unknown call arch_prctl"},
		{Arch: "riscv64", DeserFailed: true, Err: "unknown call arch_prctl"},
	}); cat != PortabilityDeserFailed {
		t.Fatalf("expected PortabilityDeserFailed, got %s", cat)
	}

	// (c) Syscall ENOSYS / EOPNOTSUPP
	if cat := pm.Record([]byte("pkey_alloc()"), []*ArchResult{
		{Arch: "amd64", Status: queue.Success, Calls: []CallOutcome{{CallName: "pkey_alloc", Errno: 0}}},
		{Arch: "arm64", Status: queue.Success, Calls: []CallOutcome{{CallName: "pkey_alloc", Errno: linuxENOSYS}}},
		{Arch: "riscv64", Status: queue.Success, Calls: []CallOutcome{{CallName: "pkey_alloc", Errno: linuxENOSYS}}},
	}); cat != PortabilityArchSyscallUnavail {
		t.Fatalf("expected PortabilityArchSyscallUnavail, got %s", cat)
	}

	// (d) Page-size / alignment EINVAL (e.g. 4K mmap on 64K arm64)
	if cat := pm.Record([]byte("mmap()"), []*ArchResult{
		{Arch: "amd64", Status: queue.Success, Calls: []CallOutcome{{CallName: "mmap", Errno: 0}}},
		{Arch: "arm64", Status: queue.Success, Calls: []CallOutcome{{CallName: "mmap", Errno: linuxEINVAL}}},
		{Arch: "riscv64", Status: queue.Success, Calls: []CallOutcome{{CallName: "mmap", Errno: 0}}},
	}); cat != PortabilityAlignmentOrFlagDiff {
		t.Fatalf("expected PortabilityAlignmentOrFlagDiff, got %s", cat)
	}

	// (e) Partial target hit (identical errnos, but target only hit on 2/3 archs)
	if cat := pm.Record([]byte("mprotect()"), []*ArchResult{
		{Arch: "amd64", Status: queue.Success, TargetHits: 2, Calls: []CallOutcome{{CallName: "mprotect", Errno: 0}}},
		{Arch: "arm64", Status: queue.Success, TargetHits: 0, Calls: []CallOutcome{{CallName: "mprotect", Errno: 0}}},
		{Arch: "riscv64", Status: queue.Success, TargetHits: 1, Calls: []CallOutcome{{CallName: "mprotect", Errno: 0}}},
	}); cat != PortabilityPartialTargetHit {
		t.Fatalf("expected PortabilityPartialTargetHit, got %s", cat)
	}

	snap := pm.Snapshot()
	if snap.TotalEvaluated != 5 || snap.FullyPortable != 1 || snap.NonPortable != 4 {
		t.Fatalf("unexpected portability totals: %+v", snap)
	}
	if snap.CategoryCounts[string(PortabilityAlignmentOrFlagDiff)] != 1 || snap.CategoryCounts[string(PortabilityArchSyscallUnavail)] != 1 {
		t.Fatalf("unexpected category counts: %+v", snap.CategoryCounts)
	}

	// 2. PropertyFeedbackTracker: FP (violated but benign), FN (satisfied but fault), TP, MissingInput.
	spec := &SiteSpec{
		Name:   "row_150_test",
		RowNo:  150,
		Engine: "XV",
		File:   "mm/mprotect.c",
		Func:   "prot_commit_flush_ptes",
		Prop:   "pte_present(ptent)",
		Checkers: []ObsCheckerSpec{
			{ID: "pte_present", ObsID: 1, Phase: "pre", Op: "expect_true", RequirePresent: true},
		},
	}
	fb := NewPropertyFeedbackTracker(spec, 10)

	// (a) Static FP: checker VIOLATED on all/one arch, yet all archs succeed identically with no crash
	fpRes := []*ArchResult{
		{Arch: "amd64", Status: queue.Success, TargetHits: 1, Calls: []CallOutcome{{CallName: "mprotect", Errno: 0}}, ObsEvents: []direct.ObsEvent{{ObsID: 1, Phase: ObsPhasePreArch, Val: 0}}},
		{Arch: "arm64", Status: queue.Success, TargetHits: 1, Calls: []CallOutcome{{CallName: "mprotect", Errno: 0}}, ObsEvents: []direct.ObsEvent{{ObsID: 1, Phase: ObsPhasePreArch, Val: 0}}},
		{Arch: "riscv64", Status: queue.Success, TargetHits: 1, Calls: []CallOutcome{{CallName: "mprotect", Errno: 0}}, ObsEvents: []direct.ObsEvent{{ObsID: 1, Phase: ObsPhasePreArch, Val: 0}}},
	}
	if k := fb.Observe([]byte("mprotect(fp)"), fpRes, VerdictObsMismatch, nil); k != StaticFPBenignViolation {
		t.Fatalf("expected StaticFPBenignViolation, got %s", k)
	}

	// (b) Static FN: checker SATISFIED everywhere, yet riscv64 crashes
	fnRes := []*ArchResult{
		{Arch: "amd64", Status: queue.Success, TargetHits: 1, Calls: []CallOutcome{{CallName: "mprotect", Errno: 0}}, ObsEvents: []direct.ObsEvent{{ObsID: 1, Phase: ObsPhasePreArch, Val: 1}}},
		{Arch: "arm64", Status: queue.Success, TargetHits: 1, Calls: []CallOutcome{{CallName: "mprotect", Errno: 0}}, ObsEvents: []direct.ObsEvent{{ObsID: 1, Phase: ObsPhasePreArch, Val: 1}}},
		{Arch: "riscv64", Status: queue.Crashed, Crashed: true, CrashTitle: "BUG: bad pud", TargetHits: 1, Calls: []CallOutcome{{CallName: "mprotect", Errno: 0}}, ObsEvents: []direct.ObsEvent{{ObsID: 1, Phase: ObsPhasePreArch, Val: 1}}},
	}
	if k := fb.Observe([]byte("mprotect(fn)"), fnRes, VerdictHardCrash, nil); k != StaticFNSatisfiedButFault {
		t.Fatalf("expected StaticFNSatisfiedButFault, got %s", k)
	}

	// (c) Static TP: checker VIOLATED and riscv64 crashes
	tpRes := []*ArchResult{
		{Arch: "amd64", Status: queue.Success, TargetHits: 1, Calls: []CallOutcome{{CallName: "mprotect", Errno: 0}}, ObsEvents: []direct.ObsEvent{{ObsID: 1, Phase: ObsPhasePreArch, Val: 1}}},
		{Arch: "arm64", Status: queue.Success, TargetHits: 1, Calls: []CallOutcome{{CallName: "mprotect", Errno: 0}}, ObsEvents: []direct.ObsEvent{{ObsID: 1, Phase: ObsPhasePreArch, Val: 1}}},
		{Arch: "riscv64", Status: queue.Crashed, Crashed: true, TargetHits: 1, Calls: []CallOutcome{{CallName: "mprotect", Errno: 0}}, ObsEvents: []direct.ObsEvent{{ObsID: 1, Phase: ObsPhasePreArch, Val: 0}}},
	}
	if k := fb.Observe([]byte("mprotect(tp)"), tpRes, VerdictHardCrash, nil); k != StaticTPConfirmed {
		t.Fatalf("expected StaticTPConfirmed, got %s", k)
	}

	// (d) Static MissingInput: target hit on all archs, no obs events emitted
	missRes := []*ArchResult{
		{Arch: "amd64", Status: queue.Success, TargetHits: 1, Calls: []CallOutcome{{CallName: "mprotect", Errno: 0}}},
		{Arch: "arm64", Status: queue.Success, TargetHits: 1, Calls: []CallOutcome{{CallName: "mprotect", Errno: 0}}},
		{Arch: "riscv64", Status: queue.Success, TargetHits: 1, Calls: []CallOutcome{{CallName: "mprotect", Errno: 0}}},
	}
	if k := fb.Observe([]byte("mprotect(miss)"), missRes, VerdictNone, nil); k != StaticMissingInput {
		t.Fatalf("expected StaticMissingInput, got %s", k)
	}

	// Persist both reports to temp workdir.
	tmpDir := t.TempDir()
	if err := pm.Save(tmpDir); err != nil {
		t.Fatalf("pm.Save: %v", err)
	}
	if err := fb.Save(tmpDir); err != nil {
		t.Fatalf("fb.Save: %v", err)
	}
	for _, fn := range []string{"portability_summary.json", "property_feedback.json"} {
		if _, err := os.Stat(filepath.Join(tmpDir, "xarch_reports", fn)); err != nil {
			t.Fatalf("expected %s to exist: %v", fn, err)
		}
	}
}

func TestCanonicalizeFlagsNRCollisionAndLegacyRewrite(t *testing.T) {
	// 1. Verify FilterCollidingSyscalls removes phantom open/socketcall while preserving setxattr/getitimer.
	mocks := makeHeuristicMocks(t, func(arch string, p *prog.Prog) *ArchResult { return &ArchResult{Arch: arch} })
	archs := make([]ArchExecutor, len(mocks))
	for i, m := range mocks {
		archs[i] = m
	}
	common := map[string]bool{
		"open":       true,
		"setxattr":   true,
		"openat":     true,
		"socketcall": true,
		"getitimer":  true,
		"pipe2":      true,
	}
	removed := FilterCollidingSyscalls(archs, common)
	if common["open"] {
		t.Fatalf("expected colliding legacy syscall 'open' to be filtered out, removed=%v", removed)
	}
	if !common["setxattr"] || !common["openat"] || !common["pipe2"] {
		t.Fatalf("legitimate syscalls were unexpectedly removed: %v", common)
	}

	// 2. Verify CanonicalizeProgForArch remaps O_DIRECT (0x4000 <-> 0x10000) on arm64 while preserving unknown mutated bits.
	armTgt, err := prog.GetTarget("linux", "arm64")
	if err != nil {
		t.Fatalf("GetTarget arm64: %v", err)
	}
	rvTgt, err := prog.GetTarget("linux", "riscv64")
	if err != nil {
		t.Fatalf("GetTarget riscv64: %v", err)
	}
	rawPipe := []byte("pipe2(&(0x7f0000000000)={0xffffffffffffffff, 0xffffffffffffffff}, 0x80004000)\n")
	armProg, err := armTgt.Deserialize(rawPipe, prog.NonStrict)
	if err != nil {
		t.Fatalf("arm64 deserialize pipe2: %v", err)
	}
	if n := CanonicalizeProgForArch(armProg, "amd64", "arm64"); n != 1 {
		t.Fatalf("expected 1 flag arg rewritten on arm64, got %d", n)
	}
	gotArmFlag := armProg.Calls[0].Args[1].(*prog.ConstArg).Val
	if gotArmFlag != 0x80010000 {
		t.Fatalf("expected arm64 O_DIRECT|0x80000000 = 0x80010000, got 0x%x", gotArmFlag)
	}

	rvProg, err := rvTgt.Deserialize(rawPipe, prog.NonStrict)
	if err != nil {
		t.Fatalf("riscv64 deserialize pipe2: %v", err)
	}
	if n := CanonicalizeProgForArch(rvProg, "amd64", "riscv64"); n != 0 {
		t.Fatalf("expected 0 flag args rewritten on riscv64 for O_DIRECT, got %d", n)
	}

	// 3. Verify RewriteLegacySyscallsText rescues legacy x86_64 seeds so arm64 & riscv64 deserialize cleanly.
	legacySeed := []byte(
		"r0 = inotify_init()\n" +
			"r1 = open(&(0x7f0000000000)='./file0\\x00', 0x4000, 0x0)\n" +
			"pipe(&(0x7f0000000040)={<r2=>0xffffffffffffffff, <r3=>0xffffffffffffffff})\n" +
			"lstat(&(0x7f0000000080)='./file0\\x00', &(0x7f0000000100))\n",
	)
	rewritten, nChanged := RewriteLegacySyscallsText(legacySeed)
	if nChanged != 4 {
		t.Fatalf("expected 4 legacy calls rewritten, got %d:\n%s", nChanged, string(rewritten))
	}
	for _, archName := range []string{"amd64", "arm64", "riscv64"} {
		tgt, _ := prog.GetTarget("linux", archName)
		p, err := tgt.Deserialize(rewritten, prog.NonStrict)
		if err != nil || len(p.Calls) != 4 {
			t.Fatalf("rewritten legacy seed failed deserialize on %s: err=%v prog=\n%s", archName, err, string(rewritten))
		}
	}
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !containsStr(s, sub) {
			return false
		}
	}
	return true
}

func containsStr(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexStr(s, sub) >= 0)
}

func indexStr(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
