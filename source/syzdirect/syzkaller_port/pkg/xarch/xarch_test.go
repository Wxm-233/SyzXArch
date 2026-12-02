package xarch

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/syzkaller/pkg/direct"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

type mockArchExec struct {
	name    string
	target  *prog.Target
	enabled map[string]bool
	handler func(arch string, p *prog.Prog, execNum int) *ArchResult
	count   atomic.Int32
	mu      sync.Mutex
	seen    []string
}

func (m *mockArchExec) Name() string                      { return m.name }
func (m *mockArchExec) Target() *prog.Target              { return m.target }
func (m *mockArchExec) EnabledCallNames() map[string]bool { return m.enabled }
func (m *mockArchExec) Execute(ctx context.Context, progBytes []byte) *ArchResult {
	p, err := m.target.Deserialize(progBytes, prog.NonStrict)
	if err != nil || p == nil {
		return &ArchResult{Arch: m.name, DeserFailed: true, MinDist: direct.InvalidDist}
	}
	m.mu.Lock()
	m.seen = append(m.seen, string(progBytes))
	m.mu.Unlock()
	n := int(m.count.Add(1))
	return m.handler(m.name, p, n)
}

func makeThreeArchMocks(t *testing.T, handler func(arch string, p *prog.Prog, execNum int) *ArchResult) []*mockArchExec {
	t.Helper()
	archs := []string{"amd64", "arm64", "riscv64"}
	mocks := make([]*mockArchExec, 0, len(archs))
	for _, a := range archs {
		tgt, err := prog.GetTarget("linux", a)
		if err != nil {
			t.Fatalf("GetTarget(linux/%s): %v", a, err)
		}
		enabled := map[string]bool{
			"mmap":         true,
			"openat":       true,
			"memfd_create": true,
			"madvise":      true,
			"close":        true,
			a + "_only":    true, // arch-specific call that must be filtered out
		}
		mocks = append(mocks, &mockArchExec{
			name:    a,
			target:  tgt,
			enabled: enabled,
			handler: handler,
		})
	}
	return mocks
}

func asExecutors(mocks []*mockArchExec) []ArchExecutor {
	out := make([]ArchExecutor, len(mocks))
	for i, m := range mocks {
		out[i] = m
	}
	return out
}

func TestThreeArchSyncAndTieredOracle(t *testing.T) {
	dir := t.TempDir()
	callFile := filepath.Join(dir, "inp_5.json")
	if err := os.WriteFile(callFile, []byte(`[{"Target":"mmap","Relate":["memfd_create"]}]`), 0644); err != nil {
		t.Fatal(err)
	}

	// Scenario 1: Tier 2 Boundary ObsEvent Mismatch (5bebe8de dirty-page style).
	// Return values (errno=0) are IDENTICAL on all 3 archs, all 3 hit target xidx=5,
	// arm64 clears the page (PRE non-zero -> POST IS_ZERO), while amd64 & riscv64 do not.
	mocks := makeThreeArchMocks(t, func(arch string, p *prog.Prog, execNum int) *ArchResult {
		postFlags := ObsFlagIsAligned
		postVal := uint64(0xdeadbeef)
		if arch == "arm64" {
			postFlags = ObsFlagIsAligned | ObsFlagIsZero
			postVal = 0
		}
		return &ArchResult{
			Arch:       arch,
			Status:     queue.Success,
			MinDist:    0,
			TargetHits: 1,
			AllHits:    map[uint32]uint32{5: 1},
			Calls:      []CallOutcome{{CallName: p.Calls[0].Meta.Name, Errno: 0, MinDist: 0}},
			ObsEvents: []direct.ObsEvent{
				{ObsID: 10, Phase: ObsPhasePreArch, Flags: ObsFlagIsAligned, Val: 0xdeadbeef, Aux: 4096},
				{ObsID: 10, Phase: ObsPhasePostArch, Flags: postFlags, Val: postVal, Aux: 4096},
			},
		}
	})

	coord, err := NewCoordinator(CoordinatorConfig{
		Workdir:         dir,
		CallFile:        callFile,
		HitIndex:        5,
		Workers:         1,
		StabilityReruns: 2,
		Logf:            func(int, string, ...any) {},
	}, asExecutors(mocks))
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	// Build one concrete seed using primary (amd64) target and broadcast to all 3 archs.
	seed, err := mocks[0].target.Deserialize([]byte("r0 = memfd_create(&(0x7f0000000000)='a\\x00', 0x0)\nmmap(0x0, 0x1000, 0x3, 0x1, r0, 0x0)\n"), prog.NonStrict)
	if err != nil {
		t.Fatalf("Deserialize seed: %v", err)
	}

	tier, rep := coord.EvaluateProgram(context.Background(), seed, false)
	if tier != VerdictObsMismatch || rep == nil {
		t.Fatalf("expected Tier 2 ObsMismatch, got tier=%v rep=%v", tier, rep)
	}
	if !rep.AllArchHit {
		t.Fatalf("expected AllArchHit=true")
	}
	// Verify all 3 architectures received the EXACT same serialized program (1 initial + 2 reruns = 3 each).
	for _, m := range mocks {
		if len(m.seen) != 3 {
			t.Fatalf("arch %s expected 3 executions (1 + 2 stability reruns), got %d", m.name, len(m.seen))
		}
		if m.seen[0] != mocks[0].seen[0] {
			t.Fatalf("arch %s received different serialized prog than amd64", m.name)
		}
	}
	// Verify Tier 2 report was persisted and seed was boosted.
	entries, err := os.ReadDir(filepath.Join(dir, "xarch_reports", "tier2_obs_mismatch"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 persisted tier2 report, got %d (err=%v)", len(entries), err)
	}
	if coord.stats.Tier2ObsMismatch.Load() != 1 || len(coord.boostQueue) != 1 {
		t.Fatalf("expected tier2 stat=1 and boostQueue=1")
	}
}

func TestTier1AsymmetricCrashAndTier3SoftBoostAndFlakyFilter(t *testing.T) {
	dir := t.TempDir()

	// Scenario A: Asymmetric crash on riscv64 only -> Tier 1 HardCrash.
	crashMocks := makeThreeArchMocks(t, func(arch string, p *prog.Prog, execNum int) *ArchResult {
		if arch == "riscv64" {
			return &ArchResult{Arch: arch, Status: queue.Crashed, Crashed: true, MinDist: 0, TargetHits: 1}
		}
		return &ArchResult{
			Arch: arch, Status: queue.Success, MinDist: 0, TargetHits: 1,
			Calls: []CallOutcome{{CallName: p.Calls[0].Meta.Name, Errno: 0}},
		}
	})
	coordCrash, err := NewCoordinator(CoordinatorConfig{
		Workdir: dir, HitIndex: 1, StabilityReruns: 2, Logf: func(int, string, ...any) {},
	}, asExecutors(crashMocks))
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := crashMocks[0].target.Deserialize([]byte("close(0xffffffffffffffff)\n"), prog.NonStrict)
	tier, rep := coordCrash.EvaluateProgram(context.Background(), seed, false)
	if tier != VerdictHardCrash || rep == nil {
		t.Fatalf("expected Tier 1 HardCrash, got %v", tier)
	}

	// Scenario B: Stable Errno diff -> Tier 3 SoftBoost (boosts mutation, does NOT count as Tier 1/2).
	softMocks := makeThreeArchMocks(t, func(arch string, p *prog.Prog, execNum int) *ArchResult {
		errno := int32(0)
		if arch == "arm64" {
			errno = 22 // EINVAL
		}
		return &ArchResult{
			Arch: arch, Status: queue.Success, MinDist: 10, TargetHits: 1,
			Calls: []CallOutcome{{CallName: p.Calls[0].Meta.Name, Errno: errno}},
		}
	})
	coordSoft, err := NewCoordinator(CoordinatorConfig{
		Workdir: dir, HitIndex: 1, StabilityReruns: 2, Logf: func(int, string, ...any) {},
	}, asExecutors(softMocks))
	if err != nil {
		t.Fatal(err)
	}
	tier, _ = coordSoft.EvaluateProgram(context.Background(), seed, false)
	if tier != VerdictSoftBoost {
		t.Fatalf("expected Tier 3 SoftBoost, got %v", tier)
	}
	if coordSoft.stats.Tier1HardCrashes.Load() != 0 || coordSoft.stats.Tier2ObsMismatch.Load() != 0 || coordSoft.stats.Tier3SoftBoosts.Load() != 1 {
		t.Fatalf("unexpected tier counts for soft boost")
	}

	// Scenario C: Flaky Errno diff (only occurs on first run, disappears on rerun) -> filtered out!
	flakyMocks := makeThreeArchMocks(t, func(arch string, p *prog.Prog, execNum int) *ArchResult {
		errno := int32(0)
		if arch == "arm64" && execNum == 1 {
			errno = 22
		}
		return &ArchResult{
			Arch: arch, Status: queue.Success, MinDist: 10, TargetHits: 1,
			Calls: []CallOutcome{{CallName: p.Calls[0].Meta.Name, Errno: errno}},
		}
	})
	coordFlaky, err := NewCoordinator(CoordinatorConfig{
		Workdir: dir, HitIndex: 1, StabilityReruns: 2, Logf: func(int, string, ...any) {},
	}, asExecutors(flakyMocks))
	if err != nil {
		t.Fatal(err)
	}
	tier, _ = coordFlaky.EvaluateProgram(context.Background(), seed, false)
	if tier != VerdictNone || coordFlaky.stats.FlakyFiltered.Load() != 1 {
		t.Fatalf("expected flaky diff to be filtered, got tier=%v flaky=%d", tier, coordFlaky.stats.FlakyFiltered.Load())
	}

	// Scenario D: Phase B target-loss discard rule.
	lossMocks := makeThreeArchMocks(t, func(arch string, p *prog.Prog, execNum int) *ArchResult {
		hits := uint32(1)
		if arch == "arm64" {
			hits = 0 // dropped out before boundary on arm64
		}
		return &ArchResult{
			Arch: arch, Status: queue.Success, MinDist: 10, TargetHits: hits,
			Calls: []CallOutcome{{CallName: p.Calls[0].Meta.Name, Errno: 0}},
		}
	})
	coordLoss, err := NewCoordinator(CoordinatorConfig{
		Workdir: dir, HitIndex: 1, StabilityReruns: 1, Logf: func(int, string, ...any) {},
	}, asExecutors(lossMocks))
	if err != nil {
		t.Fatal(err)
	}
	tier, _ = coordLoss.EvaluateProgram(context.Background(), seed, true)
	if tier != VerdictNone || coordLoss.stats.TargetLossDrops.Load() != 1 {
		t.Fatalf("expected Phase B target loss drop, got tier=%v drops=%d", tier, coordLoss.stats.TargetLossDrops.Load())
	}
}
