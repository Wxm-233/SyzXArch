package direct

import (
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

func TestDirectControllerEndToEnd(t *testing.T) {
	target, err := prog.GetTarget("linux", "amd64")
	if err != nil {
		t.Fatalf("GetTarget: %v", err)
	}

	dir := t.TempDir()
	callFile := filepath.Join(dir, "inp_7.json")
	raw := `[{"Target":"mmap","Relate":["openat","memfd_create"]}]`
	if err := os.WriteFile(callFile, []byte(raw), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	ctrl, err := NewController(target, callFile, nil, 7)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}

	rnd := rand.New(rand.NewSource(42))
	tcall, rcall := ctrl.SelectCallPair(rnd)
	if tcall < 0 {
		t.Fatalf("SelectCallPair returned invalid tcall %d", tcall)
	}

	ct := target.DefaultChoiceTable()
	p := target.GenerateDirected(rnd, 4, ct, tcall, rcall)
	if p == nil || len(p.Calls) == 0 {
		t.Fatalf("GenerateDirected returned empty program")
	}

	fb := CallFeedback{
		MinDist: 120,
		HitCounts: ProgHitCounts{
			7: {Count: 2, CallIds: []int{tcall}},
		},
		ObsEvents: []ObsEvent{
			{ObsID: 1, Phase: 0, Flags: 2, Val: 0xdeadbeef, Aux: 4096},
		},
	}
	ctrl.RecordFeedback(p, fb)

	minD, maxD, hits := ctrl.Stats()
	if minD != 120 || maxD != 120 || hits != 2 {
		t.Fatalf("unexpected stats: min=%d max=%d hits=%d", minD, maxD, hits)
	}
	if ProgWeight(120) <= ProgWeight(5000) {
		t.Fatalf("expected closer distance to have strictly higher weight")
	}
}

func TestIntersectSyscallsByName(t *testing.T) {
	common := IntersectSyscallsByName([]map[string]bool{
		{"mmap": true, "openat": true, "ioperm": true},
		{"mmap": true, "openat": true, "arm64_only": true},
		{"mmap": true, "openat": true, "riscv_hwprobe": true},
	})
	if len(common) != 2 || !common["mmap"] || !common["openat"] {
		t.Fatalf("unexpected intersection: %v", common)
	}
}
