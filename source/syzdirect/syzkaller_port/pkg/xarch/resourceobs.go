package xarch

import (
	"github.com/google/syzkaller/pkg/direct"
)

// ResourceObsSnapshot mirrors static_analyzer/go_checker.py's generated ResourceObs struct
// so any exported EvalRowXXXXX(obs) function can be plugged straight into SyzXArch.
type ResourceObsSnapshot struct {
	Arch        string
	BuildConfig string
	Val         uint64
	HasVal      bool
	Signed      int64
	HasSigned   bool
	Slots       map[int]uint64
	Aux         map[string]uint64
	Flags       map[string]bool
}

// ResourceCheckResult mirrors static_analyzer/go_checker.py's generated CheckResult struct.
type ResourceCheckResult struct {
	RowNo          int
	RowKey         string
	Verdict        CheckerVerdict
	OK             bool
	MissingInputs  []string
	FailedChecks   []string
	SoftAdvisories []string
	Reason         string
}

// ResourceObsEvalFunc adapts an external static_analyzer Go checker (e.g. EvalRow00186)
// to run directly inside SyzXArch's 3-layer oracle.
type ResourceObsEvalFunc func(obs ResourceObsSnapshot) ResourceCheckResult

// BuildResourceObs converts KCOV []direct.ObsEvent collected during execution into a
// static_analyzer-compatible ResourceObsSnapshot using the SiteSpec's ObsBindings.
func BuildResourceObs(arch, buildConfig string, events []direct.ObsEvent, bindings []ObsBinding) ResourceObsSnapshot {
	snap := ResourceObsSnapshot{
		Arch:        arch,
		BuildConfig: buildConfig,
		Slots:       make(map[int]uint64),
		Aux:         make(map[string]uint64),
		Flags:       make(map[string]bool),
	}
	for _, b := range bindings {
		for _, ev := range events {
			if ev.ObsID != b.ObsID || !matchesObsPhase(b.Phase, ev.Phase) {
				continue
			}
			switch b.Field {
			case "Val", "val":
				snap.Val = ev.Val
				snap.HasVal = true
				if b.Key != "" {
					snap.Aux[b.Key] = ev.Aux
				}
			case "Signed", "signed":
				snap.Signed = int64(ev.Val)
				snap.HasSigned = true
			case "Slot", "slot":
				snap.Slots[b.Slot] = ev.Val
				if b.Key != "" {
					snap.Aux[b.Key] = ev.Val
				}
			case "Aux", "aux":
				if b.Key != "" {
					snap.Aux[b.Key] = ev.Val
				}
			case "Flags", "flags":
				if b.Key != "" {
					snap.Flags[b.Key] = ev.Val != 0 && (ev.Flags&ObsFlagIsZero == 0)
				}
			}
		}
	}
	return snap
}
