// SyzDirect / SyzXArch directed program generator drop-in for modern upstream Syzkaller.
package prog

import (
	"math/rand"
)

// GenerateDirected generates a program anchored on a (tcallID, rcallID) pair
// extracted by SyzDirect static analysis. If rcallID >= 0, it emits rcall first
// (along with any prerequisite resource constructors), fills intermediate calls,
// and appends tcall at the end while respecting ncalls.
func (target *Target) GenerateDirected(rs rand.Source, ncalls int, ct *ChoiceTable, tcallID, rcallID int) *Prog {
	if tcallID < 0 || tcallID >= len(target.Syscalls) {
		return target.Generate(rs, ncalls, ct)
	}
	if ncalls < 1 {
		ncalls = 1
	}

	p := &Prog{
		Target: target,
	}
	r := newRand(target, rs)
	s := newState(target, ct, nil)

	if rcallID >= 0 && rcallID < len(target.Syscalls) {
		rcalls := r.generateParticularCall(s, target.Syscalls[rcallID])
		for _, c := range rcalls {
			s.analyze(c)
			p.Calls = append(p.Calls, c)
		}
	}

	for len(p.Calls) < ncalls-1 {
		calls := r.generateCall(s, p, len(p.Calls))
		for _, c := range calls {
			s.analyze(c)
			p.Calls = append(p.Calls, c)
		}
	}

	tcalls := r.generateParticularCall(s, target.Syscalls[tcallID])
	for _, c := range tcalls {
		s.analyze(c)
		p.Calls = append(p.Calls, c)
	}

	// Trim excess calls from before the target call while keeping the target call intact.
	for len(p.Calls) > ncalls {
		rmIdx := len(p.Calls) - 1 - len(tcalls)
		if rmIdx < 0 {
			rmIdx = 0
		}
		p.RemoveCall(rmIdx)
	}

	p.sanitizeFix()
	p.debugValidate()
	return p
}
