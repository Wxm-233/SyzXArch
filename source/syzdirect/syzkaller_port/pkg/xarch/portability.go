package xarch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// PortabilityCategory classifies why a seed failed to execute equivalently across all architectures.
type PortabilityCategory string

const (
	PortabilityOK                   PortabilityCategory = "portable_ok"
	PortabilityDeserFailed          PortabilityCategory = "deser_failed"
	PortabilityExecFailureOrHang    PortabilityCategory = "exec_failure_or_hang"
	PortabilityCallCountDiff        PortabilityCategory = "call_count_or_signal_diff"
	PortabilityArchSyscallUnavail   PortabilityCategory = "syscall_enosys_or_eopnotsupp"
	PortabilityAlignmentOrFlagDiff  PortabilityCategory = "alignment_or_flag_einval"
	PortabilityAddrSpaceOrMemDiff   PortabilityCategory = "addrspace_or_mem_limit"
	PortabilityOtherErrnoDivergence PortabilityCategory = "other_errno_divergence"
	PortabilityPartialTargetHit     PortabilityCategory = "partial_target_hit"
)

// PortabilitySample captures one concrete non-portable seed for offline analysis.
type PortabilitySample struct {
	Timestamp   time.Time           `json:"timestamp"`
	Category    PortabilityCategory `json:"category"`
	Summary     string              `json:"summary"`
	FailingArch string              `json:"failing_arch,omitempty"`
	CallName    string              `json:"call_name,omitempty"`
	CallIdx     int                 `json:"call_idx,omitempty"`
	ArchStatus  map[string]string   `json:"arch_status"`
	ArchHits    map[string]uint32   `json:"arch_hits"`
	CallErrnos  map[string][]int32  `json:"call_errnos,omitempty"`
	Errors      map[string]string   `json:"errors,omitempty"`
	Prog        string              `json:"prog"`
}

// PortabilitySummary aggregates cross-arch execution compatibility statistics.
type PortabilitySummary struct {
	UpdatedAt              time.Time            `json:"updated_at"`
	TotalEvaluated         uint64               `json:"total_evaluated"`
	FullyPortable          uint64               `json:"fully_portable"`
	NonPortable            uint64               `json:"non_portable"`
	NonPortableRatePct     float64              `json:"non_portable_rate_pct"`
	CategoryCounts         map[string]uint64    `json:"category_counts"`
	FailingArchCounts      map[string]uint64    `json:"failing_arch_counts"`
	TopCallArchErrnoCounts map[string]uint64    `json:"top_call_arch_errno_counts"`
	Samples                []PortabilitySample  `json:"samples"`
}

// PortabilityMonitor tracks seeds that fail to deserialize, fail to execute, or diverge
// in per-call availability/alignment/memory-layout semantics across architectures.
type PortabilityMonitor struct {
	mu               sync.Mutex
	maxSamplesPerCat int
	total            uint64
	portable         uint64
	nonPortable      uint64
	catCounts        map[PortabilityCategory]uint64
	archFailCounts   map[string]uint64
	callArchErrno    map[string]uint64
	samplesByCat     map[PortabilityCategory][]PortabilitySample
}

func NewPortabilityMonitor(maxSamplesPerCat int) *PortabilityMonitor {
	if maxSamplesPerCat <= 0 {
		maxSamplesPerCat = 15
	}
	return &PortabilityMonitor{
		maxSamplesPerCat: maxSamplesPerCat,
		catCounts:        make(map[PortabilityCategory]uint64),
		archFailCounts:   make(map[string]uint64),
		callArchErrno:    make(map[string]uint64),
		samplesByCat:     make(map[PortabilityCategory][]PortabilitySample),
	}
}

// Record inspects one multi-arch execution batch and classifies cross-arch portability.
func (m *PortabilityMonitor) Record(progBytes []byte, results []*ArchResult) PortabilityCategory {
	if m == nil || len(results) < 2 {
		return PortabilityOK
	}

	cat, failArch, callName, callIdx, summary := classifyPortability(results)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.total++
	if cat == PortabilityOK {
		m.portable++
		return cat
	}
	m.nonPortable++
	m.catCounts[cat]++
	if failArch != "" {
		m.archFailCounts[failArch]++
	}
	if callName != "" && failArch != "" {
		key := fmt.Sprintf("%s|%s|%s", callName, failArch, cat)
		m.callArchErrno[key]++
	}

	if len(m.samplesByCat[cat]) < m.maxSamplesPerCat {
		sample := PortabilitySample{
			Timestamp:   time.Now(),
			Category:    cat,
			Summary:     summary,
			FailingArch: failArch,
			CallName:    callName,
			CallIdx:     callIdx,
			ArchStatus:  make(map[string]string, len(results)),
			ArchHits:    make(map[string]uint32, len(results)),
			CallErrnos:  make(map[string][]int32, len(results)),
			Errors:      make(map[string]string),
			Prog:        string(progBytes),
		}
		for _, r := range results {
			if r == nil {
				continue
			}
			st := r.Status.String()
			if r.DeserFailed {
				st = "deser_failed"
			} else if r.Crashed {
				st = "crashed"
			} else if r.Hanged {
				st = "hanged"
			}
			sample.ArchStatus[r.Arch] = st
			sample.ArchHits[r.Arch] = r.TargetHits
			if r.Err != "" {
				sample.Errors[r.Arch] = r.Err
			}
			if len(r.Calls) > 0 {
				errnos := make([]int32, len(r.Calls))
				for i, c := range r.Calls {
					errnos[i] = c.Errno
				}
				sample.CallErrnos[r.Arch] = errnos
			}
		}
		m.samplesByCat[cat] = append(m.samplesByCat[cat], sample)
	}
	return cat
}

func classifyPortability(results []*ArchResult) (PortabilityCategory, string, string, int, string) {
	// 1. Deserialization incompatibility across targets.
	for _, r := range results {
		if r == nil || r.DeserFailed {
			arch := "unknown"
			errStr := "nil result"
			if r != nil {
				arch = r.Arch
				errStr = r.Err
			}
			return PortabilityDeserFailed, arch, "", -1,
				fmt.Sprintf("arch %s failed prog deserialization: %s", arch, errStr)
		}
	}

	// 2. Asymmetric execution failure / timeout (excluding real kernel crashes which are Tier 1 bugs).
	execFailArch := ""
	okCount := 0
	for _, r := range results {
		if r.Status.String() == "ExecFailure" || r.Hanged {
			execFailArch = r.Arch
		} else if !r.Crashed {
			okCount++
		}
	}
	if execFailArch != "" && okCount > 0 {
		return PortabilityExecFailureOrHang, execFailArch, "", -1,
			fmt.Sprintf("arch %s suffered ExecFailure/Hang while %d other archs completed", execFailArch, okCount)
	}

	// 2b. Executed call count mismatch (e.g. one arch terminated mid-program via SIGSEGV/SIGBUS/SIGSYS).
	minCalls := len(results[0].Calls)
	maxCalls := minCalls
	shortArch := results[0].Arch
	for _, r := range results[1:] {
		if len(r.Calls) < minCalls {
			minCalls = len(r.Calls)
			shortArch = r.Arch
		}
		if len(r.Calls) > maxCalls {
			maxCalls = len(r.Calls)
		}
	}
	if minCalls != maxCalls {
		return PortabilityCallCountDiff, shortArch, "", minCalls,
			fmt.Sprintf("executed call count diverged across archs (min=%d on %s, max=%d)",
				minCalls, shortArch, maxCalls)
	}

	// 3. Per-syscall errno compatibility divergence (both 0-vs-err and distinct non-zero errnos).
	for cIdx := 0; cIdx < minCalls; cIdx++ {
		var okArchs []string
		var failArchs []string
		var failErrnos []int32
		allEqual := true
		firstE := results[0].Calls[cIdx].Errno
		for _, r := range results {
			e := r.Calls[cIdx].Errno
			if e != firstE {
				allEqual = false
			}
			if e == 0 {
				okArchs = append(okArchs, r.Arch)
			} else {
				failArchs = append(failArchs, r.Arch)
				failErrnos = append(failErrnos, e)
			}
		}
		if !allEqual {
			cname := results[0].Calls[cIdx].CallName
			// Pick most diagnostic failing arch/errno (preferring ENOSYS/EOPNOTSUPP, then EINVAL, then ENOMEM/EFAULT).
			bestIdx := 0
			bestPrio := errnoPriority(failErrnos[0])
			for i := 1; i < len(failErrnos); i++ {
				if p := errnoPriority(failErrnos[i]); p > bestPrio {
					bestPrio = p
					bestIdx = i
				}
			}
			e := failErrnos[bestIdx]
			fArch := failArchs[bestIdx]
			cat := classifyErrnoPortability(e)
			if len(okArchs) > 0 {
				return cat, fArch, cname, cIdx,
					fmt.Sprintf("call #%d (%s) succeeded on [%s] but failed with %s on [%s]",
						cIdx, cname, strings.Join(okArchs, ","), linuxErrnoName(e), strings.Join(failArchs, ","))
			}
			var parts []string
			for _, r := range results {
				parts = append(parts, fmt.Sprintf("%s=%s", r.Arch, linuxErrnoName(r.Calls[cIdx].Errno)))
			}
			return cat, fArch, cname, cIdx,
				fmt.Sprintf("call #%d (%s) returned divergent errnos: %s",
					cIdx, cname, strings.Join(parts, ", "))
		}
	}

	// 4. Partial target reachability (hit target on subset of archs only).
	var hitArchs, missArchs []string
	for _, r := range results {
		if r.TargetHits > 0 {
			hitArchs = append(hitArchs, r.Arch)
		} else {
			missArchs = append(missArchs, r.Arch)
		}
	}
	if len(hitArchs) > 0 && len(missArchs) > 0 {
		return PortabilityPartialTargetHit, missArchs[0], "", -1,
			fmt.Sprintf("target hit on [%s] but missed on [%s]",
				strings.Join(hitArchs, ","), strings.Join(missArchs, ","))
	}

	return PortabilityOK, "", "", -1, ""
}

// Linux generic errno values (shared across amd64, arm64, riscv64 Linux guests).
const (
	linuxEPERM           int32 = 1
	linuxENOENT          int32 = 2
	linuxEBADF           int32 = 9
	linuxENOMEM          int32 = 12
	linuxEACCES          int32 = 13
	linuxEFAULT          int32 = 14
	linuxEBUSY           int32 = 16
	linuxEEXIST          int32 = 17
	linuxENODEV          int32 = 19
	linuxEINVAL          int32 = 22
	linuxENOSYS          int32 = 38
	linuxEPROTONOSUPPORT int32 = 93
	linuxEOPNOTSUPP      int32 = 95
	linuxEAFNOSUPPORT    int32 = 97
)

func errnoPriority(errno int32) int {
	switch classifyErrnoPortability(errno) {
	case PortabilityArchSyscallUnavail:
		return 4
	case PortabilityAlignmentOrFlagDiff:
		return 3
	case PortabilityAddrSpaceOrMemDiff:
		return 2
	default:
		return 1
	}
}

func classifyErrnoPortability(errno int32) PortabilityCategory {
	switch errno {
	case linuxENOSYS, linuxEOPNOTSUPP, linuxEPROTONOSUPPORT, linuxEAFNOSUPPORT:
		return PortabilityArchSyscallUnavail
	case linuxEINVAL:
		return PortabilityAlignmentOrFlagDiff
	case linuxENOMEM, linuxEFAULT, linuxEACCES, linuxEPERM:
		return PortabilityAddrSpaceOrMemDiff
	default:
		return PortabilityOtherErrnoDivergence
	}
}

func linuxErrnoName(errno int32) string {
	switch errno {
	case linuxEPERM:
		return "EPERM(1)"
	case linuxENOENT:
		return "ENOENT(2)"
	case linuxEBADF:
		return "EBADF(9)"
	case linuxENOMEM:
		return "ENOMEM(12)"
	case linuxEACCES:
		return "EACCES(13)"
	case linuxEFAULT:
		return "EFAULT(14)"
	case linuxEBUSY:
		return "EBUSY(16)"
	case linuxEEXIST:
		return "EEXIST(17)"
	case linuxENODEV:
		return "ENODEV(19)"
	case linuxEINVAL:
		return "EINVAL(22)"
	case linuxENOSYS:
		return "ENOSYS(38)"
	case linuxEPROTONOSUPPORT:
		return "EPROTONOSUPPORT(93)"
	case linuxEOPNOTSUPP:
		return "EOPNOTSUPP(95)"
	case linuxEAFNOSUPPORT:
		return "EAFNOSUPPORT(97)"
	default:
		return fmt.Sprintf("errno(%d)", errno)
	}
}

// Snapshot returns a JSON-serializable PortabilitySummary.
func (m *PortabilityMonitor) Snapshot() PortabilitySummary {
	m.mu.Lock()
	defer m.mu.Unlock()

	rate := 0.0
	if m.total > 0 {
		rate = float64(m.nonPortable) * 100.0 / float64(m.total)
	}
	cats := make(map[string]uint64, len(m.catCounts))
	for k, v := range m.catCounts {
		cats[string(k)] = v
	}
	archs := make(map[string]uint64, len(m.archFailCounts))
	for k, v := range m.archFailCounts {
		archs[k] = v
	}
	// Keep top 30 call|arch|category entries.
	type kv struct {
		k string
		v uint64
	}
	var pairs []kv
	for k, v := range m.callArchErrno {
		pairs = append(pairs, kv{k, v})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].v != pairs[j].v {
			return pairs[i].v > pairs[j].v
		}
		return pairs[i].k < pairs[j].k
	})
	topCalls := make(map[string]uint64)
	for i, p := range pairs {
		if i >= 30 {
			break
		}
		topCalls[p.k] = p.v
	}
	var samples []PortabilitySample
	for _, cat := range []PortabilityCategory{
		PortabilityDeserFailed,
		PortabilityExecFailureOrHang,
		PortabilityCallCountDiff,
		PortabilityArchSyscallUnavail,
		PortabilityAlignmentOrFlagDiff,
		PortabilityAddrSpaceOrMemDiff,
		PortabilityOtherErrnoDivergence,
		PortabilityPartialTargetHit,
	} {
		samples = append(samples, m.samplesByCat[cat]...)
	}

	return PortabilitySummary{
		UpdatedAt:              time.Now(),
		TotalEvaluated:         m.total,
		FullyPortable:          m.portable,
		NonPortable:            m.nonPortable,
		NonPortableRatePct:     rate,
		CategoryCounts:         cats,
		FailingArchCounts:      archs,
		TopCallArchErrnoCounts: topCalls,
		Samples:                samples,
	}
}

// Save writes portability_summary.json under <workdir>/xarch_reports/.
func (m *PortabilityMonitor) Save(workdir string) error {
	if m == nil || workdir == "" {
		return nil
	}
	dir := filepath.Join(workdir, "xarch_reports")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m.Snapshot(), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "portability_summary.json"), data, 0644)
}
