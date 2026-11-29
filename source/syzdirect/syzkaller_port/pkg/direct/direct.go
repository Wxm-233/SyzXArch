// Package direct implements SyzDirect / SyzXArch directed fuzzing state:
//   - Loading target/related syscall pairs (callfile JSON)
//   - Distance-weighted CallPair selection (exponential decay priority)
//   - Target block hit tracking & persistence
//   - Cross-architecture syscall intersection by syscall name (prep for SyzXArch)
//   - Parsing KCOV extended distance/hit/observation metadata
//
// Designed as an isolated drop-in package for modern upstream Syzkaller
// (Go 1.22+, pkg/fuzzer + flatrpc architecture) to keep upstream diffs minimal.
package direct

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/syzkaller/prog"
)

const (
	InvalidDist        uint32 = 0xFFFFFFFF
	MaxDist            uint32 = 30000
	CallPairInitNum    int    = 20
	CallPairLimitMulti uint32 = 2
	MaxStoredDists     int    = 5
)

// RawCallPair is the JSON schema emitted by TargetPointAnalyze.py (inp_<xidx>.json).
type RawCallPair struct {
	Target string   `json:"Target"`
	Relate []string `json:"Relate"`
}

// CallPairMap maps target syscall ID -> sorted slice of related syscall IDs.
type CallPairMap map[int][]int

// CallPairInfo tracks observed minimum distances and selection priority for one (Tcall, Rcall) pair.
type CallPairInfo struct {
	Tcall int
	Rcall int // -1 means standalone Tcall without a required Rcall
	Dists []uint32
	Prio  int
}

// ProgHitCountItem records how many times a marked target block was hit and by which call indices.
type ProgHitCountItem struct {
	Count   uint32
	CallIds []int
}

// ProgHitCounts maps target block index (xidx) -> hit statistics for one program execution.
type ProgHitCounts map[uint32]ProgHitCountItem

// HitLogItem persists global hit history for a single xidx.
type HitLogItem struct {
	Count        uint32        `json:"Count"`
	HitCalls     []string      `json:"HitCalls"`
	FirstHitTime time.Duration `json:"FirstHitTime"`
	Progs        []string      `json:"Progs"`
}

// ObsEvent represents one boundary resource observation event transferred via the
// extended KCOV shared-memory channel (reserved for SyzXArch Phase 2).
type ObsEvent struct {
	ObsID uint32
	Phase uint16 // 0=pre_arch, 1=arch_in, 2=arch_out, 3=post_arch
	Flags uint16 // bitmask: IS_NULL, IS_ZERO, IS_ALIGNED, etc.
	Val   uint64
	Aux   uint64
}

// CallFeedback aggregates SyzDirect + SyzXArch metadata collected from a single syscall execution.
type CallFeedback struct {
	MinDist   uint32
	HitCounts ProgHitCounts
	ObsEvents []ObsEvent
}

// Controller is the thread-safe host-side directed fuzzing coordinator plugged into
// modern Syzkaller's pkg/fuzzer.Fuzzer.
type Controller struct {
	mu            sync.RWMutex
	target        *prog.Target
	hitIndex      uint32
	startTime     time.Time
	callPairMap   CallPairMap
	callPairInfos []CallPairInfo
	infoIdxMap    map[int]map[int]int
	prioSum       int

	minDistance uint32
	maxDistance uint32
	hitLog      map[uint32]*HitLogItem
}

// NewController builds a directed Controller from a callfile JSON and enabled syscall map.
func NewController(target *prog.Target, callFile string, enabled map[*prog.Syscall]bool, hitIndex uint32) (*Controller, error) {
	cpMap, err := LoadCallPairFile(callFile, target)
	if err != nil {
		return nil, err
	}
	ctrl := &Controller{
		target:      target,
		hitIndex:    hitIndex,
		startTime:   time.Now(),
		callPairMap: cpMap,
		infoIdxMap:  make(map[int]map[int]int, len(cpMap)),
		minDistance: MaxDist,
		maxDistance: 0,
		hitLog:      make(map[uint32]*HitLogItem),
	}

	isEnabled := func(id int) bool {
		if id < 0 || id >= len(target.Syscalls) {
			return false
		}
		if enabled == nil {
			return true
		}
		return enabled[target.Syscalls[id]]
	}

	for tcall, rcalls := range cpMap {
		if !isEnabled(tcall) {
			continue
		}
		rIdxMap := make(map[int]int)
		candidates := append(append([]int{}, rcalls...), -1)
		for _, rcall := range candidates {
			if rcall != -1 && !isEnabled(rcall) {
				continue
			}
			prio := 1
			if rcall == -1 {
				prio = 0
			}
			ctrl.callPairInfos = append(ctrl.callPairInfos, CallPairInfo{
				Tcall: tcall,
				Rcall: rcall,
				Dists: make([]uint32, 0, MaxStoredDists),
				Prio:  prio,
			})
			ctrl.prioSum += prio
			rIdxMap[rcall] = len(ctrl.callPairInfos) - 1
		}
		if len(rIdxMap) > 0 {
			ctrl.infoIdxMap[tcall] = rIdxMap
		}
	}

	if len(ctrl.callPairInfos) == 0 {
		return nil, fmt.Errorf("syzdirect: all target calls in %s are disabled or unknown", callFile)
	}
	return ctrl, nil
}

// LoadCallPairFile parses inp_<xidx>.json into syscall IDs for the given target.
func LoadCallPairFile(filename string, target *prog.Target) (CallPairMap, error) {
	if filename == "" {
		return nil, fmt.Errorf("empty callfile path")
	}
	b, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("read callfile %s: %w", filename, err)
	}
	var rawPairs []RawCallPair
	if err := json.Unmarshal(b, &rawPairs); err != nil {
		return nil, fmt.Errorf("unmarshal callfile %s: %w", filename, err)
	}

	str2Calls := func(pattern string) []int {
		var res []int
		for _, meta := range target.Syscalls {
			if matchSyscall(meta.Name, pattern) {
				res = append(res, meta.ID)
			}
		}
		return res
	}

	tmp := make(map[int]map[int]bool, len(rawPairs))
	for _, rp := range rawPairs {
		for _, tcall := range str2Calls(rp.Target) {
			rm := tmp[tcall]
			if rm == nil {
				rm = make(map[int]bool, len(rp.Relate))
				tmp[tcall] = rm
			}
			for _, rawR := range rp.Relate {
				for _, rc := range str2Calls(rawR) {
					rm[rc] = true
				}
			}
		}
	}

	out := make(CallPairMap, len(tmp))
	for tcall, rm := range tmp {
		keys := make([]int, 0, len(rm))
		for k := range rm {
			keys = append(keys, k)
		}
		sort.Ints(keys)
		out[tcall] = keys
	}
	return out, nil
}

func matchSyscall(name, pattern string) bool {
	if pattern == name {
		return true
	}
	if len(pattern) > 1 && pattern[len(pattern)-1] == '*' {
		return strings.HasPrefix(name, pattern[:len(pattern)-1])
	}
	return false
}

// SelectCallPair picks a (Tcall, Rcall) pair weighted by inverse distance priority.
func (c *Controller) SelectCallPair(r *rand.Rand) (int, int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.callPairInfos) == 0 {
		return -1, -1
	}
	if c.prioSum <= 0 {
		info := &c.callPairInfos[r.Intn(len(c.callPairInfos))]
		return info.Tcall, info.Rcall
	}
	pick := r.Intn(c.prioSum)
	for i := range c.callPairInfos {
		info := &c.callPairInfos[i]
		if info.Prio > pick {
			return info.Tcall, info.Rcall
		}
		pick -= info.Prio
	}
	last := &c.callPairInfos[len(c.callPairInfos)-1]
	return last.Tcall, last.Rcall
}

// MatchProgram identifies the (Tcall, Rcall) present in p, returning (-1, -1, false) if none.
func (c *Controller) MatchProgram(p *prog.Prog) (tcallID, rcallID int, ok bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for i := len(p.Calls) - 1; i >= 0; i-- {
		cid := p.Calls[i].Meta.ID
		if rMap, exists := c.infoIdxMap[cid]; exists {
			rcallID = -1
			for j := 0; j < i; j++ {
				if _, rok := rMap[p.Calls[j].Meta.ID]; rok {
					rcallID = p.Calls[j].Meta.ID
					break
				}
			}
			return cid, rcallID, true
		}
	}
	return -1, -1, false
}

// RecordFeedback updates call-pair distance priorities and target block hit logs.
func (c *Controller) RecordFeedback(p *prog.Prog, fb CallFeedback) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if fb.MinDist != InvalidDist {
		if fb.MinDist < c.minDistance {
			c.minDistance = fb.MinDist
		}
		if fb.MinDist > c.maxDistance {
			c.maxDistance = fb.MinDist
		}
		if tcall, rcall, ok := c.matchProgramLocked(p); ok {
			c.updateCallDistanceLocked(tcall, rcall, fb.MinDist)
		}
	}

	if len(fb.HitCounts) > 0 {
		serialized := string(p.Serialize())
		for xidx, item := range fb.HitCounts {
			logItem, exists := c.hitLog[xidx]
			if !exists {
				logItem = &HitLogItem{
					FirstHitTime: time.Since(c.startTime),
				}
				c.hitLog[xidx] = logItem
			}
			logItem.Count += item.Count
			if len(logItem.Progs) < 64 {
				logItem.Progs = append(logItem.Progs, serialized)
			}
			for _, cid := range item.CallIds {
				name := "extra"
				if cid >= 0 && cid < len(c.target.Syscalls) {
					name = c.target.Syscalls[cid].Name
				}
				appendUnique(&logItem.HitCalls, name)
			}
		}
	}
}

// ProgWeight returns a scheduling weight (>= 1) favoring programs closer to the target.
func ProgWeight(minDist uint32) int {
	if minDist == InvalidDist {
		return 1
	}
	w := distance2Prio(minDist, 1)
	if w < 1 {
		return 1
	}
	return w
}

// Stats returns (minDist, maxDist, targetHitCount).
func (c *Controller) Stats() (uint32, uint32, uint32) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var hits uint32
	if item, ok := c.hitLog[c.hitIndex]; ok {
		hits = item.Count
	}
	return c.minDistance, c.maxDistance, hits
}

// DumpHitLogJSON serializes the target hit log for persistence.
func (c *Controller) DumpHitLogJSON() ([]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return json.MarshalIndent(c.hitLog, "", "  ")
}

// IntersectSyscallsByName computes the common enabled syscall names across heterogeneous
// architectures (e.g. amd64, arm64, riscv64) where numeric syscall IDs differ.
func IntersectSyscallsByName(archEnabled []map[string]bool) map[string]bool {
	if len(archEnabled) == 0 {
		return nil
	}
	common := make(map[string]bool, len(archEnabled[0]))
	for name, ok := range archEnabled[0] {
		if !ok {
			continue
		}
		allHave := true
		for i := 1; i < len(archEnabled); i++ {
			if !archEnabled[i][name] {
				allHave = false
				break
			}
		}
		if allHave {
			common[name] = true
		}
	}
	return common
}

func (c *Controller) matchProgramLocked(p *prog.Prog) (int, int, bool) {
	for i := len(p.Calls) - 1; i >= 0; i-- {
		cid := p.Calls[i].Meta.ID
		if rMap, exists := c.infoIdxMap[cid]; exists {
			rcallID := -1
			for j := 0; j < i; j++ {
				if _, rok := rMap[p.Calls[j].Meta.ID]; rok {
					rcallID = p.Calls[j].Meta.ID
					break
				}
			}
			return cid, rcallID, true
		}
	}
	return -1, -1, false
}

func (c *Controller) updateCallDistanceLocked(tcallID, rcallID int, dist uint32) {
	rMap, ok := c.infoIdxMap[tcallID]
	if !ok {
		return
	}
	infoIdx, ok := rMap[rcallID]
	if !ok {
		return
	}
	info := &c.callPairInfos[infoIdx]
	dists := info.Dists
	idx, skip := locateDistIndex(dists, dist)
	if skip {
		return
	}
	prevSum := calcDistSum(dists)
	if idx == len(dists) {
		dists = append(dists, dist)
	} else {
		if len(dists) >= MaxStoredDists {
			dists = dists[:MaxStoredDists-1]
		}
		if idx == 0 {
			right := len(dists) - 1
			for right >= 0 && 2*dist < dists[right] {
				right--
			}
			if right >= 0 {
				dists = append([]uint32{dist}, dists[:right+1]...)
			} else {
				dists = []uint32{dist}
			}
		} else {
			tail := append([]uint32{dist}, dists[idx:]...)
			dists = append(dists[:idx], tail...)
		}
	}
	info.Dists = dists
	currSum := calcDistSum(dists)
	if prevSum != currSum {
		c.prioSum -= info.Prio
		info.Prio = distance2Prio(currSum, len(info.Dists))
		c.prioSum += info.Prio
	}
}

func locateDistIndex(dists []uint32, dist uint32) (int, bool) {
	idx := len(dists) - 1
	for idx >= 0 && dists[idx] > dist {
		idx--
	}
	idx++
	if idx >= MaxStoredDists || (len(dists) > 0 && CallPairLimitMulti*dists[0] < dist) {
		return idx, true
	}
	return idx, false
}

func calcDistSum(dists []uint32) uint32 {
	var sum uint32
	for _, d := range dists {
		sum += d
	}
	return sum
}

func distance2Prio(distSum uint32, distSize int) int {
	if distSize <= 0 {
		return 1
	}
	dist := float64(distSum) / float64(distSize)
	if dist < 1000 {
		return int(1000 * math.Exp(dist*(-0.002)))
	}
	left, right := 0.0, 0.0
	switch int(dist / 1000) {
	case 1:
		left, right = 135, 48
	case 2:
		left, right = 48, 16
	case 3:
		left, right = 16, 8
	case 4:
		left, right = 8, 4
	case 5:
		left, right = 4, 2
	}
	if left == right {
		return 1
	}
	return int(left - (left-right)*(float64(int(dist)%1000))/1000.0)
}

func appendUnique(slice *[]string, s string) {
	for _, cur := range *slice {
		if cur == s {
			return
		}
	}
	*slice = append(*slice, s)
}
