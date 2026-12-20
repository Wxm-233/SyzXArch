package xarch

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/syzkaller/pkg/direct"
	"github.com/google/syzkaller/pkg/execbackend"
	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/pkg/fuzzer"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/pkg/rpcserver"
	"github.com/google/syzkaller/pkg/signal"
	"github.com/google/syzkaller/pkg/vminfo"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/vm"
	"github.com/google/syzkaller/vm/dispatcher"
)

// RealArchPool binds one architecture's QEMU vm.Pool, vm.Dispatcher,
// execbackend.Server (managing its arch-specific syz-executor processes),
// and report.Reporter inside the single host syz-manager process.
type RealArchPool struct {
	name     string
	cfg      *mgrconfig.Config
	hitIndex uint32
	debug    bool

	vmPool    *vm.Pool
	poolDisp  *dispatcher.Pool[*vm.Instance]
	cancel    context.CancelFunc
	dispDone  chan struct{}
	backend   execbackend.Server
	reporter  *report.Reporter
	execQueue *queue.PlainQueue

	readyOnce      sync.Once
	readyCh        chan struct{}
	mu             sync.RWMutex
	enabledNames   map[string]bool
	execOpts       flatrpc.ExecOpts
	maxSignal      signal.Signal
	lastCrashTitle string
}

// NewRealArchPool initializes one architecture pool (e.g. linux/amd64, linux/arm64, linux/riscv64).
func NewRealArchPool(cfg *mgrconfig.Config, hitIndex uint32, debug bool) (*RealArchPool, error) {
	// On ARM64 kernels built with 16K/64K pages, MakePosixMmap(contain=true)
	// emits a left guard page at DataOffset-4096 which is unaligned and fails
	// with EINVAL during machine check. os_init() already installs runtime
	// page-sized guard pages, so keep only the aligned main data mmap call.
	if cfg.TargetArch == "arm64" && cfg.Target != nil && cfg.Target.MakeDataMmap != nil {
		origMake := cfg.Target.MakeDataMmap
		cfg.Target.MakeDataMmap = func() []*prog.Call {
			calls := origMake()
			if len(calls) == 3 {
				return []*prog.Call{calls[1]}
			}
			return calls
		}
	}

	osutil.MkdirAll(cfg.Workdir)
	vmPool, err := vm.Create(cfg, debug)
	if err != nil {
		return nil, fmt.Errorf("xarch[%s]: vm.Create: %w", cfg.TargetArch, err)
	}
	rep, err := report.NewReporter(cfg)
	if err != nil {
		vmPool.Close()
		return nil, fmt.Errorf("xarch[%s]: report.NewReporter: %w", cfg.TargetArch, err)
	}

	p := &RealArchPool{
		name:         cfg.TargetArch,
		cfg:          cfg,
		hitIndex:     hitIndex,
		debug:        debug,
		vmPool:       vmPool,
		reporter:     rep,
		execQueue:    queue.Plain(),
		readyCh:      make(chan struct{}),
		enabledNames: make(map[string]bool),
	}

	// Ensure each arch pool listens on its own ephemeral loopback RPC port
	// so all heterogeneous pools coexist cleanly inside one syz-manager process.
	if cfg.RPC == "" {
		cfg.RPC = "127.0.0.1:0"
	}

	rpcCfg := &rpcserver.RemoteConfig{
		Config:  cfg,
		Manager: p,
		Stats:   rpcserver.NewNamedStats(cfg.TargetArch),
		Debug:   debug,
		Logf: func(level int, msg string, args ...any) {
			log.Logf(level, "[xarch:%s] "+msg, append([]any{cfg.TargetArch}, args...)...)
		},
	}
	backend, err := execbackend.New(rpcCfg)
	if err != nil {
		vmPool.Close()
		return nil, fmt.Errorf("xarch[%s]: execbackend.New: %w", cfg.TargetArch, err)
	}
	if err := backend.Setup(); err != nil {
		vmPool.Close()
		return nil, fmt.Errorf("xarch[%s]: backend.Setup: %w", cfg.TargetArch, err)
	}
	p.backend = backend
	p.poolDisp = vm.NewDispatcher(vmPool, p.runVMInstance)
	return p, nil
}

// Start boots the RPC server and VM dispatcher loop for this architecture pool.
func (p *RealArchPool) Start(ctx context.Context) {
	runCtx, cancel := context.WithCancel(ctx)
	p.cancel = cancel
	p.dispDone = make(chan struct{})
	go func() {
		if err := p.backend.Serve(runCtx); err != nil && runCtx.Err() == nil {
			log.Errorf("[xarch:%s] rpcserver stopped: %v", p.name, err)
		}
	}()
	go func() {
		defer close(p.dispDone)
		p.poolDisp.Loop(runCtx)
	}()
}

// Close shuts down the backend and VM pool cleanly.
func (p *RealArchPool) Close() {
	if p.cancel != nil {
		p.cancel()
	}
	if p.dispDone != nil {
		<-p.dispDone
	}
	if p.backend != nil {
		_ = p.backend.Close()
	}
	if p.vmPool != nil {
		p.vmPool.Close()
	}
}

// WaitReady blocks until the architecture VM finishes MachineChecked().
func (p *RealArchPool) WaitReady(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.readyCh:
		return nil
	}
}

func (p *RealArchPool) runVMInstance(ctx context.Context, inst *vm.Instance, updInfo dispatcher.UpdateInfo) {
	reps, err := p.backend.RunRequests(ctx, inst, p.reporter, updInfo)
	if err != nil && ctx.Err() == nil {
		log.Logf(1, "[xarch:%s] VM #%d exited: %v", p.name, inst.Index(), err)
	}
	for _, rep := range reps {
		if rep == nil {
			continue
		}
		_ = p.reporter.Symbolize(rep)
		p.mu.Lock()
		p.lastCrashTitle = rep.Title
		p.mu.Unlock()
		log.Logf(0, "[xarch:%s] VM #%d CRASH: %s", p.name, inst.Index(), rep.Title)
		crashDir := filepath.Join(p.cfg.Workdir, "crashes", p.name)
		_ = os.MkdirAll(crashDir, 0755)
		crashFile := fmt.Sprintf("vm%d_%d.txt", inst.Index(), time.Now().UnixNano())
		_ = os.WriteFile(filepath.Join(crashDir, crashFile), rep.Report, 0644)
	}
}

// --- rpcserver.Manager implementation ---

func (p *RealArchPool) MaxSignal() signal.Signal {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.maxSignal.Copy()
}

func (p *RealArchPool) BugFrames() ([]string, []string) { return nil, nil }

func (p *RealArchPool) CoverageFilter(modules []*vminfo.KernelModule) ([]uint64, error) {
	return nil, nil
}

func (p *RealArchPool) MachineChecked(features flatrpc.Feature, syscalls map[*prog.Syscall]bool,
	capabilities *vminfo.Capabilities) error {
	p.mu.Lock()
	names := make(map[string]bool, len(syscalls))
	for sc := range syscalls {
		names[sc.Name] = true
	}
	p.enabledNames = names
	p.execOpts = fuzzer.DefaultExecOpts(p.cfg, features, p.debug)
	p.mu.Unlock()

	p.backend.SetSource(queue.Retry(queue.DefaultOpts(p.execQueue, p.execOpts)))
	log.Logf(0, "[xarch:%s] machine checked: %d enabled syscalls", p.name, len(names))
	p.readyOnce.Do(func() { close(p.readyCh) })
	return nil
}

// --- ArchExecutor implementation ---

func (p *RealArchPool) Name() string { return p.name }

func (p *RealArchPool) Target() *prog.Target { return p.cfg.Target }

func (p *RealArchPool) EnabledCallNames() map[string]bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	cp := make(map[string]bool, len(p.enabledNames))
	for k, v := range p.enabledNames {
		cp[k] = v
	}
	return cp
}

// Execute deserializes the canonical text program with this architecture's own
// *prog.Target, runs it on an arch-specific syz-executor, and extracts KCOV
// distance, target hit counts, and boundary observation events.
func (p *RealArchPool) Execute(ctx context.Context, progBytes []byte) *ArchResult {
	archProg, err := p.cfg.Target.Deserialize(progBytes, prog.NonStrict)
	if err != nil || archProg == nil || len(archProg.Calls) == 0 {
		return &ArchResult{
			Arch:        p.name,
			DeserFailed: true,
			MinDist:     direct.InvalidDist,
			Err:         fmt.Sprintf("deserialize failed: %v", err),
		}
	}
	// Translate arch-dependent UAPI flags (e.g. O_DIRECT 0x4000 <-> 0x10000 on arm64, MAP_32BIT)
	// before executing on this architecture while preserving unknown/mutated residual bits.
	CanonicalizeProgForArch(archProg, "amd64", p.name)

	p.mu.RLock()
	opts := p.execOpts
	p.mu.RUnlock()
	opts.ExecFlags |= flatrpc.ExecFlagCollectSignal | flatrpc.ExecFlagCollectCover

	req := &queue.Request{
		Type:     flatrpc.RequestTypeProgram,
		Prog:     archProg,
		ExecOpts: opts,
	}
	p.execQueue.Submit(req)
	res := req.Wait(ctx)
	out := convertQueueResult(p.name, archProg, res, p.hitIndex)
	if out.Crashed {
		p.mu.RLock()
		out.CrashTitle = p.lastCrashTitle
		p.mu.RUnlock()
	}
	return out
}

func convertQueueResult(arch string, p *prog.Prog, res *queue.Result, hitIndex uint32) *ArchResult {
	out := &ArchResult{
		Arch:    arch,
		Status:  res.Status,
		Crashed: res.Status == queue.Crashed,
		Hanged:  res.Status == queue.Hanged,
		MinDist: direct.InvalidDist,
		AllHits: make(map[uint32]uint32),
	}
	if res.Err != nil {
		out.Err = res.Err.Error()
	}
	if res.Info == nil {
		return out
	}
	out.ElapsedNS = res.Info.Elapsed

	collectCall := func(ci *flatrpc.CallInfo, callName string, appendCall bool) {
		if ci == nil {
			return
		}
		if ci.MinDist < out.MinDist {
			out.MinDist = ci.MinDist
		}
		hits := make(map[uint32]uint32)
		for i := 0; i+1 < len(ci.HitPairs); i += 2 {
			xidx := ci.HitPairs[i]
			cnt := ci.HitPairs[i+1]
			hits[xidx] += cnt
			out.AllHits[xidx] += cnt
			if xidx == hitIndex {
				out.TargetHits += cnt
			}
		}
		var obs []direct.ObsEvent
		for i := 0; i+2 < len(ci.ObsEvents); i += 3 {
			meta := ci.ObsEvents[i]
			ev := direct.ObsEvent{
				ObsID: uint32(meta & 0xFFFFFFFF),
				Phase: uint16((meta >> 32) & 0xFFFF),
				Flags: uint16((meta >> 48) & 0xFFFF),
				Val:   ci.ObsEvents[i+1],
				Aux:   ci.ObsEvents[i+2],
			}
			obs = append(obs, ev)
			out.ObsEvents = append(out.ObsEvents, ev)
		}
		if appendCall {
			out.Calls = append(out.Calls, CallOutcome{
				CallName:  callName,
				Errno:     ci.Error,
				RetVal:    ci.RetVal,
				Flags:     ci.Flags,
				MinDist:   ci.MinDist,
				HitCounts: hits,
				ObsEvents: obs,
				SignalLen: len(ci.Signal),
			})
		}
	}

	for idx, ci := range res.Info.Calls {
		name := fmt.Sprintf("call_%d", idx)
		if idx < len(p.Calls) {
			name = p.Calls[idx].Meta.Name
		}
		collectCall(ci, name, true)
	}
	collectCall(res.Info.Extra, "extra", false)
	return out
}

// RunMultiArchManager boots all heterogeneous architecture pools inside one
// syz-manager process, waits for machine checks, and runs the Coordinator loop.
func RunMultiArchManager(ctx context.Context, primaryCfg *mgrconfig.Config, extraConfigPaths []string,
	coordCfg CoordinatorConfig, debug bool) error {
	allCfgs := []*mgrconfig.Config{primaryCfg}
	for _, path := range extraConfigPaths {
		cfg, err := mgrconfig.LoadFile(path)
		if err != nil {
			return fmt.Errorf("load xarch config %s: %w", path, err)
		}
		allCfgs = append(allCfgs, cfg)
	}
	if len(allCfgs) < 2 {
		return fmt.Errorf("xarch mode requires at least 2 configs (-config + -xarch-configs)")
	}
	seenArch := make(map[string]bool, len(allCfgs))
	for _, cfg := range allCfgs {
		if seenArch[cfg.TargetArch] {
			return fmt.Errorf("xarch mode: duplicate architecture %q in configs", cfg.TargetArch)
		}
		seenArch[cfg.TargetArch] = true
	}

	pools := make([]*RealArchPool, 0, len(allCfgs))
	executors := make([]ArchExecutor, 0, len(allCfgs))
	for _, cfg := range allCfgs {
		pool, err := NewRealArchPool(cfg, coordCfg.HitIndex, debug)
		if err != nil {
			for _, p := range pools {
				p.Close()
			}
			return err
		}
		pools = append(pools, pool)
		executors = append(executors, pool)
		pool.Start(ctx)
	}
	defer func() {
		for _, p := range pools {
			p.Close()
		}
	}()

	log.Logf(0, "xarch: waiting for %d architecture pools to finish machine check...", len(pools))
	for _, p := range pools {
		if err := p.WaitReady(ctx); err != nil {
			return fmt.Errorf("wait for arch %s: %w", p.Name(), err)
		}
	}

	coord, err := NewCoordinator(coordCfg, executors)
	if err != nil {
		return err
	}
	log.Logf(0, "xarch: starting synchronous multi-arch fuzzing loop...")
	coord.Run(ctx)
	return nil
}
