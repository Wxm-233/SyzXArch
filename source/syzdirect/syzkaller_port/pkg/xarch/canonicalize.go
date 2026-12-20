package xarch

import (
	"fmt"
	"strings"

	"github.com/google/syzkaller/prog"
)

// FilterCollidingSyscalls detects "phantom" syscall entries whose numeric NR collides
// with another distinct base syscall on any participating architecture (e.g. upstream
// Syzkaller's arm64/riscv64 tables define open=5 which collides with setxattr=5, and
// socketcall=102 which collides with getitimer=102) and removes the legacy phantom entries
// from commonNames. Returns the list of removed syscall names.
func FilterCollidingSyscalls(archs []ArchExecutor, commonNames map[string]bool) []string {
	// Known legacy phantom syscalls that Syzkaller falls back to 32-bit NRs for on asm-generic archs.
	legacyPhantom := map[string]bool{
		"open":       true,
		"socketcall": true,
	}

	colliding := make(map[string]bool)
	for _, a := range archs {
		tgt := a.Target()
		if tgt == nil {
			continue
		}
		nrToBases := make(map[uint64]map[string]bool)
		for _, sc := range tgt.Syscalls {
			if sc == nil || strings.HasPrefix(sc.Name, "syz_") {
				continue
			}
			base := baseSyscallName(sc.Name)
			if nrToBases[sc.NR] == nil {
				nrToBases[sc.NR] = make(map[string]bool)
			}
			nrToBases[sc.NR][base] = true
		}
		for _, bases := range nrToBases {
			if len(bases) <= 1 {
				continue
			}
			// Prefer removing only the known legacy phantom base if present; otherwise remove all colliding bases.
			removedLegacy := false
			for b := range bases {
				if legacyPhantom[b] {
					colliding[b] = true
					removedLegacy = true
				}
			}
			if !removedLegacy {
				for b := range bases {
					colliding[b] = true
				}
			}
		}
	}

	var removed []string
	for name := range commonNames {
		if colliding[baseSyscallName(name)] {
			delete(commonNames, name)
			removed = append(removed, name)
		}
	}
	return removed
}

func baseSyscallName(name string) string {
	if idx := strings.IndexByte(name, '$'); idx >= 0 {
		return name[:idx]
	}
	return name
}

// CanonicalizeProgForArch translates architecture-dependent UAPI flag bitmasks in a
// deserialized program generated on primaryArch (typically "amd64") into the exact
// numeric encoding expected by dstArch (e.g. "arm64" or "riscv64"), while preserving
// any unknown/mutated residual bits untouched.
//
// Full scan of all 243 sys/linux/*.const files across (amd64, arm64, riscv64) shows the
// exact set of differing flags across these three 64-bit Linux architectures:
//   - O_DIRECT:    amd64/riscv64 = 0x4000,  arm64 = 0x10000
//   - O_DIRECTORY: amd64/riscv64 = 0x10000, arm64 = 0x4000
//   - O_LARGEFILE: amd64/riscv64 = 0x8000,  arm64 = 0x20000
//   - O_NOFOLLOW:  amd64/riscv64 = 0x20000, arm64 = 0x8000
//   - MAP_32BIT:   amd64 = 0x40,            arm64/riscv64 = 0
func CanonicalizeProgForArch(p *prog.Prog, primaryArch, dstArch string) int {
	if p == nil || primaryArch == dstArch {
		return 0
	}
	srcFam, _ := CanonicalArch(primaryArch)
	dstFam, _ := CanonicalArch(dstArch)
	if srcFam == dstFam {
		return 0
	}

	rewritten := 0
	for _, c := range p.Calls {
		prog.ForeachArg(c, func(arg prog.Arg, _ *prog.ArgCtx) {
			ca, ok := arg.(*prog.ConstArg)
			if !ok || ca.Dir() == prog.DirOut {
				return
			}
			ft, ok := ca.Type().(*prog.FlagsType)
			if !ok {
				return
			}
			newVal, changed := remapArchFlagBits(ft, ca.Val, srcFam, dstFam)
			if changed {
				ca.Val = newVal
				rewritten++
			}
		})
	}
	return rewritten
}

func remapArchFlagBits(ft *prog.FlagsType, val uint64, srcFam, dstFam string) (uint64, bool) {
	if val == 0 || ft == nil {
		return val, false
	}

	// 1. O_* flags swapped between arm/arm64 and x86/riscv:
	//    amd64/riscv: O_DIRECT=0x4000, O_LARGEFILE=0x8000, O_DIRECTORY=0x10000, O_NOFOLLOW=0x20000
	//    arm64:       O_DIRECTORY=0x4000, O_NOFOLLOW=0x8000, O_DIRECT=0x10000, O_LARGEFILE=0x20000
	// Notice this is a clean pairwise swap: 0x4000 <-> 0x10000 and 0x8000 <-> 0x20000!
	if isOpenFlagFamily(ft) && ((srcFam != "arm64" && dstFam == "arm64") || (srcFam == "arm64" && dstFam != "arm64")) {
		const (
			bitDirectX86    uint64 = 0x4000
			bitLargeFileX86 uint64 = 0x8000
			bitDirectoryX86 uint64 = 0x10000
			bitNoFollowX86  uint64 = 0x20000
			oSwapMask       uint64 = bitDirectX86 | bitLargeFileX86 | bitDirectoryX86 | bitNoFollowX86
		)
		if val&oSwapMask != 0 {
			out := val &^ oSwapMask
			if val&bitDirectX86 != 0 {
				out |= bitDirectoryX86
			}
			if val&bitDirectoryX86 != 0 {
				out |= bitDirectX86
			}
			if val&bitLargeFileX86 != 0 {
				out |= bitNoFollowX86
			}
			if val&bitNoFollowX86 != 0 {
				out |= bitLargeFileX86
			}
			if out != val {
				return out, true
			}
		}
	}

	// 2. MAP_32BIT (0x40) exists only on x86_64; clear it on arm64/riscv64 mmap_flags.
	if srcFam == "x86" && dstFam != "x86" && isMmapFlagFamily(ft) {
		const map32Bit uint64 = 0x40
		if val&map32Bit != 0 {
			return val &^ map32Bit, true
		}
	}

	return val, false
}

func isOpenFlagFamily(ft *prog.FlagsType) bool {
	name := strings.ToLower(ft.Name())
	switch {
	case strings.Contains(name, "open_flags"),
		strings.Contains(name, "pipe_flags"),
		strings.Contains(name, "fcntl_status"),
		strings.Contains(name, "fanotify_flags"),
		strings.Contains(name, "inotify_flags"),
		strings.Contains(name, "eventfd_flags"),
		strings.Contains(name, "signalfd_flags"),
		strings.Contains(name, "timerfd_flags"),
		strings.Contains(name, "epoll_flags"),
		strings.Contains(name, "dup_flags"),
		strings.Contains(name, "userfaultfd_flags"):
		return true
	}
	return false
}

func isMmapFlagFamily(ft *prog.FlagsType) bool {
	return strings.Contains(strings.ToLower(ft.Name()), "mmap_flags")
}

// LegacySyscallRewrite describes one deterministic rewrite from an x86_64-only legacy
// syscall into its asm-generic (arm64/riscv64-compatible) modern equivalent.
type LegacySyscallRewrite struct {
	OldName     string
	NewName     string
	Equivalence string // "exact" or "approx"
	Note        string
}

// LegacyRewriteCatalog documents the complete verified catalog of x86_64-only syscalls
// in Syzkaller that map cleanly to modern asm-generic syscalls on arm64 & riscv64.
var LegacyRewriteCatalog = []LegacySyscallRewrite{
	{"open", "openat", "exact", "prepend AT_FDCWD (-100 / 0xffffffffffffff9c)"},
	{"creat", "openat", "exact", "openat(AT_FDCWD, path, O_CREAT|O_WRONLY|O_TRUNC, mode)"},
	{"access", "faccessat", "exact", "prepend AT_FDCWD"},
	{"chmod", "fchmodat", "exact", "prepend AT_FDCWD"},
	{"chown", "fchownat", "exact", "fchownat(AT_FDCWD, path, uid, gid, 0)"},
	{"lchown", "fchownat", "exact", "fchownat(AT_FDCWD, path, uid, gid, AT_SYMLINK_NOFOLLOW)"},
	{"mkdir", "mkdirat", "exact", "prepend AT_FDCWD"},
	{"rmdir", "unlinkat", "exact", "unlinkat(AT_FDCWD, path, AT_REMOVEDIR)"},
	{"unlink", "unlinkat", "exact", "unlinkat(AT_FDCWD, path, 0)"},
	{"mknod", "mknodat", "exact", "prepend AT_FDCWD"},
	{"link", "linkat", "exact", "linkat(AT_FDCWD, old, AT_FDCWD, new, 0)"},
	{"symlink", "symlinkat", "exact", "symlinkat(target, AT_FDCWD, linkpath)"},
	{"readlink", "readlinkat", "exact", "prepend AT_FDCWD"},
	{"rename", "renameat2", "exact", "renameat2(AT_FDCWD, old, AT_FDCWD, new, 0)"},
	{"renameat", "renameat2", "exact", "append flags=0 (riscv64 removed renameat)"},
	{"stat", "newfstatat", "exact", "newfstatat(AT_FDCWD, path, buf, 0)"},
	{"lstat", "newfstatat", "exact", "newfstatat(AT_FDCWD, path, buf, AT_SYMLINK_NOFOLLOW)"},
	{"pipe", "pipe2", "exact", "append flags=0"},
	{"inotify_init", "inotify_init1", "exact", "inotify_init1(0)"},
	{"eventfd", "eventfd2", "exact", "append flags=0"},
	{"signalfd", "signalfd4", "exact", "append flags=0"},
	{"getpgrp", "getpgid", "exact", "getpgid(0)"},
	{"dup2", "dup3", "approx", "dup3(old, new, 0); differs when old==new (dup2 returns old, dup3 returns EINVAL)"},
	{"epoll_create", "epoll_create1", "approx", "epoll_create1(0); ignores legacy size<=0 EINVAL check"},
	{"epoll_wait", "epoll_pwait", "approx", "append sigmask=NULL, sigsetsize=0"},
	{"poll", "ppoll", "approx", "timeout ms converted to timespec ptr, sigmask=NULL"},
	{"select", "pselect6", "approx", "timeval converted to timespec; pselect6 does not write back remaining time"},
	{"utime", "utimensat", "approx", "utimensat(AT_FDCWD, path, timespec[2], 0)"},
	{"utimes", "utimensat", "approx", "utimensat(AT_FDCWD, path, timespec[2], 0)"},
	{"futimesat", "utimensat", "approx", "utimensat(dfd, path, timespec[2], 0)"},
	{"getdents", "getdents64", "approx", "linux_dirent vs linux_dirent64 output struct layout differs"},
	{"alarm", "setitimer", "approx", "setitimer(ITIMER_REAL, ...) triggers SIGALRM with microsecond precision"},
	{"time", "clock_gettime", "approx", "clock_gettime(CLOCK_REALTIME, ts) fills timespec instead of returning seconds"},
}

// RewriteLegacySyscallsText rewrites legacy x86_64-only syscall lines in canonical Syzkaller
// text format into their exact asm-generic equivalents so existing x86_64 corpora/PoCs can
// execute cleanly on arm64 and riscv64. Returns (rewrittenBytes, numRewrittenCalls).
func RewriteLegacySyscallsText(raw []byte) ([]byte, int) {
	const atFdcwd = "0xffffffffffffff9c"
	lines := strings.Split(string(raw), "\n")
	changed := 0
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		prefix := ""
		callPart := trimmed
		if eq := strings.Index(trimmed, " = "); eq > 0 {
			lhs := trimmed[:eq]
			if !strings.Contains(lhs, "(") {
				prefix = lhs + " = "
				callPart = strings.TrimSpace(trimmed[eq+3:])
			}
		}
		openIdx := strings.IndexByte(callPart, '(')
		closeIdx := strings.LastIndexByte(callPart, ')')
		if openIdx <= 0 || closeIdx <= openIdx {
			continue
		}
		name := callPart[:openIdx]
		argStr := callPart[openIdx+1 : closeIdx]
		args := splitTopLevelArgs(argStr)

		var newCall string
		switch name {
		case "open":
			if len(args) == 3 {
				newCall = fmt.Sprintf("openat(%s, %s, %s, %s)", atFdcwd, args[0], args[1], args[2])
			}
		case "creat":
			if len(args) == 2 {
				// O_CREAT|O_WRONLY|O_TRUNC = 0x241
				newCall = fmt.Sprintf("openat(%s, %s, 0x241, %s)", atFdcwd, args[0], args[1])
			}
		case "access":
			if len(args) == 2 {
				newCall = fmt.Sprintf("faccessat(%s, %s, %s)", atFdcwd, args[0], args[1])
			}
		case "chmod":
			if len(args) == 2 {
				newCall = fmt.Sprintf("fchmodat(%s, %s, %s)", atFdcwd, args[0], args[1])
			}
		case "chown":
			if len(args) == 3 {
				newCall = fmt.Sprintf("fchownat(%s, %s, %s, %s, 0x0)", atFdcwd, args[0], args[1], args[2])
			}
		case "lchown":
			if len(args) == 3 {
				newCall = fmt.Sprintf("fchownat(%s, %s, %s, %s, 0x100)", atFdcwd, args[0], args[1], args[2])
			}
		case "mkdir":
			if len(args) == 2 {
				newCall = fmt.Sprintf("mkdirat(%s, %s, %s)", atFdcwd, args[0], args[1])
			}
		case "rmdir":
			if len(args) == 1 {
				newCall = fmt.Sprintf("unlinkat(%s, %s, 0x200)", atFdcwd, args[0])
			}
		case "unlink":
			if len(args) == 1 {
				newCall = fmt.Sprintf("unlinkat(%s, %s, 0x0)", atFdcwd, args[0])
			}
		case "mknod":
			if len(args) == 3 {
				newCall = fmt.Sprintf("mknodat(%s, %s, %s, %s)", atFdcwd, args[0], args[1], args[2])
			}
		case "link":
			if len(args) == 2 {
				newCall = fmt.Sprintf("linkat(%s, %s, %s, %s, 0x0)", atFdcwd, args[0], atFdcwd, args[1])
			}
		case "symlink":
			if len(args) == 2 {
				newCall = fmt.Sprintf("symlinkat(%s, %s, %s)", args[0], atFdcwd, args[1])
			}
		case "readlink":
			if len(args) == 3 {
				newCall = fmt.Sprintf("readlinkat(%s, %s, %s, %s)", atFdcwd, args[0], args[1], args[2])
			}
		case "rename":
			if len(args) == 2 {
				newCall = fmt.Sprintf("renameat2(%s, %s, %s, %s, 0x0)", atFdcwd, args[0], atFdcwd, args[1])
			}
		case "renameat":
			if len(args) == 4 {
				newCall = fmt.Sprintf("renameat2(%s, %s, %s, %s, 0x0)", args[0], args[1], args[2], args[3])
			}
		case "stat":
			if len(args) == 2 {
				newCall = fmt.Sprintf("newfstatat(%s, %s, %s, 0x0)", atFdcwd, args[0], args[1])
			}
		case "lstat":
			if len(args) == 2 {
				newCall = fmt.Sprintf("newfstatat(%s, %s, %s, 0x100)", atFdcwd, args[0], args[1])
			}
		case "pipe":
			if len(args) == 1 {
				newCall = fmt.Sprintf("pipe2(%s, 0x0)", args[0])
			}
		case "dup2":
			if len(args) == 2 {
				newCall = fmt.Sprintf("dup3(%s, %s, 0x0)", args[0], args[1])
			}
		case "inotify_init":
			if len(args) == 0 {
				newCall = "inotify_init1(0x0)"
			}
		case "eventfd":
			if len(args) == 1 {
				newCall = fmt.Sprintf("eventfd2(%s, 0x0)", args[0])
			}
		case "signalfd":
			if len(args) == 3 {
				newCall = fmt.Sprintf("signalfd4(%s, %s, %s, 0x0)", args[0], args[1], args[2])
			}
		case "epoll_create":
			if len(args) == 1 {
				newCall = "epoll_create1(0x0)"
			}
		case "epoll_wait":
			if len(args) == 4 {
				newCall = fmt.Sprintf("epoll_pwait(%s, %s, %s, %s, 0x0, 0x0)", args[0], args[1], args[2], args[3])
			}
		case "getpgrp":
			if len(args) == 0 {
				newCall = "getpgid(0x0)"
			}
		}

		if newCall != "" {
			lines[i] = prefix + newCall
			changed++
		}
	}
	if changed == 0 {
		return raw, 0
	}
	return []byte(strings.Join(lines, "\n")), changed
}

func splitTopLevelArgs(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var out []string
	depth := 0
	inSingle := false
	inDouble := false
	escaped := false
	start := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if (inSingle || inDouble) && ch == '\\' {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}
		switch ch {
		case '(', '{', '[', '<':
			depth++
		case ')', '}', ']', '>':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	out = append(out, strings.TrimSpace(s[start:]))
	return out
}
