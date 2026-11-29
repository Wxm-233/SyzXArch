// syz-direct-trmap generates target2relate2.json from the target's syzlang
// resource producer/consumer relationships for TargetPointAnalyze.py.
// Compatible with modern upstream Syzkaller (Go 1.22+).
package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"
	"sort"
	"strings"

	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

type CallMapItem struct {
	Module      string
	FullVersion []string
	SimpVersion []string
	TrimVersion []string
}

func isFileGenCallName(name string) bool {
	return strings.HasPrefix(name, "mk") || strings.HasPrefix(name, "open") || name == "creat" ||
		(strings.Contains(name, "mount") && !strings.Contains(name, "umount") && name != "move_mount")
}

func isCompatibleResource(dst, src []string) bool {
	if len(dst) > len(src) {
		return false
	}
	for i, k := range dst {
		if k != src[i] {
			return false
		}
	}
	return true
}

func getSimpleResources(c *prog.Syscall) (inpRescs []*prog.ResourceDesc, outRescs []*prog.ResourceDesc, hasFileInput bool) {
	inpDedup := make(map[*prog.ResourceDesc]bool)
	outDedup := make(map[*prog.ResourceDesc]bool)
	prog.ForeachCallType(c, func(typ prog.Type, ctx *prog.TypeCtx) {
		if typ.Optional() {
			ctx.Stop = true
			return
		}
		switch t := typ.(type) {
		case *prog.ResourceType:
			if ctx.Dir != prog.DirOut && !inpDedup[t.Desc] {
				inpDedup[t.Desc] = true
				inpRescs = append(inpRescs, t.Desc)
			}
			if ctx.Dir != prog.DirIn && !outDedup[t.Desc] {
				outDedup[t.Desc] = true
				outRescs = append(outRescs, t.Desc)
			}
		case *prog.BufferType:
			if ctx.Dir != prog.DirOut && t.Kind == prog.BufferFilename {
				hasFileInput = true
			}
		case *prog.StructType, *prog.UnionType:
			ctx.Stop = true
		}
	})
	return
}

func main() {
	flagOS := flag.String("os", "linux", "target OS")
	flagArch := flag.String("arch", "amd64", "target arch")
	flagOut := flag.String("out", "target2relate2.json", "output JSON path")
	flag.Parse()

	target, err := prog.GetTarget(*flagOS, *flagArch)
	if err != nil {
		log.Fatalf("GetTarget(%s/%s): %v", *flagOS, *flagArch, err)
	}

	call2OutRescs := make([][]*prog.ResourceDesc, len(target.Syscalls))
	inpResc2Calls := make(map[*prog.ResourceDesc][]int, len(target.Resources))
	fileGenCalls := make(map[int]bool)
	var fileUseCalls []int

	for metaID, meta := range target.Syscalls {
		inpRescs, outRescs, hasFileInput := getSimpleResources(meta)
		if len(outRescs) > 0 {
			call2OutRescs[metaID] = outRescs
		}
		if hasFileInput {
			if isFileGenCallName(meta.Name) {
				fileGenCalls[metaID] = true
			} else {
				fileUseCalls = append(fileUseCalls, metaID)
			}
		}
		for _, inpResc := range inpRescs {
			inpResc2Calls[inpResc] = append(inpResc2Calls[inpResc], metaID)
		}
	}

	resc2FullUsers := make(map[*prog.ResourceDesc][]int, len(target.Resources))
	for _, res := range target.Resources {
		userSet := make(map[int]bool)
		for inpResc, calls := range inpResc2Calls {
			if isCompatibleResource(inpResc.Kind, res.Kind) {
				for _, call := range calls {
					userSet[call] = true
				}
			}
		}
		if len(userSet) > 0 {
			users := make([]int, 0, len(userSet))
			for call := range userSet {
				users = append(users, call)
			}
			resc2FullUsers[res] = users
		}
	}

	callCtorMap := make(map[int][]int, len(target.Syscalls))
	for srcCallID, outRescs := range call2OutRescs {
		userSet := make(map[int]bool)
		for _, outResc := range outRescs {
			for _, u := range resc2FullUsers[outResc] {
				userSet[u] = true
			}
		}
		if fileGenCalls[srcCallID] {
			for _, u := range fileUseCalls {
				userSet[u] = true
			}
		}
		for u := range userSet {
			callCtorMap[u] = append(callCtorMap[u], srcCallID)
		}
	}

	callIDs2Names := func(ids []int) []string {
		if len(ids) == 0 {
			return nil
		}
		sort.Ints(ids)
		res := make([]string, 0, len(ids))
		prev := -1
		for _, id := range ids {
			if id == prev {
				continue
			}
			prev = id
			res = append(res, target.Syscalls[id].Name)
		}
		return res
	}

	outMap := make(map[string]CallMapItem, len(callCtorMap))
	for tcall, rcalls := range callCtorMap {
		names := callIDs2Names(rcalls)
		outMap[target.Syscalls[tcall].Name] = CallMapItem{
			SimpVersion: names,
			TrimVersion: names,
		}
	}

	data, err := json.MarshalIndent(outMap, "", "\t")
	if err != nil {
		log.Fatalf("marshal failed: %v", err)
	}
	if err := os.WriteFile(*flagOut, data, 0644); err != nil {
		log.Fatalf("write %s failed: %v", *flagOut, err)
	}
}
