// syz-features extracts syscall device/socket/constant signatures from modern
// upstream Syzkaller's syzlang descriptions for InterfaceGenerate.py.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

var (
	flagOS   = flag.String("os", runtime.GOOS, "target os")
	flagArch = flag.String("arch", runtime.GOARCH, "target arch")
)

var (
	resourceCtorMap   = make(map[*prog.Syscall][]string)
	resourceDeviceMap = make(map[*prog.ResourceType][]string)
)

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

func extractResourceDevice(resourceArg *prog.ResourceType, target *prog.Target) []string {
	if res, ok := resourceDeviceMap[resourceArg]; ok {
		return res
	}
	if resourceArg.Desc.Name == "fd" {
		return []string{"fd"}
	}
	if resourceArg.Desc.Name == "sock" {
		return []string{"socket-[0]-[0]-[0]"}
	}

	res := make([]string, 0)
	ctors := append(resourceArg.Desc.Ctors[:0:0], resourceArg.Desc.Ctors...)
	for _, sub := range target.Resources {
		if isCompatibleResource(resourceArg.Desc.Kind, sub.Kind) {
			ctors = append(ctors, sub.Ctors...)
		}
	}

	for _, ctor := range ctors {
		ctorCall := ctor.Call
		if ctorCall == nil || ctorCall.Ret == nil {
			continue
		}
		retRes, ok := ctorCall.Ret.(*prog.ResourceType)
		if !ok {
			continue
		}
		if isCompatibleResource(resourceArg.Desc.Kind, retRes.Desc.Kind) {
			res = append(res, processResourceCtor(ctorCall, target)...)
		}
	}
	if len(res) == 0 {
		res = []string{resourceArg.TypeName}
	}
	resourceDeviceMap[resourceArg] = res
	return res
}

func processIntValue(arg prog.Field) []uint64 {
	switch t := arg.Type.(type) {
	case *prog.FlagsType:
		return t.Vals
	case *prog.ConstType:
		return []uint64{t.Val}
	default:
		return []uint64{0}
	}
}

func processResourceCtor(ctorCall *prog.Syscall, target *prog.Target) []string {
	if res, ok := resourceCtorMap[ctorCall]; ok {
		return res
	}
	var res []string
	switch {
	case strings.HasPrefix(ctorCall.Name, "openat") && len(ctorCall.Args) > 1:
		if ptr, ok := ctorCall.Args[1].Type.(*prog.PtrType); ok {
			if buf, ok := ptr.Elem.(*prog.BufferType); ok {
				for _, val := range buf.Values {
					res = append(res, strings.TrimSuffix(val, "\x00"))
				}
			}
		}
	case strings.HasPrefix(ctorCall.Name, "syz_open_dev$") && len(ctorCall.Args) > 0:
		switch t := ctorCall.Args[0].Type.(type) {
		case *prog.PtrType:
			if buf, ok := t.Elem.(*prog.BufferType); ok {
				for _, val := range buf.Values {
					res = append(res, strings.TrimSuffix(val, "\x00"))
				}
			}
		case *prog.ConstType:
			devType := ""
			if t.Val == 0xc {
				devType = "char"
			} else if t.Val == 0xb {
				devType = "block"
			}
			if len(ctorCall.Args) > 1 {
				if major, ok := ctorCall.Args[1].Type.(*prog.ConstType); ok {
					res = []string{fmt.Sprintf("/dev/%s/%d", devType, major.Val)}
				}
			}
		}
	case strings.HasPrefix(ctorCall.Name, "ioctl$") && len(ctorCall.Args) > 0:
		if ioctlRes, ok := ctorCall.Args[0].Type.(*prog.ResourceType); ok {
			if retRes, ok := ctorCall.Ret.(*prog.ResourceType); ok && ioctlRes != retRes {
				res = extractResourceDevice(ioctlRes, target)
			}
		}
	case (strings.HasPrefix(ctorCall.Name, "socket$") ||
		strings.HasPrefix(ctorCall.Name, "syz_init_net_socket$") ||
		strings.HasPrefix(ctorCall.Name, "socketpair$")) && len(ctorCall.Args) >= 3:
		fam, _ := json.Marshal(processIntValue(ctorCall.Args[0]))
		typ, _ := json.Marshal(processIntValue(ctorCall.Args[1]))
		proto, _ := json.Marshal(processIntValue(ctorCall.Args[2]))
		res = []string{fmt.Sprintf("socket-%s-%s-%s", fam, typ, proto)}
	}
	resourceCtorMap[ctorCall] = res
	return res
}

func main() {
	flag.Parse()
	target, err := prog.GetTarget(*flagOS, *flagArch)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	constMap := make(map[string]uint64, len(target.Consts))
	for _, item := range target.Consts {
		constMap[item.Name] = item.Value
	}

	for _, sc := range target.Syscalls {
		name := sc.Name
		if strings.Contains(name, "syz_") || strings.Contains(name, "openat") ||
			strings.Contains(name, "socket") || strings.Contains(name, "mount") {
			continue
		}
		if !strings.Contains(name, "$") {
			continue
		}
		fmt.Printf("%s", name)
		for _, arg := range sc.Args {
			switch t := arg.Type.(type) {
			case *prog.ResourceType:
				fmt.Printf("|D%v", extractResourceDevice(t, target))
			case *prog.ConstType:
				fmt.Printf("|C[%v]", t.Val)
			case *prog.FlagsType:
				fmt.Printf("|C%v", t.Vals)
			default:
				s := arg.Name
				var constants []uint64
				if val, ok := constMap[s]; ok {
					constants = append(constants, val)
				}
				fmt.Printf("|C%v", constants)
			}
		}
		fmt.Printf("\n")
	}
}
