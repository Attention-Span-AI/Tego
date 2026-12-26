// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"
)

// A test thread held in a call that a kernel notification keeps blocked (a seccomp user notification, a fanotify
// permission event) while a goroutine answers it must make the call through unix.Syscall, which the Go runtime counts
// as a system call, and must have a collection run to completion and turned off before the answering goroutine exists:
// otherwise a collection that has to stop the world waits for the thread, which the runtime counts as running, and
// the goroutine that would answer is stopped. Two hosted runs ended in a 44-minute hang that way (a vfork and
// unix.Getppid, both raw), fixed by hand twice; internal/testutil's HeldCall and HeldSyscall are the one place that does
// it. Whether a function "holds a call under a notification" cannot be read soundly from its syntax, so the rule is
// the simple one: no test file outside internal/testutil calls unix.RawSyscall, RawSyscall6, RawSyscallNoError,
// unix.Getppid or the same names of package syscall, unless rawSyscallAllowed names the function and says why a
// raw call there is not a held one. (os.Getppid is not in the rule: it is read in dozens of tests, none of them
// under a notification; a test that holds one goes through HeldSyscall like any other held call.)

// rawSyscallAllowed are the functions that may call a raw system call in a test, each with its reason: the call is not
// held by a notification (the filter kills the process, or answers an error at once, or nothing filters the thread).
var rawSyscallAllowed = map[string]string{
	"internal/platform/sys/seccomp_addfd_test.go#sigurgPending":                                               "rt_sigpending reads the signals pending on this very thread; it never blocks and no filter is on the thread",
	"internal/runtime/jobstop_integration_test.go#rtSigaction":                                                "rt_sigaction for a signal disposition the helper sets before it starts a child; it never blocks and nothing notifies it",
	"internal/runtime/deputy/deputy_integration_test.go#forbiddenMain":                                        "calls the deputy's filter kills with SIGSYS or refuses at once (no listener, no answering goroutine) in a helper process that is meant to die by the call",
	"internal/runtime/observe/leakcheck_test.go#leaderExitsFirst":                                             "a raw exit(2) is the point: it ends one thread while the runtime still counts it as running, in a helper that runs with GOGC=off, and no notification holds it",
	"internal/runtime/enforce/landlock/filter_net_assurance_integration_test.go#TestStrictClientFilterHelper": "calls a helper process's strict filter answers ENOSYS at once; they must reach the filter without libc, and nothing is held (the filter has no listener)",
	"internal/cli/runscope_test.go#scopeProcessHelper":                                                        "rt_sigaction and rt_sigprocmask in a helper process, to give it a native signal state; nothing blocks and nothing notifies",
	"internal/bpf/plane_map_integration_test.go#planeMapRIE":                                                  "personality() changes this thread's flags and is undone on the same thread; it never blocks and nothing notifies it",
}

// rawSyscallNames are the selectors of package unix and package syscall that make a call the runtime counts as
// running on its thread.
var rawSyscallNames = map[string]bool{"RawSyscall": true, "RawSyscall6": true, "RawSyscallNoError": true, "Getppid": true}

// rawSyscallSites returns the "path#function" of every use of a raw-call selector in the sources, outside
// internal/testutil.
func rawSyscallSites(srcs []testSource) map[string]bool {
	out := map[string]bool{}
	for _, s := range srcs {
		if strings.HasPrefix(s.Rel, "internal/testutil/") {
			continue
		}
		for _, d := range s.File.Decls {
			name := "(declarations)"
			if fd, ok := d.(*ast.FuncDecl); ok {
				name = fd.Name.Name
			}
			ast.Inspect(d, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || !rawSyscallNames[sel.Sel.Name] {
					return true
				}
				id, ok := sel.X.(*ast.Ident)
				if !ok {
					return true
				}
				if p := s.Imports[id.Name]; p != "golang.org/x/sys/unix" && p != "syscall" {
					return true
				}
				key := s.Rel + "#" + name
				out[key] = true
				return true
			})
		}
	}
	return out
}

// TestNoRawSyscallInTestsOutsideTestutil: every raw call or unix.Getppid in a test file is a function this file's
// allow-list names with its reason, and every name on the list is still a function that makes one.
func TestNoRawSyscallInTestsOutsideTestutil(t *testing.T) {
	sites := rawSyscallSites(treeTestSources(t))
	for site := range sites {
		if _, ok := rawSyscallAllowed[site]; !ok {
			t.Errorf("%s calls RawSyscall, RawSyscall6 or Getppid (package unix or syscall): a call held under a notification must go through testutil.HeldCall and testutil.HeldSyscall (a raw call stops a collection waiting for it, and the goroutine that would answer with it); if this call is not held by one, add the function to rawSyscallAllowed in tools/rulecheck/rawsyscall_test.go with the reason", site)
		}
	}
	for site, why := range rawSyscallAllowed {
		if why == "" {
			t.Errorf("%s is allowed with no reason", site)
		}
		if _, ok := sites[site]; ok {
			continue
		}
		file := site[:strings.Index(site, "#")]
		found := false
		for _, s := range treeTestSources(t) {
			found = found || s.Rel == file
		}
		// A file the public export leaves out is not here to check; one that is here and no longer calls is stale.
		if found {
			t.Errorf("rawSyscallAllowed names %s, which no longer calls a raw system call: remove it", site)
		}
	}
}

// TestRawSyscallCheckSeesWhatItShould shows the check fails on each form it forbids and on nothing else.
func TestRawSyscallCheckSeesWhatItShould(t *testing.T) {
	check := func(src string) []string {
		f, err := parser.ParseFile(token.NewFileSet(), "x_test.go", src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for k := range rawSyscallSites([]testSource{{"p/x_test.go", f, map[string]string{"unix": "golang.org/x/sys/unix", "sys": "syscall", "os": "os"}}}) {
			got = append(got, k)
		}
		slices.Sort(got)
		return got
	}
	for name, c := range map[string]struct {
		src  string
		want []string
	}{
		"RawSyscall":          {"package p\nfunc F() { unix.RawSyscall(1, 0, 0, 0) }\n", []string{"p/x_test.go#F"}},
		"RawSyscall6":         {"package p\nfunc F() { unix.RawSyscall6(1, 0, 0, 0, 0, 0, 0) }\n", []string{"p/x_test.go#F"}},
		"syscall.RawSyscall":  {"package p\nfunc F() { sys.RawSyscall(1, 0, 0, 0) }\n", []string{"p/x_test.go#F"}},
		"Getppid":             {"package p\nfunc F() int { return unix.Getppid() }\n", []string{"p/x_test.go#F"}},
		"a reference":         {"package p\nvar f = unix.RawSyscall\n", []string{"p/x_test.go#(declarations)"}},
		"os.Getppid":          {"package p\nfunc F() int { return os.Getppid() }\n", nil},
		"unix.Syscall":        {"package p\nfunc F() { unix.Syscall(1, 0, 0, 0) }\n", nil},
		"another package":     {"package p\nfunc F() { other.RawSyscall(1, 0, 0, 0) }\n", nil},
		"in a function value": {"package p\nfunc F() { go func() { unix.RawSyscall(1, 0, 0, 0) }() }\n", []string{"p/x_test.go#F"}},
	} {
		if got := check(c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: found %v, want %v", name, got, c.want)
		}
	}
}
