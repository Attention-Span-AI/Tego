// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package startphase

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// EnvTestPhaseMem names the directory a binary built with -tags tegotesthooks writes its memory samples to: an
// absolute path of a directory that exists. Every process of the build, the launcher and its helpers, appends one
// line per sample to <dir>/<pid>-<role>.mem and writes a heap profile at the agent's release and a little after it
// (<dir>/<pid>-<role>.<mark>.heap). The sample "held" follows "steady" once the runtime has returned every freed page
// (debug.FreeOSMemory). A test build ignores it under AT_SECURE, like every TEGO_TEST_ variable.
const EnvTestPhaseMem = "TEGO_TEST_PHASE_MEM"

// memSteadyAfter is how long after the agent's release the steady-state sample is taken: long enough for the release
// of the start's memory to have run.
const memSteadyAfter = 3 * time.Second

// memHelperAfter is when every process of the build is sampled once whatever it marked.
const memHelperAfter = 6 * time.Second

var started = time.Now()

func init() {
	dir := os.Getenv(EnvTestPhaseMem)
	if dir == "" || !filepath.IsAbs(dir) {
		return
	}
	if secure, err := config.DetectSecureExec(); err != nil || secure {
		return
	}
	role := "tego"
	if len(os.Args) > 1 {
		role = strings.Trim(strings.ReplaceAll(os.Args[1], "/", "_"), "_-")
		if role == "" || len(role) > 24 {
			role = "tego"
		}
	}
	m := &memSampler{dir: dir, base: fmt.Sprintf("%d-%s", os.Getpid(), role), role: role}
	prev := Default
	Default = func(name string, d time.Duration) {
		if prev != nil {
			prev(name, d)
		}
		m.sample("end:" + name)
	}
	DefaultMark = func(name string) {
		m.sample("mark:" + name)
		if name == "agent-released" {
			m.profile(name)
			time.AfterFunc(memSteadyAfter, func() {
				m.sample("steady")
				m.profile("steady")
				// held is what the process holds: steady less the freed pages the runtime's background
				// scavenger had not returned yet, which depends on how busy the CPUs were.
				debug.FreeOSMemory()
				m.sample("held")
			})
		}
	}
	m.sample("init")
	// A helper (the reaper, the deputy) marks nothing: it is sampled once, a little after it started.
	time.AfterFunc(memHelperAfter, func() { m.sample("t+" + memHelperAfter.String()) })
}

type memSampler struct {
	mu   sync.Mutex
	dir  string
	base string
	role string
}

// sample appends one line: the process's resident memory by kind from /proc/self/status (kB), its peak, and the Go
// runtime's own account of where its memory is (kB).
func (m *memSampler) sample(at string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	status := statusKB()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	kb := func(b uint64) uint64 { return b >> 10 }
	line := fmt.Sprintf("at=%s ms=%d anon=%d file=%d shmem=%d rss=%d hwm=%d threads=%d heap_alloc=%d heap_inuse=%d heap_idle=%d "+
		"heap_released=%d stack=%d other=%d gc_sys=%d sys=%d goroutines=%d numgc=%d\n",
		at, time.Since(started).Milliseconds(), status["RssAnon"], status["RssFile"], status["RssShmem"], status["VmRSS"], status["VmHWM"],
		status["Threads"], kb(ms.HeapAlloc), kb(ms.HeapInuse), kb(ms.HeapIdle), kb(ms.HeapReleased),
		kb(ms.StackSys), kb(ms.OtherSys+ms.MSpanSys+ms.MCacheSys+ms.BuckHashSys), kb(ms.GCSys), kb(ms.Sys),
		runtime.NumGoroutine(), ms.NumGC)
	f, err := os.OpenFile(filepath.Join(m.dir, m.base+".mem"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = f.WriteString(line)
}

// profile writes the live heap, after a collection, so a profile shows what the process holds and not what it left
// behind.
func (m *memSampler) profile(mark string) {
	runtime.GC()
	f, err := os.Create(filepath.Join(m.dir, m.base+"."+mark+".heap"))
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_ = pprof.Lookup("heap").WriteTo(f, 0)
}

// statusKB reads the kB lines of /proc/self/status.
func statusKB() map[string]uint64 {
	out := map[string]uint64{}
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		if n, err := strconv.ParseUint(f[0], 10, 64); err == nil {
			out[k] = n
		}
	}
	return out
}
