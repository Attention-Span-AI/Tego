// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package runtime

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/internal/runtime/cgroup"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// The two variables a launcher built with -tags tegotesthooks reads to show what the move of the open deputy into its
// leaf did (ADR 0161), for the guest rows that count it. Neither is read under AT_SECURE, where no environment variable
// may steer the capability-bearing binary, and a product build has no such file.
//
//	TEGO_TEST_DEPUTY_PLACEMENT=<file>  appends one JSON line per placed deputy: its pid, its start time as keepDeputy read
//	                                   it and as read again after the move, each task's /proc cgroup line and the scope's
//	                                   pids.current
//	TEGO_TEST_DEPUTY_MOVE=fail         makes every move refused, which is a deputy that did not start
const (
	envDeputyPlacement = "TEGO_TEST_DEPUTY_PLACEMENT"
	envDeputyMove      = "TEGO_TEST_DEPUTY_MOVE"
)

func init() {
	if secure, err := config.DetectSecureExec(); err != nil || secure {
		return
	}
	if os.Getenv(envDeputyMove) == "fail" {
		deputyMove = func(cgroup.Cgroup, int) error {
			return errors.New("test hook: the move into the deputy leaf is refused")
		}
	}
	if file := os.Getenv(envDeputyPlacement); file != "" {
		deputyPlaced = func(r *runner, pid int) { reportPlacement(file, r, pid) }
	}
}

// placement is one line of the file TEGO_TEST_DEPUTY_PLACEMENT names.
type placement struct {
	Run         string   `json:"run"`
	PID         int      `json:"pid"`
	StartBefore uint64   `json:"start_before"`
	StartAfter  uint64   `json:"start_after"`
	Tasks       []string `json:"tasks"`
	PidsCurrent string   `json:"pids_current"`
}

func reportPlacement(file string, r *runner, pid int) {
	p := placement{Run: string(r.id), PID: pid, StartBefore: r.deputyStart}
	p.StartAfter, _ = deputyIdentity(pid)
	tasks, _ := os.ReadDir("/proc/" + strconv.Itoa(pid) + "/task")
	for _, t := range tasks {
		line, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/task/" + t.Name() + "/cgroup")
		p.Tasks = append(p.Tasks, strings.TrimSpace(string(line)))
	}
	cur, _ := os.ReadFile(filepath.Join(r.cg.Path, "pids.current"))
	p.PidsCurrent = strings.TrimSpace(string(cur))
	line, err := json.Marshal(p)
	if err != nil {
		return
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close() //nolint:errcheck // a diagnostic file
	_, _ = f.Write(append(line, '\n'))
}
