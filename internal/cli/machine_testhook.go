// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// EnvTestPlane names the decision plane's pin of a binary built with -tags tegotesthooks: auto, lsm, fmod_ret or
// fanotify, as bpf.plane in /etc/tego/config.yaml would (fanotify, which no config names, rules every plane mode
// out). test/conformance runs tier cgroup once per mode a machine offers with it (ADR 0017's mode axis), and the
// guest suites run a plane mode or the listener on one boot, without writing the host's /etc. A product build does
// not contain this file; a test build ignores it under AT_SECURE, like every TEGO_TEST_ variable.
const EnvTestPlane = "TEGO_TEST_PLANE"

// EnvTestLinger is bpf.linger for a binary built with -tags tegotesthooks, a duration as the config spells one
// ("0s", "2s", "5m"), as /etc/tego/config.yaml would set it: ADR 0022's kill tests run the real binary at linger 0
// and at a linger of seconds without writing the host's /etc. The launcher hands its linger to its reaper and to the
// build's timer, so both follow it. A value that does not parse sets nothing and says so on stderr. Ignored under
// AT_SECURE, as EnvTestPlane is.
const EnvTestLinger = "TEGO_TEST_LINGER"

// EnvTestSerialLoad set to 1 is bpf.load: serial, and EnvTestParallelLoad set to 1 is bpf.load: parallel (serial wins
// when both are set), for a binary built with -tags tegotesthooks, as /etc/tego/config.yaml would set it: the
// cold-start rows of a guest run the same binary with parallel and with serial loads side by side without writing the
// host's /etc. Any other value sets nothing. Ignored under AT_SECURE, as EnvTestPlane is.
const (
	EnvTestSerialLoad   = "TEGO_TEST_SERIAL_LOAD"
	EnvTestParallelLoad = "TEGO_TEST_PARALLEL_LOAD"
)

// EnvTestHome names, for a binary built with -tags tegotesthooks, the home directory compile reads the built-in rows
// of the home from (the shell, git and systemd places), in place of the invoking user's passwd home: a guest test lays
// out a throwaway home with links and missing places and runs every tier against it without touching a real one. An
// absolute path only; ignored under AT_SECURE, as EnvTestPlane is.
const EnvTestHome = "TEGO_TEST_HOME"

func init() {
	machineTestHook = chainHooks(
		machineTestHooks(os.Getenv(EnvTestPlane), os.Getenv(EnvTestLinger), config.DetectSecureExec, os.Stderr),
		testPricesHook(os.Getenv(EnvTestOwnLogHome), config.DetectSecureExec),
		testLoadModeHook(os.Getenv(EnvTestSerialLoad), os.Getenv(EnvTestParallelLoad), config.DetectSecureExec),
		testHomeHook(os.Getenv(EnvTestHome), config.DetectSecureExec))
}

// testHomeHook sets the machine's home to home; nil when home is not an absolute path, under AT_SECURE, or when
// AT_SECURE cannot be read.
func testHomeHook(home string, secureExec func() (bool, error)) func(*config.Machine) {
	if !filepath.IsAbs(home) {
		return nil
	}
	if secure, err := secureExec(); err != nil || secure {
		return nil
	}
	return func(m *config.Machine) { m.Home = filepath.Clean(home) }
}

// testLoadModeHook sets bpf.load, recorded as an /etc layer's under the variable's name: serial when serial is "1" (it
// wins), else parallel when parallel is "1"; nil for any other values, under AT_SECURE, or when AT_SECURE cannot be
// read.
func testLoadModeHook(serial, parallel string, secureExec func() (bool, error)) func(*config.Machine) {
	if serial != "1" && parallel != "1" {
		return nil
	}
	if secure, err := secureExec(); err != nil || secure {
		return nil
	}
	return func(m *config.Machine) {
		if serial == "1" {
			m.BPF.Load.Value = config.LoadSerial
			m.BPF.Load.Source = config.Provenance{File: "$" + EnvTestSerialLoad, Layer: config.LayerEtc}
			return
		}
		m.BPF.Load.Value = config.LoadParallel
		m.BPF.Load.Source = config.Provenance{File: "$" + EnvTestParallelLoad, Layer: config.LayerEtc}
	}
}

// chainHooks runs the non-nil hooks in order; nil when there are none.
func chainHooks(hooks ...func(*config.Machine)) func(*config.Machine) {
	var all []func(*config.Machine)
	for _, h := range hooks {
		if h != nil {
			all = append(all, h)
		}
	}
	if len(all) == 0 {
		return nil
	}
	return func(m *config.Machine) {
		for _, h := range all {
			h(m)
		}
	}
}

// testPricesHook keeps a test build off the invoking user's own ~/.tego/prices.yaml, which the built-in `prices`
// default names under the passwd home whatever $HOME and $TEGO_CONFIG say. Where no layer set `prices`, it names
// <home>/.tego/prices.yaml for the EnvTestOwnLogHome home the other state (own log) already follows, or, with that
// unset, none at all (a test build fails closed, as testOwnLogHome does). A `prices:` a layer wrote stands. nil under
// AT_SECURE or when AT_SECURE cannot be read, like every TEGO_TEST_ variable.
func testPricesHook(home string, secureExec func() (bool, error)) func(*config.Machine) {
	if secure, err := secureExec(); err != nil || secure {
		return nil
	}
	return func(m *config.Machine) {
		if m.Prices.Source.Layer != config.LayerBuiltin {
			return
		}
		m.Prices.Value = ""
		if home != "" {
			m.Prices.Value = filepath.Join(home, ".tego", "prices.yaml")
		}
	}
}

// machineTestHooks is the machine config hook the two variables' values make: nil when neither is set, under
// AT_SECURE, or when AT_SECURE cannot be read. Each value is recorded as an /etc layer's, under the variable's name.
func machineTestHooks(plane, linger string, secureExec func() (bool, error), stderr *os.File) func(*config.Machine) {
	if plane == "" && linger == "" {
		return nil
	}
	if secure, err := secureExec(); err != nil || secure {
		return nil
	}
	var hooks []func(*config.Machine)
	if plane != "" {
		hooks = append(hooks, func(m *config.Machine) {
			m.BPF.Plane.Value = plane
			m.BPF.Plane.Source = config.Provenance{File: "$" + EnvTestPlane, Layer: config.LayerEtc}
		})
	}
	if linger != "" {
		d, err := config.ParseDuration(linger)
		if err != nil {
			if stderr != nil {
				_, _ = fmt.Fprintf(stderr, "tego: %s value sets nothing: not a duration (use d, h, m, s, ms); print it with: echo $%s\n", EnvTestLinger, EnvTestLinger)
			}
		} else {
			hooks = append(hooks, func(m *config.Machine) { setTestLinger(m, d) })
		}
	}
	if len(hooks) == 0 {
		return nil
	}
	return func(m *config.Machine) {
		for _, h := range hooks {
			h(m)
		}
	}
}

func setTestLinger(m *config.Machine, d time.Duration) {
	m.BPF.Linger.Value = d
	m.BPF.Linger.Source = config.Provenance{File: "$" + EnvTestLinger, Layer: config.LayerEtc}
}
