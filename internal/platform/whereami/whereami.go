// SPDX-License-Identifier: AGPL-3.0-only

package whereami

import (
	"bytes"
	"fmt"
	"os"

	"github.com/attention-span-ai/tego/internal/platform/wslmarks"
	"github.com/attention-span-ai/tego/internal/runscope"
)

// Kind is where this process is, for the words of a message.
type Kind uint8

// The three places. Host is the zero value: an answer nobody filled in keeps today's words.
const (
	Host Kind = iota
	WSL
	Container
)

// Facts are the reads Detect makes, each one fact. Machine is the running system; a test supplies its own.
type Facts struct {
	// Present reports whether path is there, true only when it was seen: a path that cannot be looked at is absent.
	Present func(path string) bool
	// IsDir reports whether path is a directory, true only when it was seen as one.
	IsDir func(path string) bool
	// InitEnviron is process 1's environment, as /proc/1/environ holds it (NUL-separated), or the error that stopped
	// the read: a process that may not read it learns nothing from it.
	InitEnviron func() ([]byte, error)
	// WSLMarks is how many of WSL's marks hold (wslmarks.Machine): any one makes this WSL.
	WSLMarks func() int
}

// Machine is where Here reads: the running system.
var Machine = Facts{
	Present:     func(path string) bool { _, err := os.Lstat(path); return err == nil },
	IsDir:       func(path string) bool { fi, err := os.Stat(path); return err == nil && fi.IsDir() },
	InitEnviron: func() ([]byte, error) { return os.ReadFile("/proc/1/environ") },
	WSLMarks:    wslmarks.Machine,
}

// The marks of a container. Docker makes /.dockerenv in every container it starts, Podman /run/.containerenv, a
// container runtime that sets `container` in process 1's environment says so there (Podman, LXC, systemd-nspawn), and a
// Kubernetes pod has the service account's folder or the API server's address in process 1's environment.
const (
	dockerMark = "/.dockerenv"
	podmanMark = "/run/.containerenv"
	// A Kubernetes pod under containerd or CRI-O carries neither file nor the container variable: the kubelet mounts the
	// service account's folder (when the pod has one) and puts the API server's address in every container's environment.
	kubernetesMark  = "/var/run/secrets/kubernetes.io"
	kubernetesHost  = "KUBERNETES_SERVICE_HOST"
	systemdBooted   = "/run/systemd/system"
	initEnvVariable = "container"
)

// Detect says where the facts f put a process. A container is shown by a positive mark and no systemd at process 1;
// WSL by one of its marks; anything else is a host.
func Detect(f Facts) Kind {
	if containerMark(f) && !f.IsDir(systemdBooted) {
		return Container
	}
	if f.WSLMarks() >= 1 {
		return WSL
	}
	return Host
}

// containerMark reports whether one of the three positive marks holds.
func containerMark(f Facts) bool {
	if f.Present(dockerMark) || f.Present(podmanMark) || f.Present(kubernetesMark) {
		return true
	}
	env, err := f.InitEnviron()
	if err != nil {
		return false
	}
	for _, kv := range bytes.Split(env, []byte{0}) {
		for _, name := range []string{initEnvVariable, kubernetesHost} {
			if v, ok := bytes.CutPrefix(kv, []byte(name+"=")); ok && len(v) > 0 {
				return true
			}
		}
	}
	return false
}

// Here is Detect over the running system. A variable so a test describes the machine it needs.
var Here = func() Kind { return Detect(Machine) }

// ContainerNeeds is what Tego needs inside a container, in the words of docs/user/container.md: what the example
// image's entrypoint and examples/container/compose.yaml give it, in place of systemd's delegation.
const ContainerNeeds = "what the example image's entrypoint and examples/container/compose.yaml give it: a delegated " +
	"cgroup subtree that the entrypoint makes for the tego user (cgroup: private, and the SYS_ADMIN capability to remount " +
	"/sys/fs/cgroup read-write), apparmor=unconfined where AppArmor runs, and the kernel's security-module list handed in " +
	"(/run/tego-lsm/lsm-list); see docs/user/container.md and examples/container"

// ContainerCgroupCure is the cure of a failed cgroup check in a container.
const ContainerCgroupCure = "in a container there is no systemd to delegate a cgroup subtree: Tego needs " + ContainerNeeds

// ContainerNotAtTop is the sentence for "no service manager at the top of this cgroup tree" in a container: the
// commands that look for a user session (start, setup) find none there.
const ContainerNotAtTop = "this is a container, and no service manager (systemd) runs at the top of its cgroup tree " +
	"(process 1 is not in /init.scope), so there is no user session for this command to look for; in a container " +
	"Tego runs agents with tego run and needs " + ContainerNeeds

// ContainerRoot is the sentence for "this is root where tego does not judge root" in a container: root is the
// container's default user, there is no sudo, and what works is an ordinary user inside the container, which the example
// image's entrypoint makes (started as root, it becomes the tego user with setpriv; docker run --user does the same).
const ContainerRoot = "this is root in a container, where tego does not judge root; run tego as an ordinary user " +
	"inside the container, as the example image does (its entrypoint starts as root and becomes the tego user, and " +
	"`docker run --user` or compose's `user:` starts as one); see docs/user/container.md"

// Words are the sentences of a run-membership refusal for where this process is: the container's in a container, none
// elsewhere (WSL and a host keep runscope's own).
func Words() runscope.Words {
	if Here() == Container {
		return runscope.Words{NotAtTop: ContainerNotAtTop, RootCaller: ContainerRoot}
	}
	return runscope.Words{}
}

// CgroupCure is the cure a failed cgroup check prints: host is what a host (and WSL) have always printed, replaced in
// a container.
func CgroupCure(host string) string {
	if Here() == Container {
		return ContainerCgroupCure
	}
	return host
}

// ForeignRunsWords is tego doctor's line for n runs in the ledger that carry another host id than this process's, said
// for where this process is: host is the line a host (and WSL) have always printed, built by the caller with the same
// numbers, and in a container it is replaced. A container's host id is its own (the hash of its machine id, which an
// image has none of, so of its hostname, the container's id), and every `docker compose run` is a new container, so
// "minted on host X, not this one" read as if the person's own earlier run were somebody else's. What is true there is
// that another container, or another machine that uses this ledger, made them, and that they may well be the person's
// own; the cure sentence (no sweep ends or repairs them, gc removes them past retention) is unchanged.
func ForeignRunsWords(n int, minted, this, host string) string {
	if Here() != Container {
		return host
	}
	return fmt.Sprintf("%d run(s) made by another container or machine that used this ledger (their host id %s; this "+
		"container's is %s): no sweep here ends, repairs or kills them, and tego gc removes them past retention. Every "+
		"new container has a host id of its own, so runs of yours from an earlier container read like this.", n, minted, this)
}
