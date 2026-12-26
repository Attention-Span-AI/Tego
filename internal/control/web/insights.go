// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/control/ledgerview"
	"github.com/attention-span-ai/tego/internal/control/rulesview"
	"github.com/attention-span-ai/tego/internal/platform/nixos"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// downloadProposal serves the proposal as a file to save and review beside the contract in use.
func (s *Server) downloadProposal(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		s.fail(w, http.StatusMethodNotAllowed, "Method not allowed", "The proposal is downloaded with GET.")
		return
	}
	p := rulesview.Learn(r.Context(), s.cfg.Ledger, s.cfg.Anchor, id, rulesview.Options{Machine: s.cfg.Machine, Profiles: s.cfg.Profiles})
	if p.Err != "" {
		s.fail(w, http.StatusNotFound, "No proposal", "No proposal could be made for run "+id+": "+p.Err)
		return
	}
	// The file is the tab's text: a run that leaked never has the address its secrets went to allowed (QA PW-1). The
	// run is read as the run page reads it; one that cannot be read serves nothing rather than an unchecked proposal.
	run, err := ledgerview.LoadRun(s.cfg.Ledger, id)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, "The run could not be read", err.Error())
		return
	}
	snap, ok := s.load(w)
	if !ok {
		return
	}
	text, _ := rulesview.Withhold(p.Text, s.leakDests(snap.Runs, run))
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+id+`.contract.yaml"`) // a run id is [a-z0-9-]
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(text))
}

// leakDests are the destinations a contract made from run r must never allow (ledgerview.Verdict.NeverAllow, QA PW-1):
// where r's secrets went when its verdict is a leak, nil for any other verdict or a nil run.
func (s *Server) leakDests(all []*ledgerview.Run, r *ledgerview.Run) []string {
	if r == nil {
		return nil
	}
	return ledgerview.RunVerdict(r, s.signalOf(all, r)).NeverAllow()
}

// tierFact is one enforcement tier as this machine's runs show it.
type tierFact struct {
	N, Name, Word, Needs string
	// Has is this machine running it (a run here ran at it or above); Missing says what it lacks.
	Has     bool
	Missing string
	// Used is the newest run that ran at this tier, nil when none of the dashboard's runs did.
	Used *ledgerview.Run
}

// machineData is the This machine page: which tiers this machine's runs used, and what the newest run's run_start
// recorded about the machine.
type machineCheck struct{ Label, State, Flag, Next string }

type machineData struct {
	Numbers      countScopes
	Facts        countScopes
	Checks       []machineCheck
	Run          *ledgerview.Run
	Tier, Kernel string
	// Watch: the newest run was watch-only (tier observe), so it says nothing about the tiers; Best is the highest
	// tier any run here used, "" when none was enforced.
	Watch        bool
	Best         *tierFact
	NetAssurance string
	NetGuards    []string
	NetMissing   []string
	Caps         []string
	NoCaps       []string
	BestEffort   []string
	Tiers        []tierFact
	Plane        string
	Err          string
	Now          time.Time
}

func (s *Server) machine(w http.ResponseWriter, _ *http.Request) {
	snap, ok := s.load(w)
	if !ok {
		return
	}
	d := machineData{Now: s.cfg.Now(), Numbers: snapshotNumbers(snap)}
	var newest *ledgerview.Run
	for _, r := range snap.Runs {
		if newest == nil || r.Start.After(newest.Start) {
			newest = r
		}
	}
	d.Run = newest
	d.Tiers = tierFacts(snap.Runs)
	for i := range d.Tiers {
		if d.Tiers[i].Used != nil {
			d.Best = &d.Tiers[i]
		}
	}
	if newest != nil {
		d.Watch = newest.Tier == "observe"
		st, err := rulesview.RunStart(s.cfg.Ledger, newest.ID)
		if err != nil {
			d.Err = err.Error()
			d.Facts.Aggregate = countScope{Error: d.Err}
		}
		d.Tier, d.Kernel, d.NetAssurance, d.Plane, d.BestEffort = st.Tier, st.Kernel, st.NetAssurance, st.DecisionPlane, st.BestEffort
		for k, ok := range st.NetGuarantees {
			if ok {
				d.NetGuards = append(d.NetGuards, k)
			} else {
				d.NetMissing = append(d.NetMissing, k)
			}
		}
		for k, ok := range st.Capabilities {
			if ok {
				d.Caps = append(d.Caps, k)
			} else {
				d.NoCaps = append(d.NoCaps, k)
			}
		}
		for _, xs := range [][]string{d.NetGuards, d.NetMissing, d.Caps, d.NoCaps} {
			slices.Sort(xs)
		}
	}
	for _, flag := range d.NoCaps {
		d.Checks = append(d.Checks, offCheck(flag))
	}
	stronger := "Run tego machine check for a stronger protection level; this check is not a kernel guarantee."
	if !backend.RootLevelsHere() {
		stronger = "This check is not a kernel guarantee."
	}
	for _, flag := range d.BestEffort {
		d.Checks = append(d.Checks, machineCheck{Label: machineCheckLabel(flag), State: "Best effort", Flag: flag, Next: stronger})
	}
	for _, flag := range d.NetMissing {
		d.Checks = append(d.Checks, machineCheck{Label: machineCheckLabel("net." + flag), State: "Not proved in this run", Flag: flag, Next: "Run tego machine check and check network support before relying on this connection check."})
	}
	s.render(w, http.StatusOK, "machine", s.chromeOf(snap, "This machine", "machine"), d)
}

// basicGains are the rows a run at Basic can have although Basic's static column says no: with a newer Landlock ABI,
// or under a gate whose rules hold its opens.
var basicGains = []backend.Capability{backend.CapUnixAbstractScope, backend.CapUDPPortInKernel, backend.CapGateFSOpenCompletion}

// offCheck is a row the newest run did not have, with what a person can do about it. ask is off in every run whose
// rules ask for nothing (CAPABILITIES.md, "The ask row"), and in an edition with Basic alone no setup step gives a row
// Basic never has.
func offCheck(flag string) machineCheck {
	c := machineCheck{Label: machineCheckLabel(flag), State: "Unavailable in this run", Flag: flag, Next: "Run tego machine check and follow this check’s setup step before relying on it."}
	row := backend.Capability(flag)
	switch {
	case row == backend.CapAsk:
		c.State, c.Next = "Not used in this run", "A run waits for your approval only when its rules have something to ask you about. This says nothing against this machine."
	case !backend.RootLevelsHere() && slices.Contains(backend.AllCapabilities(), row) &&
		!backend.Matrix(backend.TierLandlock).Has(row) && !slices.Contains(basicGains, row):
		c.Next = "This edition’s protection level, Basic, does not provide this check."
	}
	return c
}

// bpflsmMissing is the tooltip of the top tier when this machine has not reached it.
func bpflsmMissing() string {
	return "Run with sudo · " + nixos.Or("add bpf to the kernel's lsm= list", "add bpf to security.lsm")
}

// tierFacts keeps historical evidence for the three tiers (no ledger read). Used names the newest exact use;
// Has only says a recorded run used this level or a higher one. Neither proves current availability, and Has
// does not prove an exact use of a lower tier. A watched run uses no tier and leaves this history unchanged.
func tierFacts(runs []*ledgerview.Run) []tierFact {
	ts := []tierFact{
		{N: "1", Name: "landlock", Word: "Landlock", Needs: "No admin rights"},
		{N: "2", Name: "cgroup", Word: "cgroup BPF", Needs: "Root"},
		{N: "3", Name: "bpflsm", Word: "BPF LSM", Needs: "Root · BPF LSM at boot"},
	}
	at := 0
	for _, r := range runs {
		n := map[string]int{"landlock": 1, "cgroup": 2, "bpflsm": 3}[strings.ToLower(r.Tier)]
		if n == 0 {
			continue
		}
		at = max(at, n)
		if u := ts[n-1].Used; u == nil || r.Start.After(u.Start) {
			ts[n-1].Used = r
		}
	}
	for i := range ts {
		ts[i].Has = i+1 <= at
		if ts[i].Has {
			continue
		}
		switch ts[i].Name {
		case "landlock":
			ts[i].Missing = "Check with tego machine check"
		case "cgroup":
			ts[i].Missing = "Run with sudo"
		case "bpflsm":
			ts[i].Missing = bpflsmMissing()
		}
	}
	if !backend.RootLevelsHere() {
		// This edition runs rules at Basic: a level it has not is a fact only of a run another edition recorded.
		ts = slices.DeleteFunc(ts, func(f tierFact) bool { return f.Name != "landlock" && f.Used == nil })
	}
	return ts
}

// machineCheckLabels name each check the record can carry in plain words: the capability rows of the backend and the
// network guarantees a run states. The disclosure under a row keeps the exact flag.
var machineCheckLabels = map[string]string{
	"fs.deny_read": "Protected file reads", "fs.read": "Protected file reads",
	"fs.write": "File changes", "fs.deny_write": "Refusing file changes",
	"fs.deny_delete_rename_mkdir_chmod_mknod": "Refusing delete, rename, new folders and special files",
	"fs.deny_chmod":              "Refusing permission changes on files",
	"fs.deny_read.created_later": "Protected reads of files created later",
	"fs.deny_read.moved":         "Protected reads of files that were moved",
	"fs.deny_read.nested":        "Protected reads inside protected folders",
	"fs.protected_write_targets": "Protected files cannot be swapped under the check",
	"exec":                       "Programs the agent can start", "exec.allow": "Programs the agent can start", "exec.deny": "Refusing named programs",
	"exec.command_argv":        "Programs held to the arguments they were allowed with",
	"record.exec_open_connect": "Recording programs, files and connections",
	"record.reads_mmap_chmod":  "Recording file reads", "record_reads": "Recording file reads",
	"log.allowed_with_rule":        "Recording allowed actions with the rule that allowed them",
	"capture.model_traffic":        "Recording what goes to the AI model",
	"ask":                          "Waiting for your approval",
	"containers.adopted":           "Containers started by the agent",
	"containers.namespace_sandbox": "Containers set up in their own namespace",
	"gate.exec_completion":         "Programs started exactly as checked",
	"gate.fs_mutation_completion":  "File changes made exactly as checked",
	"gate.fs_open_completion":      "Files opened exactly as checked",
	"gate.net_completion":          "Connections made exactly as checked",
	"net.tcp":                      "TCP connections", "net.udp": "UDP connections", "net.unix": "Local socket connections",
	"net.deny_host_port":            "Refusing named hosts and ports",
	"net.host_sockets_refused":      "Refusing sockets that reach the host's own network",
	"net.http_rules":                "Rules about web requests",
	"net.tcp_destination_kernel":    "TCP destinations decided by the kernel",
	"net.udp_by_destination":        "UDP decided by destination",
	"net.udp_by_port_kernel":        "UDP decided by port in the kernel",
	"net.unix_destination_kernel":   "Local socket destinations decided by the kernel",
	"net.unix_abstract_scope":       "Local sockets with abstract names",
	"net.builtin.host_ipc.datagram": "Built-in refusal of the host's datagram sockets",
	"net.dns_broker":                "Looking up names through Tego",
	"net.ingress_sources":           "Who may connect in",
	"net.listener_bind":             "Where the agent may listen",
	"net.listeners_denied":          "Refusing listening sockets",
	"net.network_bytes":             "Counting network bytes",
	"net.network_connections":       "Counting network connections",
	"net.network_datagrams":         "Counting network datagrams",
	"net.network_pending":           "Connections still being made",
	"net.socket_families":           "Which kinds of socket exist",
	"net.socket_imports_denied":     "Refusing sockets passed in from outside",
	"net.builtin.host_ipc":          "Built-in refusal of the host's sockets",
}

// machineCheckLabel is the plain words for a check's flag. A flag no table knows is still told apart from its
// neighbours: its own spelling with the separators turned into spaces.
func machineCheckLabel(flag string) string {
	flag = strings.ReplaceAll(flag, "/", ".") // builtin.host_ipc/datagram
	if label, ok := machineCheckLabels[flag]; ok {
		return label
	}
	words := strings.NewReplacer(".", " ", "_", " ", "/", " ").Replace(strings.TrimPrefix(flag, "net."))
	if words == "" {
		return "Additional protection check"
	}
	return strings.ToUpper(words[:1]) + words[1:] + " check"
}
