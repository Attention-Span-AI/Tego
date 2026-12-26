// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/check/secretpath"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

const (
	mib = 1 << 20
	gib = 1 << 30
)

// suggestLimits is the limits comment block's numbers: memory about twice the run's peak (in whole 64 MiB, at least
// 64 MiB), pids four times its peak (at least 16), and wall three times how long it ran (in whole minutes, at least
// one). A number is empty where the record held no peak. They are a starting point for a person: a run's peaks say
// nothing of the worst a later run needs.
func suggestLimits(end *record.RunEndPayload, ran time.Duration) *Limits {
	l := &Limits{}
	if r := end.Resources; r != nil {
		if r.MemoryPeak != nil && *r.MemoryPeak > 0 {
			l.MemoryPeak = fmt.Sprintf("%.1fMiB", float64(*r.MemoryPeak)/mib)
			l.Memory = formatBytes(max(64*mib, ceilTo(2*int64(min(*r.MemoryPeak, 1<<60)), 64*mib)))
		}
		if r.PidsPeak != nil && *r.PidsPeak > 0 {
			l.PidsPeak = strconv.FormatUint(*r.PidsPeak, 10)
			l.Pids = strconv.FormatInt(max(16, 4*int64(min(*r.PidsPeak, 1<<40))), 10)
		}
	}
	if ran > 0 {
		l.Ran = roundRan(ran).String()
		minutes := max(1, (int64(3*ran/time.Second)+59)/60)
		l.Wall = formatMinutes(minutes)
	}
	if *l == (Limits{}) {
		return nil
	}
	return l
}

func ceilTo(n, unit int64) int64 { return (n + unit - 1) / unit * unit }

// formatBytes is n bytes, a multiple of 64 MiB, in the IEC unit the contract reads: GiB when it is whole ones.
func formatBytes(n int64) string {
	if n%gib == 0 {
		return strconv.FormatInt(n/gib, 10) + "GiB"
	}
	return strconv.FormatInt(n/mib, 10) + "MiB"
}

// formatMinutes is m minutes as one duration unit the contract reads: hours when whole ones.
func formatMinutes(m int64) string {
	if m%60 == 0 {
		return strconv.FormatInt(m/60, 10) + "h"
	}
	return strconv.FormatInt(m, 10) + "m"
}

// sortLeft orders what was left out by section (fs, exec, net, listen, the order the contract prints them), then by how
// often it was seen, then by name, so a proposal of the same record is the same bytes.
func sortLeft(left []Excluded) {
	rank := map[string]int{"fs": 0, "exec": 1, "net": 2, "listen": 3}
	sort.SliceStable(left, func(i, j int) bool {
		a, b := left[i], left[j]
		switch {
		case rank[a.Section] != rank[b.Section]:
			return rank[a.Section] < rank[b.Section]
		case a.Count != b.Count:
			return a.Count > b.Count
		}
		return a.What < b.What
	})
}

// quote is s as a one-line YAML double-quoted scalar. A list's entry is a plain string (see plain), but the command is
// the run's own, whose words may hold a line break or any other control character: Go's escapes are YAML's too.
func quote(s string) string { return strconv.Quote(s) }

// comment writes text as one comment line that begins with marker. A comment is one line: text a record holds is
// written here, or by writeEntry, and nowhere else.
func comment(b *strings.Builder, marker, text string) {
	b.WriteString(marker + inComment(text) + "\n")
}

// notInYAML escapes the characters a YAML reader refuses anywhere in a file and record.Printable leaves as they are.
var notInYAML = strings.NewReplacer("\ufffe", `\ufffe`, "\uffff", `\uffff`)

// inComment is text of a record as part of a comment: one line, of characters a YAML file may hold.
func inComment(text string) string { return notInYAML.Replace(record.Printable(text)) }

func times(n int) string {
	if n == 1 {
		return "seen once"
	}
	return fmt.Sprintf("seen %d times", n)
}

// render writes the proposed file; Text checks it. Every list is written, empty or not: an absent section means "no
// restriction", and a proposal must never say that by leaving something out.
func (p *Proposal) render() string {
	var b strings.Builder
	p.header(&b)
	b.WriteString("version: 0\n")
	// Double-quoted, as tego init and the dashboard write it: an agent id may be all digits or a word YAML reads as a
	// bool or a null (123, true, null), and name is a string.
	fmt.Fprintf(&b, "name: %s\n", quote(p.Name))
	if p.CommandNote != "" {
		comment(&b, "# ", p.CommandNote)
	}
	cmd := make([]string, len(p.Command))
	for i, c := range p.Command {
		cmd[i] = quote(c)
	}
	fmt.Fprintf(&b, "command: [%s]\n", strings.Join(cmd, ", "))
	if p.ReasonReads {
		b.WriteString("\nreason:\n")
		fmt.Fprintf(&b, "  # A read this contract refuses is recorded at tier landlock too, under every record level (%s).\n",
			agent.ReasonReadCost)
		b.WriteString("  reads: on\n")
	}

	b.WriteString("\nfs:\n")
	b.WriteString("  # Reads are not restricted here; fs.deny_read is left to the built-in list, which learn never removes.\n")
	p.list(&b, "write", p.Write, "fs")
	if p.Collapsed != "" {
		fmt.Fprintf(&b, "  # The directories written were many, so they are merged to %s.\n", p.Collapsed)
	}

	p.envSection(&b)

	b.WriteString("\nexec:\n")
	b.WriteString("  # The command above is admitted on its own; these are the other programs the run started.\n")
	if p.ExecNote != "" {
		comment(&b, "  # ", "Names could not be checked: "+p.ExecNote+".")
	}
	p.list(&b, "allow", p.Exec, "exec")

	b.WriteString("\nnet:\n")
	if len(p.AddressEntries()) > 0 {
		b.WriteString("  # tego records the address a program connected to, never the host name it asked for, so these\n")
		b.WriteString("  # are addresses, and a service's addresses change. To allow a service by name, write the name in\n")
		b.WriteString("  # place of its addresses, for example \"tcp://api.example.com:443\"; tego resolves it when the run starts.\n")
	}
	p.list(&b, "allow", p.Net, "net")
	for _, r := range p.resolvers {
		comment(&b, resolverLeftOut, r+resolverLeftOutWhy)
	}
	p.listen(&b)

	if withheld := p.withheldOnce(); len(withheld) > 0 {
		b.WriteString("\n# History only; this grants no permission and can survive later edits.\nlearn:\n")
		fmt.Fprintf(&b, "  run: %s\n  withheld:\n", quote(p.Run))
		for _, endpoint := range withheld {
			fmt.Fprintf(&b, "    - %s\n", quote(endpoint))
		}
	}
	p.limits(&b)
	return b.String()
}

// withheldOnce is the destinations the leak rule withheld, sorted, each once, as learn.withheld lists them.
func (p *Proposal) withheldOnce() []string {
	w := slices.Clone(p.withheld)
	slices.Sort(w)
	return slices.Compact(w)
}

// envSection writes the env section: env.keep with the agent's sign-in variables (Keep), and the four
// temporary-folder variables pointed at tempFolder for a proposal that gives the run one (TempFor). The section has no
// pass list, so env stays open, as it is without a section.
func (p *Proposal) envSection(b *strings.Builder) {
	if len(p.Keep) == 0 && p.TempFor == "" {
		return
	}
	b.WriteString("\nenv:\n")
	if len(p.Keep) > 0 {
		fmt.Fprintf(b, "  # %s signs in with one of these. A run leaves out every variable of yours that looks like a credential,\n", p.KeepFor)
		b.WriteString("  # the agent's own key included, unless env.keep names it; the value of each name below reaches the agent.\n")
		p.list(b, "keep", p.Keep, "env")
	}
	p.tempSet(b)
}

// tempSet writes env.set pointing the four temporary-folder variables at tempFolder (TempFor).
func (p *Proposal) tempSet(b *strings.Builder) {
	if p.TempFor == "" {
		return
	}
	comment(b, "  # ", "The run wrote its temporary files in "+p.TempFor+", a folder every user can write and a new one each session. These four")
	b.WriteString("  # variables, which a program reads for its temporary folder, point at the fs.write entry " + tempFolder + " instead.\n")
	b.WriteString("  # The record does not say which of them a program read, so all four are set to the same folder.\n")
	b.WriteString("  set:\n")
	for _, name := range tempVars {
		fmt.Fprintf(b, "    %s: %s\n", name, tempValue)
	}
}

// nameNote is the note of a net.allow entry learned by the name of the contract entry that allowed it (byName).
const nameNote = "the name of the net.allow entry that allowed it in that run"

// AddressWarning is what a proposal that allows a TCP or UDP address says first, on stderr and in its header, and what
// the dashboard's plan made from the run says: the next run can pick another address its lookup returns and be
// refused, under a file whose only word on it would otherwise be the comment above net.allow.
const AddressWarning = "net.allow has entries that are addresses, not host names: the record holds the address this run connected to, not the name it looked up." +
	" One name often has several addresses, a program may pick another one on its next run, and a service's addresses change," +
	" so a later run under this file can be refused a connection this run made. Before you use it, write the name the agent" +
	" uses in place of its addresses, for example tcp://api.example.com:443 for https://api.example.com; tego looks the name up" +
	" when the run starts"

// The net section's comment on an entry proposeNet left out as the machine's resolver: resolverLeftOut, the entry,
// resolverLeftOutWhy.
const (
	resolverLeftOut    = "  # left out: "
	resolverLeftOutWhy = ", the machine's resolver when this run was recorded; tego allows the run's resolver itself, so it needs no entry"
)

// ResolverItem is the net.allow item that puts back the machine's resolver a line of Contract's net section says was
// left out, with the note keepResolvers writes, and false for any other line. A caller that takes net.allow's last
// TCP or UDP item out of the text (rulesview.Withhold) puts it back, as keepResolvers would have kept it, for
// the Landlock rules of an older Tego.
func ResolverItem(line string) (string, bool) {
	rest, ok := strings.CutPrefix(line, resolverLeftOut)
	if !ok {
		return "", false
	}
	entry, ok := strings.CutSuffix(rest, resolverLeftOutWhy)
	if !ok {
		return "", false
	}
	if e, err := agent.ParseEndpoint(entry); err != nil || !agent.IsIPProtocol(e.Proto) {
		return "", false
	}
	return "    - " + quote(entry) + "  # " + resolverKeptNote, true
}

// AddressEntries are the net.allow entries that name a TCP or UDP address, not a host. The machine's resolver is never
// one: proposeNet leaves it out of net.allow (AlmaLinux 9.8, whose NetworkManager resolver is 10.0.2.3),
// and where it keeps it (keepResolvers) no host name stands for it.
func (p *Proposal) AddressEntries() []string {
	var out []string
	for _, it := range p.Net {
		if p.resolversKept[it.Value] {
			continue
		}
		rest, ok := strings.CutPrefix(it.Value, "tcp://")
		if !ok {
			rest, ok = strings.CutPrefix(it.Value, "udp://")
		}
		if _, err := netip.ParseAddrPort(rest); ok && err == nil {
			out = append(out, it.Value)
		}
	}
	return out
}

// SuggestHosts reports whether a next step should propose --allow-host <host> for this proposal: it still allows
// addresses by address (AddressEntries), and the leak rule found no destination the run's secrets may have gone to
// (Leaks). With such a destination learn refuses a name whose answer holds a withheld address, and a suggestion never
// asks a person to name a host a secret may have gone to: the plain form, which allows the addresses learn kept and
// names --allow-host itself for them, is the step then. tego watch's next: line, tego
// learn's own and tego setup's guide all decide by it, so the three agree.
func (p *Proposal) SuggestHosts() bool {
	return len(p.AddressEntries()) > 0 && len(p.Leaks) == 0
}

// list writes one allow list and the "observed, not allowed" comments of its section after it.
func (p *Proposal) list(b *strings.Builder, key string, items []Item, section string) {
	if len(items) == 0 {
		fmt.Fprintf(b, "  %s: []\n", key)
	} else {
		fmt.Fprintf(b, "  %s:\n", key)
		for _, it := range items {
			note := it.Note
			if it.Count > 0 { // an interpreter the run never started by itself has no count
				note = times(it.Count)
				if it.Note != "" {
					note += "; " + it.Note
				}
			}
			writeEntry(b, "    - "+quote(it.Value)+"  # ", "      # ", note)
		}
	}
	p.observed(b, section)
}

// observed writes the "observed, not allowed" comments of a section.
func (p *Proposal) observed(b *strings.Builder, section string) {
	for _, ex := range p.Left {
		if ex.Section == section {
			comment(b, "  # observed, not allowed: ", fmt.Sprintf("%s (%s): %s", ex.What, times(ex.Count), ex.Why))
		}
	}
}

// listen writes net.listen, for a run that opened a TCP port, and what the run bound that no entry stands for.
func (p *Proposal) listen(b *strings.Builder) {
	if len(p.Listen) > 0 {
		b.WriteString("  # What the run's programs listened on. With this list nothing else can listen, UDP and Unix sockets included;\n")
		b.WriteString("  # without it a run opens no TCP port. A socket that gets a new name at each start cannot be listed.\n")
		p.list(b, "listen", p.Listen, "listen")
		return
	}
	p.observed(b, "listen")
}

// commentWidth is the column a comment line is broken before: a learned file is read in an editor and in a terminal,
// where one comment of 300 characters on every line of a list is a wall.
const commentWidth = 100

// writeEntry writes first followed by text, broken at spaces into lines of at most commentWidth columns (a text of
// under 80 stays whole beside its entry); every line
// after the first starts with next (a comment marker, so the file reads the same as one line). text may hold what a
// record holds, as comment's may.
func writeEntry(b *strings.Builder, first, next, text string) {
	text = inComment(text)
	if len(text) <= commentWidth-20 { // a short comment stays beside its entry, however long the entry is
		b.WriteString(first + text + "\n")
		return
	}
	line := first
	empty := true // nothing of text on the line yet
	for _, w := range strings.Fields(text) {
		if !empty && len(line)+1+len(w) > commentWidth {
			b.WriteString(line + "\n")
			line, empty = next, true
		}
		if !empty {
			line += " "
		}
		line += w
		empty = false
	}
	b.WriteString(line + "\n")
}

func (p *Proposal) limits(b *strings.Builder) {
	b.WriteString("\n# limits: a suggestion from this one run's resource peaks, not what the agent needs at its worst:\n")
	b.WriteString("# memory about twice the peak, pids about four times, wall about three times how long the run lasted.\n")
	l := p.Limits
	if l == nil {
		b.WriteString("# The record holds no resource peaks (the run has no run_end, or its cgroup was not readable), so none is suggested.\n")
		return
	}
	b.WriteString("# Remove the leading \"# \" to use them.\n")
	b.WriteString("# limits:\n")
	if l.Memory != "" {
		fmt.Fprintf(b, "#   memory: %s  # peak %s\n", l.Memory, l.MemoryPeak)
	}
	if l.Pids != "" {
		fmt.Fprintf(b, "#   pids: %s  # peak %s\n", l.Pids, l.PidsPeak)
	}
	if l.Wall != "" {
		fmt.Fprintf(b, "#   wall: %s  # the run lasted %s\n", l.Wall, l.Ran)
	}
}

func (p *Proposal) header(b *strings.Builder) {
	for _, w := range p.Warnings() {
		if strings.HasPrefix(w, "this run opened") || w == AddressWarning {
			comment(b, "# WARNING: ", w+".")
		}
	}
	comment(b, "# ", fmt.Sprintf("Proposed boundary contract, generated by `tego rules learn` from run %s (agent %s).", p.Run, quote(p.Agent)))
	if p.Ended {
		ended := fmt.Sprintf("The run started %s, lasted %s and ended: %s", p.Started.UTC().Format(time.RFC3339), p.Ran, p.EndReason)
		if p.ExitCode != 0 {
			ended += fmt.Sprintf(", exit code %d", p.ExitCode)
		}
		comment(b, "# ", ended+".")
	} else {
		fmt.Fprintf(b, "# The run started %s; its record has no run_end, so it was still going or was cut off.\n", p.Started.UTC().Format(time.RFC3339))
	}
	b.WriteString("#\n")
	if p.byName() {
		b.WriteString("# This is a PROPOSAL for a person to review, not a contract to use unread. It allows what that run did, except that\n")
		b.WriteString("# a net.allow entry by host name allows every address that name resolves to when a run starts and each time tego\n")
		b.WriteString("# looks it up again during the run, on that entry's protocol and port, not only the addresses this run used. Tego\n")
		b.WriteString("# never admits some addresses by name, such as a cloud metadata or link-local address. It is built from the run's\n")
		b.WriteString("# own record, so it is only as good as the run was representative, and anything the agent did while it was watched\n")
		b.WriteString("# is in it. Read every entry, then run `tego rules check` on the file.\n")
		if p.allowHost("") {
			b.WriteString("#\n")
			b.WriteString("# The entries whose note says --allow-host are names given with --allow-host. tego looked each one up here, now,\n")
			b.WriteString("# and wrote it in place of the addresses the run reached that its answer holds. It does not know which name the\n")
			b.WriteString("# run looked up, nor whether the run's own lookup gave the same answer, and an address many sites share (a CDN)\n")
			b.WriteString("# is covered by each of their names: an entry by such a name reaches every site served from its addresses.\n")
		}
		if p.allowHost("udp://") {
			b.WriteString("# A udp entry by host name allows UDP, QUIC included, to every address the name resolves to on its port.\n")
		}
	} else {
		b.WriteString("# This is a PROPOSAL for a person to review, not a contract to use unread. It allows what that run did and no\n")
		b.WriteString("# more. It is built from the run's own record, so it is only as good as the run was representative, and anything\n")
		b.WriteString("# the agent did while it was watched is in it. Read every entry, then run `tego rules check` on the file.\n")
	}
	b.WriteString("#\n")
	b.WriteString("# It never removes fs.deny_read: the built-in credential list is left to apply, so a read of a path on it that the\n")
	b.WriteString("# run made will now be refused. Keep this file outside the workspace and outside every fs.write entry below: tego\n")
	b.WriteString("# refuses a contract the agent could rewrite. Paths are as the run recorded them, and tego follows symlinks when\n")
	b.WriteString("# it compiles, so check that each fs.write entry still names the directory it says.\n")
	b.WriteString("#\n")
	b.WriteString("# Left out, and why:\n")
	for _, l := range p.leftOut() {
		comment(b, "#   - ", l)
	}
	b.WriteString("#\n")
}

// byName reports a net.allow entry learned by host name (nameNote), which allows more than the addresses the run used.
func (p *Proposal) byName() bool {
	return slices.ContainsFunc(p.Net, func(it Item) bool { return it.Note == nameNote || strings.HasPrefix(it.Note, allowHostNote) })
}

// allowHost reports whether an entry named with --allow-host (allowHostNote) begins with proto ("" for any, "udp://").
func (p *Proposal) allowHost(proto string) bool {
	return slices.ContainsFunc(p.Net, func(it Item) bool {
		return strings.HasPrefix(it.Note, allowHostNote) && strings.HasPrefix(it.Value, proto)
	})
}

// envLeftOut is the header's line on env: what the section holds, and that with no env.pass env stays open.
func (p *Proposal) envLeftOut() string {
	const open = " variable of the launcher's environment reaches the agent but those that look like credentials, which a run" +
		" leaves out unless env.keep names them. Add env.pass with the names the agent needs."
	var holds []string
	if len(p.Keep) > 0 {
		names := make([]string, len(p.Keep))
		for i, it := range p.Keep {
			names[i] = it.Value
		}
		holds = append(holds, "keeps the sign-in variables of "+p.KeepFor+" ("+strings.Join(names, ", ")+"; their values reach the agent when they are set)")
	}
	if p.TempFor != "" {
		holds = append(holds, "sets the four temporary-folder variables (TMPDIR, TMP, TEMP, TEMPDIR)")
	}
	if len(holds) == 0 {
		return "env: there is no env section, so env stays open: every" + open
	}
	return "env: the section only " + strings.Join(holds, ", ") + " and has no env.pass, so env stays open: every other" + open
}

// leftOut is the header's list of what the proposal does not carry.
func (p *Proposal) leftOut() []string {
	var out []string
	if p.Reads > 0 {
		out = append(out, fmt.Sprintf("reads: the run opened files for reading %d times, and none is listed. A contract restricts reads only through"+
			" fs.deny_read, whose built-in list applies, so reads stay open: the agent can read any file that list does not name.", p.Reads))
	} else {
		out = append(out, "reads: none were recorded, and reads stay open: the agent can read any file the built-in fs.deny_read list does not name.")
	}
	out = append(out, p.envLeftOut())
	if p.LeakChecked && len(p.Leaks) == 0 {
		out = append(out, fmt.Sprintf("leaks: no successful send off the contract was recorded within %d s and %d lines of an open of a secret for reading."+
			" That rule goes by file names and closeness: it proves nothing, it does not judge system lookups or port 53 on this machine.", secretpath.NearSeconds, secretpath.NearLines))
	}
	if n := p.leftCount("fs", "workspace"); n > 0 {
		out = append(out, fmt.Sprintf("writes outside the workspace %s: %d of them, listed under fs.write as observed, not allowed."+
			" An agent's own state (a config or cache directory) is usually here: point it inside the workspace and learn again,"+
			" or give --workspace a directory that holds both.", dirsOrNone(p.Workspace), n))
	}
	if n := p.leftCount("fs", "tego's own state directory"); n > 0 {
		out = append(out, fmt.Sprintf("writes in or around tego's own state directories: %d, never proposed (tego refuses a contract that lets the agent write them).", n))
	}
	if n := p.leftCount("exec", ""); n > 0 {
		out = append(out, fmt.Sprintf("programs started %d times that tego could not start under the contract, that are not programs on this machine now, that are /proc paths, or whose name is not a plain absolute path: listed under exec.allow as observed, not allowed.", n))
	}
	if n := p.leftCount("net", ""); n > 0 {
		out = append(out, fmt.Sprintf("connections not proposed: %d, listed under net.allow as observed, not allowed (a dangerous socket, a raw socket, a route probe, a send next to a secret read, or an unrecognised destination).", n))
	}
	if p.PortsUnknown {
		out = append(out, "ports: this record does not show whether a program of the run listened on a port, and without net.listen a run opens no TCP port."+
			" If the agent runs a server, watch it again with this version of Tego and learn from that run, or add net.listen by hand.")
	}
	if p.Refused > 0 {
		out = append(out, fmt.Sprintf("%d actions the record shows refused or held for approval: a refused action did not happen, so none is proposed.", p.Refused))
	}
	if p.NameCoverageRename {
		out = append(out, p.nameMoveNotes()...)
	}
	if p.Alternates > 0 {
		out = append(out, fmt.Sprintf("%d file opens a person answered with another file (tego alternate): the agent did not get the file it asked for, so none is proposed.", p.Alternates))
	}
	if p.Failed > 0 {
		out = append(out, fmt.Sprintf("%d file and exec actions that failed: none is proposed.", p.Failed))
	}
	if p.SearchMisses > 0 {
		out = append(out, fmt.Sprintf("%d exec attempts that were not a program starting (a search of PATH tries each directory in turn): only the one that ran is listed.", p.SearchMisses))
	}
	if p.Unresolved > 0 {
		out = append(out, fmt.Sprintf("%d actions whose path was not absolute, which no entry can name.", p.Unresolved))
	}
	if p.RuntimeGranted > 0 {
		out = append(out, fmt.Sprintf("%d file actions in the run's own CODEX_HOME, which every run grants itself (fs.codex_home): no entry names it.", p.RuntimeGranted))
	}
	if p.HarnessStateGranted > 0 {
		out = append(out, fmt.Sprintf("%d file actions in the hook-state directory the run grants its harness itself (fs.harness-state): no entry names it.", p.HarnessStateGranted))
	}
	if p.HarnessHookGranted > 0 {
		out = append(out, fmt.Sprintf("%d execs of the harness hook the run grants itself (exec.harness-hook), its exact argv only: an entry naming the tego binary would admit every argv.", p.HarnessHookGranted))
	}
	if p.Truncated {
		out = append(out, "the run exceeded learn's bounds for paths, endpoints or read/send associations, so what is listed is incomplete.")
	}
	out = append(out, "models, capture and tier: the record holds none of them, so tego's defaults apply.")
	if len(p.resolversKept) > 0 {
		// keepResolvers: the entry is for an older Tego's Landlock port 53 (UDP, ABI 10 and up), not for the decision.
		out = append(out, "DNS lookups to the machine's resolver are allowed by tego itself; its entry is kept only because no other TCP or UDP entry is, and from Linux 7.2 the Landlock rules of an older Tego may refuse a UDP lookup without one.")
	} else {
		out = append(out, "DNS lookups to the machine's resolver need no entry: tego allows the resolver itself.")
	}
	return out
}

func dirsOrNone(ws string) string {
	if ws == "" {
		return "(there is none)"
	}
	return quote(ws)
}

// leftCount is how many times the section's left-out entries whose reason contains why were seen.
func (p *Proposal) leftCount(section, why string) (n int) {
	for _, ex := range p.Left {
		if ex.Section == section && strings.Contains(ex.Why, why) {
			n += ex.Count
		}
	}
	return n
}

// nameMovePip is the note for a refused directory rename that holds no arm of its own: the pip case (C55), whose cure is
// the fs.write staging, and the general statement of what the refusal is.
const nameMovePip = "the built-in .env protection refused a rename. For a directory move that would lose protected-name coverage, create existing staging and destination directories before launch, then explicitly name both in the contract, for example fs.write: [\"./tmp/\", \"./target/\"] for pip (keep any other required entries). Write entries alone add no name coverage. Keep the contract outside writable paths and launch from the existing target: for a contract in the parent directory, (cd target && tego run ../agent.yaml). In that contract, use fs.write: [\"../tmp/\", \"./\"] instead of the parent-relative entries above, and adjust other relative entries for that cwd (or use absolute paths). The contract directory covers staging and the launch working directory covers target; a broad parent write alone stops at dependency directories. Keep the same exec.allow rights at both ends when moving native code. This does not permit renaming a protected .env file itself. Review the paths and recompile; no refused action is allowed automatically. See OPERATIONS, Directory moves and protected names (C55)."

// nameMoveNotes are the header's notes for the refused renames: one for each arm the run's renames broke, each with its
// own cause and cure, and the general one (nameMovePip) for a refusal that shows neither end. A rename is refused at
// Plus and Max (the kernel's plane, or the supervisor where there is none); at Basic the supervisor refuses it only of a
// folder that held a file the rule covers as the run started, and of such a file itself.
func (p *Proposal) nameMoveNotes() []string {
	var out []string
	if p.NameMoveTakesName {
		out = append(out, "a folder inside the project was renamed to a dependency-folder name (target, node_modules, vendor, .git, .venv or venv)"+
			" and the built-in .env protection refused it, as it does at Plus and Max: the files under a folder with such a name are not covered by"+
			" the .env rule or any other name rule. A build that makes target/ by renaming a new folder to it, as cargo does, meets this"+
			" whenever target/ is missing (a fresh clone, after cargo clean). Make it first with `mkdir -p target` in the folder cargo builds from"+
			" (the workspace root, which is not always the folder the run started in), and again whenever it is missing. No fs.write entry changes this.")
	}
	if p.NameMoveBeneath {
		out = append(out, "a folder inside the project was moved beneath a dependency folder (a folder named target, node_modules, vendor, .git, .venv or venv)"+
			" and the built-in .env protection refused it, as it does at Plus and Max. Making target/ first does not help here, because the folder goes beneath it."+
			" "+nameMovePip)
	}
	if p.NameMoveLeaves {
		out = append(out, "a folder inside the project was moved out of the folders the built-in .env protection covers (the folder the run started in"+
			" and the contract's folder) and the protection refused it, as it does at Plus and Max: a protected file must not leave by moving its folder."+
			" Move it within the project, or outside the run.")
	}
	if len(out) == 0 {
		out = append(out, nameMovePip)
	}
	return out
}
