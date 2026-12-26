// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/nextrun"
	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/internal/shellword"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	receiptspec "github.com/attention-span-ai/tego/pkg/spec/receipt"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func init() { register(cmdAllow) }

// cmdAllow is `tego allow <host> [<rules>]`: one more host for the rules of this folder, from the next run on. The other
// changes of a rules file are tego rules edit's.
func cmdAllow() Command {
	var yes bool
	return Command{
		Name:    "allow",
		Summary: "let the agent of this folder reach one more host from its next start on",
		Usage:   "[--yes] <host[:port] | @group> [<rules>]",
		Flags: func(fs *flag.FlagSet) {
			fs.BoolVar(&yes, "yes", false, "do not ask before the change (required without a terminal)")
		},
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			if fs.NArg() < 1 || fs.NArg() > 2 {
				message(stderr, "", 0, 0, "tego allow: name one host, for example tego allow example.com", codeUsage)
				return identity.ExitUsage // R25: usage error
			}
			return runAllow(ctx, fs.Arg(0), fs.Arg(1), yes, stdout, stderr)
		},
	}
}

func runAllow(ctx context.Context, host, name string, yes bool, stdout, stderr io.Writer) int {
	if RefuseGoverned("allow", stderr) {
		return identity.ExitFinding
	}
	if uid, _ := config.InvokingUID(); learnEUID() == 0 && uid != 0 {
		message(stderr, "", 0, 0, "tego allow: these rules are yours, not root's; type it without sudo", codePrivilege)
		return identity.ExitFinding
	}
	m, ok := Machine(stderr)
	if !ok {
		return identity.ExitError
	}
	refuse := func(why string, code int) int {
		message(stderr, "", 0, 0, "tego allow: "+why, codeUsage)
		return code
	}
	entries, err := allowEntries(host)
	if err != nil {
		return refuse(err.Error(), identity.ExitUsage)
	}
	if name == "" {
		if gone := folderGone(); gone != "" {
			return refuse(gone, identity.ExitError)
		}
		names := nearestRules(m, func(_ string, linked []string) []string { return linked })
		switch len(names) {
		case 0:
			wd, _ := os.Getwd()
			return refuse("no rules are for "+tildeHome(wd, m.Home)+"; name them: tego allow "+shellword.Quote(host)+" <rules>", identity.ExitFinding)
		case 1:
			name = names[0]
		default:
			return refuse("this folder has several rules; name the ones you mean: tego allow "+shellword.Quote(host)+" "+
				strings.Join(names, " or tego allow "+shellword.Quote(host)+" "), identity.ExitFinding)
		}
	}
	if _, rerr := enterProject(name, m); rerr != nil {
		return refuse(rerr.Error(), identity.ExitError)
	}
	r, err := OpenRules(m, name)
	if err != nil {
		return refuse(err.Error(), identity.ExitError)
	}
	text, added, err := r.withHosts(ctx, m, entries)
	if err != nil {
		return refuse(err.Error(), identity.ExitFinding)
	}
	var cmp rule.Comparison
	if len(added) > 0 {
		before, err := r.Compile(ctx, r.Text, profileSources(m))
		if err != nil {
			return refuse("the rules there now do not compile, so nothing was written: "+err.Error(), identity.ExitFinding)
		}
		after, err := r.Compile(ctx, text, profileSources(m))
		if err != nil {
			return refuse(err.Error(), identity.ExitFinding)
		}
		cmp = rule.CompareTables(before, after)
	}
	if len(cmp.More)+len(cmp.Unordered) == 0 {
		fmt.Fprintf(stdout, "The rules %s allow %s already.\n", record.Printable(name), strings.Join(entries, ", "))
		return identity.ExitOK
	}
	fmt.Fprintf(stdout, "%s gets under net.allow:\n\n", record.Printable(tildeHome(r.Path, m.Home)))
	for _, e := range added {
		fmt.Fprintf(stdout, "    - %s\n", e)
	}
	fmt.Fprintln(stdout)
	for _, l := range ChangeLines(cmp) {
		fmt.Fprintln(stdout, l)
	}
	for _, u := range nextrun.UnresolvedHosts(ctx, ruleResolver, added, nextrun.HostBudget) {
		fmt.Fprintf(stdout, "%s is not found from here (%s). Check the spelling.\n", u.Host, u.Why)
	}
	if code, ok := Confirm("allow", "Add it?", yes, stdout, stderr); !ok {
		return code
	}
	said, err := r.Replace(ctx, text, "tego allow "+strings.Join(added, " "), cmp.Journal)
	if err != nil {
		return refuse("nothing was written: "+err.Error(), identity.ExitError)
	}
	fmt.Fprintln(stdout, "Added: the next start uses it.")
	fmt.Fprintln(stdout, said)
	return identity.ExitOK
}

// allowEntries are the net.allow entries of the host a person typed, who may have pasted a web address.
func allowEntries(host string) ([]string, error) {
	if u, err := url.Parse(host); err == nil && u.Host != "" && (u.Scheme == "https" || u.Scheme == "http") {
		if host = u.Host; u.Scheme == "http" && u.Port() == "" {
			host += ":80"
		}
	}
	entries, err := setup.HostEntries(host)
	switch {
	case err != nil:
		return nil, errors.New(strings.TrimPrefix(err.Error(), "--allow-host "))
	case strings.HasPrefix(entries[0], "unix:"):
		return nil, errors.New("a socket is no host; tego rules edit adds one")
	}
	return entries, nil
}

// withHosts is the file's text with those of the entries in its net.allow that it does not hold.
func (r *RulesFile) withHosts(ctx context.Context, m *config.Machine, entries []string) (text []byte, added []string, err error) {
	text = r.Text
	for _, e := range entries {
		res, err := rule.ApplyEdits(rule.EditRequest{Contract: text, ContractPath: r.Path, Cwd: r.cwd, Home: m.Home,
			Edits: []rule.Edit{{Op: rule.OpAdd, Key: "net.allow", Entry: e}}, Date: time.Now().Format(time.DateOnly), Via: "tego allow",
			Check: func(text []byte) error { _, err := r.Compile(ctx, text, profileSources(m)); return err }})
		if errors.Is(err, rule.ErrNothing) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		text, added = res.Text, append(added, e)
	}
	return text, added, nil
}

// allowHint is what a person at a terminal is told when the run's rules refused hosts: the command that allows one next
// time. The record holds the addresses the agent asked for and no names, and Tego looks up no name an agent chose. The
// registries that the project's own files called for when the run began, and GitHub, are named: their hosts are in Tego's
// own table.
func allowHint(ctx context.Context, o runOptions, sum *endSummary) string {
	if sum == nil || sum.rc == nil || o.cmd != "" || o.observe || o.service || !registry.IsName(o.contract) || !stderrIsTerminal() {
		return ""
	}
	rc := *sum.rc // without the ports it was refused to listen on
	rc.Refusals.List = slices.DeleteFunc(slices.Clone(rc.Refusals.List), func(r receiptspec.Refusal) bool { return r.Op == "bind" })
	refused := refusedDestinations(&rc)
	if len(refused) == 0 {
		return ""
	}
	for _, r := range append(slices.Clone(o.registries), setup.Registry{Group: "github", Label: "GitHub"}) {
		if hosts, err := setup.HostEntries("@" + r.Group); err == nil && reaches(ctx, refused, hosts) {
			return "The rules refused an address of " + r.Label + ". To allow it next time: tego allow @" + r.Group + " " + o.contract
		}
	}
	var at []string
	for _, d := range refused {
		if a := strings.TrimSuffix(d.String(), ":443"); !slices.Contains(at, a) {
			at = append(at, a)
		}
	}
	site := "NAME"
	if p := refused[0].Port(); p != 443 {
		site += fmt.Sprintf(":%d", p)
	}
	shown := strings.Join(at[:min(len(at), maxRefusedShown)], ", ")
	if more := len(at) - maxRefusedShown; more > 0 {
		shown += fmt.Sprintf(" and %d more", more)
	}
	return "The rules refused connections to " + shown + ". To allow a site you know next time, type its name in place of NAME: tego allow " + site + " " + o.contract
}

const maxRefusedShown = 3

// reaches reports whether one of the refused addresses is one of the hosts', entries host:443.
func reaches(ctx context.Context, refused []netip.AddrPort, hosts []string) bool {
	https := func(d netip.AddrPort) bool { return d.Port() == 443 }
	if !slices.ContainsFunc(refused, https) {
		return false
	}
	names := make([]string, len(hosts))
	for i, h := range hosts {
		names[i] = strings.TrimSuffix(h, ":443")
	}
	answers, _ := nextrun.LookupHosts(ctx, signInResolver, names, signInLookup) // a name that is not found has no address
	return slices.ContainsFunc(answers, func(a nextrun.Answer) bool {
		return slices.ContainsFunc(refused, func(d netip.AddrPort) bool { return https(d) && slices.Contains(a.Addrs, d.Addr()) })
	})
}
