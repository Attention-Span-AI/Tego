// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	htmlnode "golang.org/x/net/html"

	"github.com/attention-span-ai/tego/internal/control/rules"
	"github.com/attention-span-ai/tego/internal/rulefile"
)

var newBase = regexp.MustCompile(`name="base" value="([0-9a-f]{48}\.[0-9a-f]{64})"`)
var newRef = regexp.MustCompile(`href="/rules\?c=([0-9a-f]{16})"`)

// withSetup gives the fixture's server the rule service with a compiler that accepts every contract.
func (f *rulesFix) withSetup(t *testing.T) *rules.Service {
	t.Helper()
	rs := &rules.Service{Ledger: f.root, Home: f.home,
		Compile: func(context.Context, rules.CheckContext, []byte) error { return nil }}
	f.s.cfg.Setup = rs
	return rs
}

// TestRulesNewPreviewAndCreate: the form offers the presets; a preview (a GET) shows the rules in sentences and the
// Create form and writes nothing; Create (a POST) writes agent.yaml and answers 303 to the page of the agent set up,
// with the start line, which a reload shows again; the new rules file is then in the Rules chooser as not run yet,
// and its page shows its rules and the start line. A second Create is refused and an unknown review asks the person
// to review again. A post without the form token is refused, and the file is never overwritten.
func TestRulesNewPreviewAndCreate(t *testing.T) {
	t.Parallel()
	f := newRulesFix(t)
	f.withSetup(t)
	code, body := f.get(t, "/rules")
	if code != http.StatusOK || !strings.Contains(body, `href="/rules/new"`) {
		t.Fatalf("the Rules page has no Set up a new agent: %d", code)
	}
	code, body = f.get(t, "/rules/new")
	if code != http.StatusOK {
		t.Fatalf("GET /rules/new: %d %s", code, body)
	}
	for _, want := range []string{"New contract", `name="preset" value="no-secrets" checked`, `name="preset" value="no-prod" checked`,
		`name="preset" value="repo-only-writes">`, "From a run", `name="dir"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the form lacks %q", want)
		}
	}
	dir := filepath.Join(filepath.Dir(f.proj), "fresh-proj")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	q := url.Values{"dir": {dir}, "preset": {"no-secrets", "no-prod"}, "hosts": {"api.example.com:443"}, "cmd": {"sh"}, "preview": {"1"}}
	code, body = f.get(t, "/rules/new?"+q.Encode())
	if code != http.StatusOK {
		t.Fatalf("preview: %d %s", code, body)
	}
	for _, want := range []string{"Preview: fresh-proj", "Network", "api.example.com:443", "Create agent.yaml", "Never reads your SSH keys (~/.ssh)",
		"cd " + dir + " &amp;&amp; tego run agent.yaml</code>", "extends: [tego/no-secrets, tego/no-prod]"} {
		if !strings.Contains(body, want) {
			t.Errorf("the preview lacks %q", want)
		}
	}
	file := filepath.Join(dir, "agent.yaml")
	if _, err := os.Stat(file); err == nil {
		t.Fatal("a preview wrote the file")
	}
	m := newBase.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no base in the Create form")
	}
	form := builderRenderedSaveForm(t, body)
	form.Del("csrf")
	if w := post(f.s, "/rules/new", form, own, "", f.c); w.Code != http.StatusForbidden {
		t.Fatalf("a post without the form token: %d", w.Code)
	}
	form.Set("csrf", f.s.csrf)
	stale := url.Values{}
	for k, v := range form {
		stale[k] = v
	}
	stale.Set("base", strings.Repeat("0", 64))
	w := post(f.s, "/rules/new", stale, own, "", f.c)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), rules.ErrReviewGone.Error()) {
		t.Fatalf("unknown review: %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		t.Fatalf("unknown review wrote a contract: %v", err)
	}
	w = post(f.s, "/rules/new", form, own, "", f.c)
	loc := w.Header().Get("Location")
	body = follow(t, f.s, f.c, w)
	if !strings.HasPrefix(loc, "/rules/new?created=") || !strings.Contains(body, "fresh-proj · contract written") || !strings.Contains(body, "Set up fresh-proj: ") ||
		!strings.Contains(body, "cd "+dir+" &amp;&amp; tego run agent.yaml</code>") {
		t.Fatalf("Create went to %q: %s", loc, body)
	}
	if reload, _, _ := strings.Cut(loc, "&flash="); !strings.Contains(do(f.s, "GET", reload, "127.0.0.1:8484", f.c).Body.String(), "fresh-proj · contract written") {
		t.Error("a reload of the created page does not show it")
	}
	ref := newRef.FindStringSubmatch(body)
	if ref == nil {
		t.Fatal("no link to the new rules")
	}
	written, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(written), "tego/no-prod") {
		t.Fatalf("file = %q, %v", written, err)
	}
	w = post(f.s, "/rules/new", form, own, "", f.c)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), rules.ErrReviewGone.Error()) {
		t.Fatalf("a second Create: %d\n%s", w.Code, w.Body.String())
	}
	if again, _ := os.ReadFile(file); string(again) != string(written) {
		t.Fatal("the file was overwritten")
	}

	_, body = f.get(t, "/rules")
	if !strings.Contains(body, `href="/rules?c=`+ref[1]+`"`) || !strings.Contains(body, "Not run yet") {
		t.Fatalf("the chooser does not offer the new rules file")
	}
	code, body = f.get(t, "/rules?c="+ref[1])
	for _, want := range []string{"Contract · fresh-proj", "not run yet", "cd " + dir + " &amp;&amp; tego run agent.yaml", "Network"} {
		if code != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("the not-run page lacks %q (%d)", want, code)
		}
	}
}

// CI is an explicit choice: adding it to the catalog must not change desktop contracts.
func TestRulesNewCIPresetIsOptIn(t *testing.T) {
	f := newRulesFix(t)
	f.withSetup(t)
	for _, tc := range []struct {
		name, query string
		checked     bool
	}{
		{"fresh", "", false},
		{"selected", "?preset=ci", true},
		{"cleared", "?preview=1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := f.get(t, "/rules/new"+tc.query)
			if code != http.StatusOK {
				t.Fatalf("form: %d %s", code, body)
			}
			if got := strings.Contains(body, `name="preset" value="ci" checked`); got != tc.checked {
				t.Errorf("CI checked = %v, want %v", got, tc.checked)
			}
			if !tc.checked && !strings.Contains(body, `name="preset" value="ci">`) {
				t.Error("form does not offer CI unchecked")
			}
			if !strings.Contains(body, "CI job guard") {
				t.Error("CI has no outcome label")
			}
		})
	}
}

// TestRulesNewTakesALongForm: Create posts the whole form back, so a hundred hosts, past the 4 KiB every other form is
// held to, are previewed and written; a post that long to any other form is still refused as unreadable.
func TestRulesNewTakesALongForm(t *testing.T) {
	f := newRulesFix(t)
	f.withSetup(t)
	dir := filepath.Join(filepath.Dir(f.proj), "many-hosts")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	hosts := make([]string, 100)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("api-%03d.service.internal.example.com:443", i)
	}
	list := strings.Join(hosts, ", ")
	q := url.Values{"dir": {dir}, "preset": {"no-secrets", "no-prod"}, "hosts": {list}, "cmd": {"sh"}, "preview": {"1"}}
	code, body := f.get(t, "/rules/new?"+q.Encode())
	m := newBase.FindStringSubmatch(body)
	if code != http.StatusOK || m == nil {
		t.Fatalf("the preview of a hundred hosts: %d, and no Create form", code)
	}
	form := url.Values{"csrf": {f.s.csrf}, "dir": {dir}, "preset": {"no-secrets", "no-prod"}, "hosts": {list}, "cmd": {"sh"},
		"mode": {"presets"}, "base": {m[1]}}
	if n := len(form.Encode()); n <= maxForm {
		t.Fatalf("the form is %d bytes, within maxForm (%d): it tests nothing", n, maxForm)
	}
	w := post(f.s, "/rules/new", form, own, "", f.c)
	if loc := w.Header().Get("Location"); w.Code != http.StatusSeeOther || !strings.HasPrefix(loc, "/rules/new?created=") {
		t.Fatalf("Create of a hundred hosts answered %d %q: %s", w.Code, loc, w.Body.String())
	}
	written, err := os.ReadFile(filepath.Join(dir, "agent.yaml"))
	if err != nil || !strings.Contains(string(written), hosts[0]) || !strings.Contains(string(written), hosts[99]) {
		t.Fatalf("agent.yaml (%v) lacks a host:\n%s", err, written)
	}
	if w := post(f.s, "/rules/revert", form, own, "", f.c); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "unreadable form") {
		t.Errorf("a %d-byte post to another form answered %d: %s", len(form.Encode()), w.Code, w.Body.String())
	}
}

// TestRulesNewStartLineHoldsNoCommand: a command with shell syntax or quotes goes into the contract as sh -c, and the
// start line names no command, so pasting it never runs part of the typed text outside tego or in place of the
// contract's command.
func TestRulesNewStartLineHoldsNoCommand(t *testing.T) {
	f := newRulesFix(t)
	f.withSetup(t)
	dir := filepath.Join(filepath.Dir(f.proj), "shell proj")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	start := regexp.MustCompile(`<div class="cli"><code>([^<]*)</code>`)
	for _, cmd := range []string{"make test && curl x", `npm run "lint fix"`} {
		q := url.Values{"dir": {dir}, "preset": {"no-secrets"}, "cmd": {cmd}, "preview": {"1"}}
		code, body := f.get(t, "/rules/new?"+q.Encode())
		if code != http.StatusOK {
			t.Fatalf("preview %q: %d", cmd, code)
		}
		m := start.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("preview %q shows no start line", cmd)
		}
		if got, want := html.UnescapeString(m[1]), "cd '"+dir+"' && tego run agent.yaml"; got != want {
			t.Errorf("start line for %q = %q, want %q", cmd, got, want)
		}
		if !strings.Contains(html.UnescapeString(body), "/bin/sh") {
			t.Errorf("the contract for %q does not run it through sh -c", cmd)
		}
	}
}

// TestRulesNewStatesGrantsBesidePresets: "Only hosts I list" stays the label, and once the command's agent adds a host
// nobody listed, the preview says so beside it. A command that adds nothing leaves the label alone.
func TestRulesNewStatesGrantsBesidePresets(t *testing.T) {
	f := newRulesFix(t)
	f.withSetup(t)
	dir := filepath.Join(filepath.Dir(f.proj), "grant-proj")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	q := url.Values{"dir": {dir}, "preset": {"no-prod"}, "cmd": {"claude"}, "preview": {"1"}}
	code, body := f.get(t, "/rules/new?"+q.Encode())
	if code != http.StatusOK {
		t.Fatalf("preview: %d %s", code, body)
	}
	checkLabel := func(body, extra string) {
		t.Helper()
		var preset *htmlnode.Node
		walk(parseHTML(t, "preset grants", body), func(n *htmlnode.Node) {
			kind, _ := attr(n, "type")
			if field, _ := attr(n, "name"); n.Data == "input" && kind == "checkbox" && field == "preset" {
				if value, _ := attr(n, "value"); strings.TrimPrefix(value, "tego/") == "no-prod" {
					preset = n
				}
			}
		})
		if preset == nil || preset.Parent == nil || preset.Parent.Data != "label" {
			t.Fatal("no-prod is not inside its preset label")
		}
		var heading, notice *htmlnode.Node
		walk(preset.Parent, func(n *htmlnode.Node) {
			if n.Data == "strong" {
				heading = n
			}
			if title, _ := attr(n, "title"); title == "What the command’s agent needs to run" {
				notice = n
			}
		})
		if heading == nil || text(heading) != "Only hosts I list" {
			t.Fatal("no-prod lost its Only hosts I list label")
		}
		if extra == "" {
			if notice != nil {
				t.Error("a command that needs nothing got an extra grant beside the label")
			}
		} else if notice == nil || notice.Parent != heading.Parent || text(notice) != extra {
			t.Errorf("the preset's own label does not state %q beside its heading", extra)
		}
	}
	checkLabel(body, "Also api.anthropic.com:443")
	q.Set("cmd", "sh")
	if code, body = f.get(t, "/rules/new?"+q.Encode()); code != http.StatusOK {
		t.Fatalf("preview with no added grant: %d %s", code, body)
	}
	checkLabel(body, "")
	if strings.Contains(body, ">Also ") {
		t.Errorf("a command that needs nothing got an extra grant notice: %s", body)
	}
}

// TestRulesNewProblems: a folder that is not one the service writes in is said as a problem, with no Create form.
func TestRulesNewProblems(t *testing.T) {
	f := newRulesFix(t)
	f.withSetup(t)
	for _, tc := range []struct{ dir, want string }{
		{"relative/path", "full path"},
		{filepath.Join(f.root), "tego&#39;s own folder"},
		{filepath.Join(f.proj, "nope"), "does not exist"},
	} {
		_, body := f.get(t, "/rules/new?"+url.Values{"dir": {tc.dir}, "preset": {"no-secrets"}}.Encode())
		if !strings.Contains(body, tc.want) || strings.Contains(body, "Create agent.yaml") {
			t.Errorf("dir %q: want %q and no Create form", tc.dir, tc.want)
		}
	}
	// A folder that already holds agent.yaml.
	_, body := f.get(t, "/rules/new?"+url.Values{"dir": {f.proj}, "preset": {"no-secrets"}}.Encode())
	if !strings.Contains(body, "already holds agent.yaml") || strings.Contains(body, "Create agent.yaml") {
		t.Error("a folder with agent.yaml offers Create")
	}
}

// TestRulesNewNotRunHidesEnv: a rules file set up here and not run yet shows no env.set value on the Rules page.
func TestRulesNewNotRunHidesEnv(t *testing.T) {
	t.Parallel()
	f := newRulesFix(t)
	f.withSetup(t)
	dir := filepath.Join(filepath.Dir(f.proj), "canary-proj")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	g := rulefile.DefaultGuard(f.root)
	if _, err := rulefile.Create(context.Background(), g, filepath.Join(dir, "agent.yaml"), []byte(rulesSource), rulefile.Change{Via: "dashboard"}); err != nil {
		t.Fatal(err)
	}
	_, body := f.get(t, "/rules")
	ref := rules.Ref(filepath.Join(dir, "agent.yaml"))
	if !strings.Contains(body, `href="/rules?c=`+ref+`"`) {
		t.Fatal("the list does not offer the set-up file")
	}
	code, body := f.get(t, "/rules?c="+ref)
	if code != http.StatusOK || !strings.Contains(body, "Contract · rules-demo") {
		t.Fatalf("not-run page: %d", code)
	}
	if strings.Contains(body, rulesCanary) || strings.Contains(html.UnescapeString(body), rulesCanary) {
		t.Fatal("an env.set value reached the page")
	}
}

// TestRulesNewOff: without the rule service the page says so and the Rules page offers no setup.
func TestRulesNewOff(t *testing.T) {
	f := newRulesFix(t)
	code, body := f.get(t, "/rules/new")
	if code != http.StatusOK || !strings.Contains(body, "Not available here") {
		t.Fatalf("GET /rules/new without a service: %d", code)
	}
	if _, body := f.get(t, "/rules"); strings.Contains(body, `href="/rules/new"`) {
		t.Error("the Rules page offers setup without a service")
	}
	form := url.Values{"csrf": {f.s.csrf}, "dir": {f.proj}}
	if b := follow(t, f.s, f.c, post(f.s, "/rules/new", form, own, "", f.c)); !strings.Contains(b, "Not created · contract editing is off") {
		t.Errorf("POST without a service:\n%s", b)
	}
}

// TestRulesNewAskReadNote: the form says Ask before reading runs the whole policy at Basic, and a preview that uses it
// says so in a banner, or that Adjustable blocks these reads without asking; a preview without it has no banner.
func TestRulesNewAskReadNote(t *testing.T) {
	f := newRulesFix(t)
	f.withSetup(t)
	if _, body := f.get(t, "/rules/new"); !strings.Contains(body, "Ask before reading runs the whole contract at Basic") {
		t.Error("the form lacks the note")
	}
	dir := filepath.Join(filepath.Dir(f.proj), "ask-proj")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	preview := func(extra url.Values) string {
		t.Helper()
		q := url.Values{"dir": {dir}, "preset": {"no-secrets"}, "cmd": {"sh"}, "preview": {"1"}}
		for k, v := range extra {
			q[k] = v
		}
		code, body := f.get(t, "/rules/new?"+q.Encode())
		if code != http.StatusOK {
			t.Fatalf("preview: %d %s", code, body)
		}
		return html.UnescapeString(body)
	}
	const basic = "Ask before reading runs this whole contract at Basic protection"
	const adjustable = "these reads are refused without asking you"
	if b := preview(nil); strings.Contains(b, basic) || strings.Contains(b, adjustable) {
		t.Error("a preview with no Ask before reading has the banner")
	}
	if b := preview(url.Values{"askread": {"./notes/"}}); !strings.Contains(b, basic) {
		t.Errorf("the preview lacks the Basic banner:\n%s", b)
	}
	if b := preview(url.Values{"askread": {"./notes/"}, "live": {"adjustable"}}); !strings.Contains(b, adjustable) {
		t.Errorf("the Adjustable preview lacks its banner:\n%s", b)
	}
}

// A preview in a project whose generated folders are already there makes none: it says so, and names the .gitignore
// lines to add, instead of "Folders to make:" with nothing after it. A preview that makes folders and needs no line
// says that, instead of "Add to .gitignore:" with nothing after it.
func TestRulesNewFolderAndIgnoreLinesAreNeverBlank(t *testing.T) {
	f := newRulesFix(t)
	f.withSetup(t)
	dir := filepath.Join(filepath.Dir(f.proj), "settled-proj")
	for _, d := range []string{"src", filepath.Join(".tego", "tmp")} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	q := url.Values{"dir": {dir}, "preset": {"repo-only-writes"}, "writes": {"src/"}, "cmd": {"sh"}, "preview": {"1"}}
	code, body := f.get(t, "/rules/new?"+q.Encode())
	if code != http.StatusOK {
		t.Fatalf("preview: %d", code)
	}
	if strings.Contains(body, "Folders to make: </p>") || strings.Contains(body, "Add to .gitignore: </p>") {
		t.Errorf("the preview names a folder or ignore list with nothing after it:\n%s", body)
	}
	for _, want := range []string{"Every folder it writes to is already there.", "Add to .gitignore: .tego/tmp/"} {
		if !strings.Contains(body, want) {
			t.Errorf("the preview lacks %q", want)
		}
	}
}

// TestPresetCheckboxIsNamedByItsLabel: each preset's checkbox is named by its label alone, and the words of "What it
// does" are its description (accessibility review A11): the name does not grow when the disclosure opens.
func TestPresetCheckboxIsNamedByItsLabel(t *testing.T) {
	f := newRulesFix(t)
	f.withSetup(t)
	dir := filepath.Join(filepath.Dir(f.proj), "named-proj")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	code, body := f.get(t, "/rules/new?"+url.Values{"dir": {dir}, "preset": {"no-prod"}, "cmd": {"claude"}, "preview": {"1"}}.Encode())
	if code != http.StatusOK {
		t.Fatalf("builder: %d %s", code, body)
	}
	boxes := len(regexp.MustCompile(`<input type="checkbox"[^>]* name="preset" `).FindAllString(body, -1))
	named := strings.Count(body, `<input type="checkbox" aria-labelledby="preset-name-`)
	if boxes == 0 || boxes != named {
		t.Errorf("%d preset checkboxes, %d named by their label", boxes, named)
	}
	for _, want := range []string{`aria-labelledby="preset-name-no-prod" aria-describedby="preset-what-no-prod"`, `<strong id="preset-name-no-prod">`, `id="preset-what-no-prod"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the builder lacks %s", want)
		}
	}
}
