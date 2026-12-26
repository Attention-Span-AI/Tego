// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func actionEvent(t *testing.T, k Kind, payload string) *Event {
	t.Helper()
	e := &Event{V: Version, Kind: k, Source: SourceSupervisor, Run: "r-00000000-000000000000a-aaaaaa", Agent: "retriever",
		TS: time.Date(2026, 12, 10, 12, 3, 1, 0, time.UTC), Payload: []byte(payload), Rule: "fs.ask[/p]", Verdict: VerdictAllow,
		Authority: AuthorityHuman, Attr: Unattributed()}
	if k == KindRefused {
		e.Verdict, e.Authority, e.Reason, e.Attr = "", "", ReasonAskDenied, nil
	}
	if k == KindSSLRequest {
		e.Source, e.Rule, e.Verdict, e.Authority, e.Attr = SourceForwarder, "", "", "", nil
	}
	if err := e.Validate(); err != nil {
		t.Fatalf("the envelope is not valid: %v", err)
	}
	return e
}

// TestBoundOnABindLine: the line of a bind may carry the address of this computer the socket got (ADR 0206) from
// revision 43, and no other line and no other address.
func TestBoundOnABindLine(t *testing.T) {
	good := actionEvent(t, KindNet, `{"bound":"127.0.0.1:41000","dst":"0.0.0.0:0","op":"bind","proto":"tcp"}`)
	if err := good.ValidateAt(MinorAskResolverPath); err != nil {
		t.Errorf("a bind with bound at 43: %v", err)
	}
	if got := FieldCode(good.ValidateAt(MinorAttemptMarks)); got != "below-minor" {
		t.Errorf("a bind with bound at 42: [%s], want [below-minor]", got)
	}
	if err := actionEvent(t, KindNet, `{"bound":"[::1]:41000","dst":"[::]:0","op":"bind","proto":"tcp"}`).ValidateAt(MinorAskResolverPath); err != nil {
		t.Errorf("a bind of IPv6 with bound: %v", err)
	}
	for name, payload := range map[string]string{
		"not of this computer": `{"bound":"192.0.2.1:41000","op":"bind"}`,
		"all addresses":        `{"bound":"0.0.0.0:41000","op":"bind"}`,
		"no port":              `{"bound":"127.0.0.1:0","op":"bind"}`,
		"another form":         `{"bound":"[0:0:0:0:0:0:0:1]:41000","op":"bind"}`,
		"a mapped address":     `{"bound":"[::ffff:127.0.0.1]:41000","op":"bind"}`,
		"no address":           `{"bound":"here","op":"bind"}`,
		"empty":                `{"bound":"","op":"bind"}`,
		"a number":             `{"bound":7,"op":"bind"}`,
		"on a listen":          `{"bound":"127.0.0.1:41000","op":"listen"}`,
		"on a connect":         `{"bound":"127.0.0.1:41000"}`,
	} {
		if got := FieldCode(actionEvent(t, KindNet, payload).ValidateAt(MinorAskResolverPath)); got != "bound" {
			t.Errorf("%s: [%s], want [bound]", name, got)
		}
	}
	if got := FieldCode(actionEvent(t, KindNet, `{"Bound":"127.0.0.1:41000","op":"bind"}`).ValidateAt(MinorAskResolverPath)); got != "field-case" {
		t.Errorf("spelt Bound: [%s], want [field-case]", got)
	}
}

// TestAbsentOnAReadLine: the line of an open may say that no file had the name, from revision 43 and as true alone, and no
// line that says how the call ended, or of another operation, says it.
func TestAbsentOnAReadLine(t *testing.T) {
	good := actionEvent(t, KindFS, `{"absent":true,"op":"open","path":"/p/.env"}`)
	if err := good.ValidateAt(MinorAskResolverPath); err != nil {
		t.Errorf("an open with absent at 43: %v", err)
	}
	if got := FieldCode(good.ValidateAt(MinorAttemptMarks)); got != "below-minor" {
		t.Errorf("an open with absent at 42: [%s], want [below-minor]", got)
	}
	for name, payload := range map[string]string{
		"false":             `{"absent":false,"op":"open","path":"/p/.env"}`,
		"a word":            `{"absent":"yes","op":"open","path":"/p/.env"}`,
		"on an unlink":      `{"absent":true,"op":"unlink","path":"/p/.env"}`,
		"with an errno":     `{"absent":true,"errno":2,"op":"open","path":"/p/.env"}`,
		"with its creation": `{"absent":true,"created":true,"op":"open","path":"/p/.env"}`,
		"with a return":     `{"absent":true,"op":"open","path":"/p/.env","syscall_ret":-2}`,
	} {
		if got := FieldCode(actionEvent(t, KindFS, payload).ValidateAt(MinorAskResolverPath)); got != "absent" {
			t.Errorf("%s: [%s], want [absent]", name, got)
		}
	}
	if got := FieldCode(actionEvent(t, KindFS, `{"Absent":true,"op":"open","path":"/p/.env"}`).ValidateAt(MinorAskResolverPath)); got != "field-case" {
		t.Errorf("spelt Absent: [%s], want [field-case]", got)
	}
}

// TestAskIDOnAConsequenceLine: an fs, net, exec, mcp, refused or ssl_request line (the request line of a model request a
// person approved) may carry the id of the ask it records the outcome
// of from revision 43; a ledger at 42 refuses it [below-minor], and a bad id or a spelling by another letter case is
// refused [ask-id] and [field-case]. A line without the field validates at 42 and 43 as before.
func TestAskIDOnAConsequenceLine(t *testing.T) {
	if MinorAskResolverPath != MinorAttemptMarks+1 || Minor != MinorAskResolverPath {
		t.Fatalf("Minor %d: 43 follows 42", Minor)
	}
	for _, k := range []Kind{KindFS, KindNet, KindExec, KindMCP, KindRefused, KindSSLRequest} {
		plain := actionEvent(t, k, `{"op":"open"}`)
		withID := actionEvent(t, k, `{"ask_id":"q-00112233445566778899aabbccddeeff","op":"open"}`)
		for _, minor := range []int{MinorAttemptMarks, MinorAskResolverPath} {
			if err := plain.ValidateAt(minor); err != nil {
				t.Errorf("%s without ask_id at %d: %v", k, minor, err)
			}
		}
		if err := withID.ValidateAt(MinorAskResolverPath); err != nil {
			t.Errorf("%s with ask_id at 43: %v", k, err)
		}
		if got := FieldCode(withID.ValidateAt(MinorAttemptMarks)); got != "below-minor" {
			t.Errorf("%s with ask_id at 42: [%s], want [below-minor]", k, got)
		}
	}
	for name, payload := range map[string]string{
		"empty":     `{"ask_id":"","op":"open"}`,
		"too long":  `{"ask_id":"` + strings.Repeat("q", MaxAskID+1) + `","op":"open"}`,
		"a space":   `{"ask_id":"q-1 2","op":"open"}`,
		"a control": `{"ask_id":"q-1\u00002","op":"open"}`,
		"a number":  `{"ask_id":7,"op":"open"}`,
		"null":      `{"ask_id":null,"op":"open"}`,
	} {
		if got := FieldCode(actionEvent(t, KindFS, payload).ValidateAt(MinorAskResolverPath)); got != "ask-id" {
			t.Errorf("%s: [%s], want [ask-id]", name, got)
		}
	}
	if got := FieldCode(actionEvent(t, KindFS, `{"Ask_ID":"q-1","op":"open"}`).ValidateAt(MinorAskResolverPath)); got != "field-case" {
		t.Errorf("another letter case: [%s], want [field-case]", got)
	}
	// The ask and answer lines name the id as they always did.
	ask := &Event{V: Version, Kind: KindAsk, Source: SourceSupervisor, Run: "r-00000000-000000000000a-aaaaaa", Agent: "retriever",
		TS: time.Date(2026, 12, 10, 12, 3, 1, 0, time.UTC), Payload: []byte(`{"ask_id":"q-1","hold":"open"}`)}
	if err := ask.ValidateAt(MinorAttemptMarks); err != nil {
		t.Errorf("an ask line at 42: %v", err)
	}
}

// TestCoversCreateOnAnAsk: only the ask of a removal or a move says that a yes covers the create too, only from revision 43
// and only as true; the words are there exactly when it does.
func TestCoversCreateOnAnAsk(t *testing.T) {
	ask := func(members string) *Event {
		return actionEventAs(t, KindAsk, `{"ask_id":"q-1","hold":"mutation",`+members+`}`)
	}
	for members, want := range map[string]string{
		`"op":"unlink","covers_create":true`:  "",
		`"op":"rename","covers_create":true`:  "",
		`"op":"unlink"`:                       "",
		`"op":"mkdir","covers_create":true`:   "covers-create",
		`"covers_create":true`:                "covers-create",
		`"op":"unlink","covers_create":false`: "covers-create",
		`"op":"unlink","covers_create":1`:     "covers-create",
		`"op":"unlink","covers_create":null`:  "covers-create",
		`"op":"unlink","CoversCreate":true`:   "field-case",
	} {
		if got := FieldCode(ask(members).ValidateAt(MinorAskResolverPath)); got != want {
			t.Errorf("43 with %s: [%s], want [%s]", members, got, want)
		}
	}
	if got := FieldCode(ask(`"op":"unlink","covers_create":true`).ValidateAt(MinorAttemptMarks)); got != "below-minor" {
		t.Errorf("42: [%s], want [below-minor]", got)
	}
	if err := ask(`"op":"unlink","CoversCreate":true`).ValidateAt(MinorAttemptMarks); err != nil {
		t.Errorf("42 with another spelling, which was a key no reader knew: %v", err)
	}
	for op, want := range map[string]string{FSUnlink: "by deleting it first.", FSRename: "by moving it away first."} {
		if got := CoversCreateWords(op, true); !strings.HasSuffix(got, want) || CoversCreateWords(op, false) != "" {
			t.Errorf("%s: %q when it covers the create, %q when not", op, got, CoversCreateWords(op, false))
		}
	}
}

// TestRunStartResolversAndExecPath: run_start.resolvers and exec_path with its source are refused at 42 [below-minor],
// accepted at 43 as the writer makes them, and malformed forms are refused by their codes.
func TestRunStartResolversAndExecPath(t *testing.T) {
	ok := RunStartPayload{RecordMinor: MinorAskResolverPath, Resolvers: []string{"192.0.2.53:53", "[2001:db8::53]:53"},
		ExecPath: []string{"/nix/store/x-gcc-wrapper-16.2.0/bin", "", "/usr/bin"}, ExecPathFrom: ExecPathInherited}
	if err := ok.ValidateFields(); err != nil {
		t.Fatalf("a valid pair: %v", err)
	}
	old := ok
	old.RecordMinor = MinorAttemptMarks
	if got := FieldCode(old.ValidateFields()); got != "below-minor" {
		t.Errorf("at 42: [%s], want [below-minor]", got)
	}
	if err := (&RunStartPayload{RecordMinor: MinorAttemptMarks}).ValidateFields(); err != nil {
		t.Errorf("a run_start of 42 without them: %v", err)
	}
	omitted := RunStartPayload{RecordMinor: MinorAskResolverPath, ExecPathOmitted: true, ExecPathFrom: ExecPathEnvSet}
	if err := omitted.ValidateFields(); err != nil {
		t.Errorf("exec_path_omitted: %v", err)
	}
	long := make([]string, MaxExecPath+1)
	many := make([]string, MaxResolvers+1)
	for i := range many {
		many[i] = "192.0.2." + string(rune('0'+i/10)) + string(rune('0'+i%10)) + ":53"
	}
	for name, c := range map[string]struct {
		p    RunStartPayload
		code string
	}{
		"resolver not canonical": {RunStartPayload{Resolvers: []string{"192.0.2.053:53"}}, "resolvers"},
		"resolver no port":       {RunStartPayload{Resolvers: []string{"192.0.2.53"}}, "resolvers"},
		"resolver port zero":     {RunStartPayload{Resolvers: []string{"192.0.2.53:0"}}, "resolvers"},
		"resolver a name":        {RunStartPayload{Resolvers: []string{"dns.example:53"}}, "resolvers"},
		"resolver twice":         {RunStartPayload{Resolvers: []string{"192.0.2.53:53", "192.0.2.53:53"}}, "resolvers"},
		"too many resolvers":     {RunStartPayload{Resolvers: many}, "resolvers"},
		"path without source":    {RunStartPayload{ExecPath: []string{"/usr/bin"}}, "exec-path"},
		"unknown source":         {RunStartPayload{ExecPath: []string{"/usr/bin"}, ExecPathFrom: "shell"}, "exec-path"},
		"source for nothing":     {RunStartPayload{ExecPathFrom: ExecPathInherited}, "exec-path"},
		"written and omitted":    {RunStartPayload{ExecPath: []string{"/usr/bin"}, ExecPathFrom: ExecPathInherited, ExecPathOmitted: true}, "exec-path"},
		"too many elements":      {RunStartPayload{ExecPath: long, ExecPathFrom: ExecPathInherited}, "exec-path"},
		"element too long":       {RunStartPayload{ExecPath: []string{"/" + strings.Repeat("a", MaxExecPathElement)}, ExecPathFrom: ExecPathInherited}, "exec-path"},
		"control character":      {RunStartPayload{ExecPath: []string{"/usr/\nbin"}, ExecPathFrom: ExecPathInherited}, "exec-path"},
		"not utf-8":              {RunStartPayload{ExecPath: []string{"/usr/\xff"}, ExecPathFrom: ExecPathInherited}, "exec-path"},
	} {
		p := c.p
		p.RecordMinor = MinorAskResolverPath
		if got := FieldCode(p.ValidateFields()); got != c.code {
			t.Errorf("%s: [%s], want [%s]", name, got, c.code)
		}
	}
}

// TestRunStartResolversAndExecPathAreReadFromTheLine: the same rules hold for a run_start read back from its bytes
// (ValidateAt), where a member is checked through the line and not through the typed struct.
func TestRunStartResolversAndExecPathAreReadFromTheLine(t *testing.T) {
	line := func(minor, members string) *Event {
		return actionEventAs(t, KindRunStart, `{"record_minor":`+minor+`,"tier":"landlock",`+members+`}`)
	}
	good := `"exec_path":["/usr/bin",""],"exec_path_from":"env.set","resolvers":["192.0.2.53:53"]`
	if err := line("43", good).ValidateAt(MinorAskResolverPath); err != nil {
		t.Errorf("at 43: %v", err)
	}
	if got := FieldCode(line("42", good).ValidateAt(MinorAttemptMarks)); got != "below-minor" {
		t.Errorf("at 42: [%s], want [below-minor]", got)
	}
	for name, members := range map[string]string{
		"a bad resolver":  `"resolvers":["192.0.2.53"]`,
		"a bad source":    `"exec_path":["/usr/bin"],"exec_path_from":"x"`,
		"a repeated path": `"exec_path":["/a"],"exec_path":["/b"],"exec_path_from":"inherited"`,
		"a null":          `"resolvers":null`,
		"a case variant":  `"Resolvers":["192.0.2.53:53"]`,
	} {
		if err := line("43", members).ValidateAt(MinorAskResolverPath); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func actionEventAs(t *testing.T, k Kind, payload string) *Event {
	t.Helper()
	e := &Event{V: Version, Kind: k, Source: SourceSupervisor, Run: "r-00000000-000000000000a-aaaaaa", Agent: "retriever",
		TS: time.Date(2026, 12, 10, 12, 3, 1, 0, time.UTC), Payload: []byte(payload)}
	return e
}

// TestSetAskID: the id joins the payload as one member, whatever the payload held, and a second one is refused.
func TestSetAskID(t *testing.T) {
	for payload, want := range map[string]string{
		`{"op":"open","path":"/p"}`: `{"op":"open","path":"/p","ask_id":"q-1"}`,
		`{}`:                        `{"ask_id":"q-1"}`,
		` {"op":"x"} `:              `{"op":"x","ask_id":"q-1"}`,
	} {
		e := &Event{Payload: []byte(payload)}
		if err := e.SetAskID("q-1"); err != nil || string(e.Payload) != want {
			t.Errorf("%s: %s, %v; want %s", payload, e.Payload, err, want)
		}
	}
	for _, payload := range []string{``, `[]`, `{"ask_id":"q-0"}`, `{"op":`} {
		if err := (&Event{Payload: []byte(payload)}).SetAskID("q-1"); err == nil {
			t.Errorf("%q: accepted", payload)
		}
	}
}

// TestDropAskID: a ledger below revision 43 gets the line without the member, every other member as it was.
func TestDropAskID(t *testing.T) {
	e := actionEvent(t, KindFS, `{"ask_id":"q-1","op":"open","path":"/p"}`)
	if err := e.DropAskID(); err != nil || string(e.Payload) != `{"op":"open","path":"/p"}` {
		t.Fatalf("%s %v", e.Payload, err)
	}
	if err := e.ValidateAt(MinorAttemptMarks); err != nil {
		t.Fatalf("the line at 42: %v", err)
	}
	g := &Event{Kind: KindGap, Payload: []byte(`{"ask_id":"q-1"}`)}
	if err := g.DropAskID(); err != nil || string(g.Payload) != `{"ask_id":"q-1"}` {
		t.Fatalf("a gap line is left alone: %s %v", g.Payload, err)
	}
}

// TestRevision43MembersAreRefusedByPresenceBelow43: a ledger of 42 refuses each of the four members even when it is empty (the
// review's probe), and at 43 a present empty list, empty source or false omitted is refused; a run with none writes no member.
func TestRevision43MembersAreRefusedByPresenceBelow43(t *testing.T) {
	line := func(minor, members string) *Event {
		return actionEventAs(t, KindRunStart, `{"record_minor":`+minor+`,"tier":"landlock",`+members+`}`)
	}
	for _, m := range []string{`"resolvers":[]`, `"exec_path":[]`, `"exec_path_from":""`, `"exec_path_omitted":false`} {
		if got := FieldCode(line("42", m).ValidateAt(MinorAttemptMarks)); got != "below-minor" {
			t.Errorf("42 with %s: [%s], want [below-minor]", m, got)
		}
		if err := line("43", m).ValidateAt(MinorAskResolverPath); err == nil {
			t.Errorf("43 with %s was accepted", m)
		}
	}
	if err := line("43", `"capture":"off"`).ValidateAt(MinorAskResolverPath); err != nil {
		t.Errorf("a run with none: %v", err)
	}
}

// TestDropAskIDKeepsEveryOtherByte: the member goes and nothing else changes: the order of the keys, the escapes of &, < and >.
func TestDropAskIDKeepsEveryOtherByte(t *testing.T) {
	for in, want := range map[string]string{
		`{"ask_id":"q-1","path":"/p/a\u0026b\u003cc","op":"open"}`: `{"path":"/p/a\u0026b\u003cc","op":"open"}`,
		`{"path":"/p/a\u0026b","ask_id":"q-1","op":"open"}`:        `{"path":"/p/a\u0026b","op":"open"}`,
		`{"path":"/p","op":"open","ask_id":"q-1"}`:                 `{"path":"/p","op":"open"}`,
		`{"ask_id":"q-1"}`: `{}`,
	} {
		e := &Event{Kind: KindFS, Payload: []byte(in)}
		if err := e.DropAskID(); err != nil || string(e.Payload) != want {
			t.Errorf("%s -> %s, %v; want %s", in, e.Payload, err, want)
		}
	}
}

// TestFoldVariantsOfRevision43KeysAreOrdinaryBelow43: a crafted record of 42 that spells a revision-43 key another way verified
// before this revision and still does; from 43 the variant is refused [field-case].
func TestFoldVariantsOfRevision43KeysAreOrdinaryBelow43(t *testing.T) {
	fs := actionEvent(t, KindFS, `{"Ask_Id":"q-1","op":"open"}`)
	if err := fs.ValidateAt(MinorAttemptMarks); err != nil {
		t.Errorf("42: %v", err)
	}
	if got := FieldCode(fs.ValidateAt(MinorAskResolverPath)); got != "field-case" {
		t.Errorf("43: [%s]", got)
	}
	start := actionEventAs(t, KindRunStart, `{"record_minor":42,"tier":"landlock","Resolvers":["192.0.2.53:53"]}`)
	if err := start.ValidateAt(MinorAttemptMarks); err != nil {
		t.Errorf("run_start 42: %v", err)
	}
}

// TestRunStartExecBound: run_start.exec_bound, the file each store-folder name was bound to, is refused at 42 [below-minor],
// accepted at 43 as the writer makes it, and a malformed list is refused [exec-bound]; the same holds read from a line.
func TestRunStartExecBound(t *testing.T) {
	good := []ExecBound{{Name: "git", File: "/nix/store/aaa-git-2.50/bin/git"}, {Name: "jq", File: "/nix/store/bbb-jq-1.8.2-bin/bin/jq"}}
	ok := RunStartPayload{RecordMinor: MinorAskResolverPath, ExecBound: good, ExecBoundOmitted: 3}
	ok.ExecBound = make([]ExecBound, MaxExecBound)
	for i := range ok.ExecBound {
		ok.ExecBound[i] = ExecBound{Name: "n" + string(rune('a'+i/26)) + string(rune('a'+i%26)), File: "/nix/store/x/bin/p"}
	}
	if err := ok.ValidateFields(); err != nil {
		t.Fatalf("a full list with a count of the rest: %v", err)
	}
	p := RunStartPayload{RecordMinor: MinorAskResolverPath, ExecBound: good}
	if err := p.ValidateFields(); err != nil {
		t.Fatalf("a valid list: %v", err)
	}
	p.RecordMinor = MinorAttemptMarks
	if got := FieldCode(p.ValidateFields()); got != "below-minor" {
		t.Errorf("at 42: [%s], want [below-minor]", got)
	}
	if err := (&RunStartPayload{RecordMinor: MinorAttemptMarks}).ValidateFields(); err != nil {
		t.Errorf("a run_start of 42 without it: %v", err)
	}
	for name, c := range map[string]RunStartPayload{
		"a name with a slash":      {ExecBound: []ExecBound{{Name: "bin/jq", File: "/nix/store/b/bin/jq"}}},
		"an empty name":            {ExecBound: []ExecBound{{Name: "", File: "/nix/store/b/bin/jq"}}},
		"a file outside the store": {ExecBound: []ExecBound{{Name: "jq", File: "/usr/bin/jq"}}},
		"a relative file":          {ExecBound: []ExecBound{{Name: "jq", File: "nix/store/b/bin/jq"}}},
		"an unclean file":          {ExecBound: []ExecBound{{Name: "jq", File: "/nix/store/b/../c/bin/jq"}}},
		"a control character":      {ExecBound: []ExecBound{{Name: "jq", File: "/nix/store/b/\nbin/jq"}}},
		"a name twice":             {ExecBound: []ExecBound{{Name: "jq", File: "/nix/store/b/bin/jq"}, {Name: "jq", File: "/nix/store/c/bin/jq"}}},
		"unsorted":                 {ExecBound: []ExecBound{{Name: "jq", File: "/nix/store/b/bin/jq"}, {Name: "git", File: "/nix/store/c/bin/git"}}},
		"too many":                 {ExecBound: make([]ExecBound, MaxExecBound+1)},
		"a negative count":         {ExecBound: good, ExecBoundOmitted: -1},
	} {
		c.RecordMinor = MinorAskResolverPath
		if got := FieldCode(c.ValidateFields()); got != "exec-bound" {
			t.Errorf("%s: [%s], want [exec-bound]", name, got)
		}
	}
	// Every name was left out (a name the record cannot hold): the count stands for them, and the run's own record is valid.
	if err := (&RunStartPayload{RecordMinor: MinorAskResolverPath, ExecBoundOmitted: 2}).ValidateFields(); err != nil {
		t.Errorf("a count with an empty list: %v", err)
	}
	line := func(minor, members string) *Event {
		return actionEventAs(t, KindRunStart, `{"record_minor":`+minor+`,"tier":"landlock",`+members+`}`)
	}
	members := `"exec_bound":[{"file":"/nix/store/b/bin/jq","name":"jq"}],"exec_bound_omitted":2`
	if err := line("43", members).ValidateAt(MinorAskResolverPath); err != nil {
		t.Errorf("at 43: %v", err)
	}
	if got := FieldCode(line("42", members).ValidateAt(MinorAttemptMarks)); got != "below-minor" {
		t.Errorf("a line at 42: [%s], want [below-minor]", got)
	}
	if err := line("43", `"exec_bound_omitted":2`).ValidateAt(MinorAskResolverPath); err != nil {
		t.Errorf("a line with a count and no list: %v", err)
	}
	for name, m := range map[string]string{"an empty list": `"exec_bound":[]`, "a zero count": `"exec_bound_omitted":0`,
		"a case variant": `"Exec_Bound":[{"file":"/nix/store/b/bin/jq","name":"jq"}]`, "a null": `"exec_bound":null`} {
		if err := line("43", m).ValidateAt(MinorAskResolverPath); err == nil {
			t.Errorf("%s was accepted at 43", name)
		}
	}
}

// TestRunStartExecBoundElsewhere: run_start.exec_bound_elsewhere, the class of each bare name found outside a store folder,
// is refused at 42 [below-minor], accepted at 43 as the writer makes it, and a malformed list is refused [exec-bound]; the
// same holds read from a line. It holds names and a class and never a path (the schema refuses another member of an item).
func TestRunStartExecBoundElsewhere(t *testing.T) {
	good := []ExecElsewhere{{Name: "bash", Class: ExecClassSystem}, {Name: "git", Class: ExecClassYours}, {Name: "rg", Class: ExecClassOther}}
	p := RunStartPayload{RecordMinor: MinorAskResolverPath, ExecBoundElsewhere: good, ExecBoundElsewhereOmitted: 3}
	if err := p.ValidateFields(); err != nil {
		t.Fatalf("a valid list with a count of the rest: %v", err)
	}
	full := RunStartPayload{RecordMinor: MinorAskResolverPath, ExecBoundElsewhere: make([]ExecElsewhere, MaxExecBound)}
	for i := range full.ExecBoundElsewhere {
		full.ExecBoundElsewhere[i] = ExecElsewhere{Name: "n" + string(rune('a'+i/26)) + string(rune('a'+i%26)), Class: ExecClassSystem}
	}
	if err := full.ValidateFields(); err != nil {
		t.Fatalf("a full list: %v", err)
	}
	p.RecordMinor = MinorAttemptMarks
	if got := FieldCode(p.ValidateFields()); got != "below-minor" {
		t.Errorf("at 42: [%s], want [below-minor]", got)
	}
	for name, c := range map[string]RunStartPayload{
		"a name with a slash":      {ExecBoundElsewhere: []ExecElsewhere{{Name: "bin/git", Class: ExecClassSystem}}},
		"an empty name":            {ExecBoundElsewhere: []ExecElsewhere{{Name: "", Class: ExecClassSystem}}},
		"a control character":      {ExecBoundElsewhere: []ExecElsewhere{{Name: "g\nit", Class: ExecClassSystem}}},
		"a class of no kind":       {ExecBoundElsewhere: []ExecElsewhere{{Name: "git", Class: "mine"}}},
		"an empty class":           {ExecBoundElsewhere: []ExecElsewhere{{Name: "git"}}},
		"a name twice":             {ExecBoundElsewhere: []ExecElsewhere{{Name: "git", Class: ExecClassSystem}, {Name: "git", Class: ExecClassYours}}},
		"unsorted":                 {ExecBoundElsewhere: []ExecElsewhere{{Name: "jq", Class: ExecClassSystem}, {Name: "git", Class: ExecClassSystem}}},
		"too many":                 {ExecBoundElsewhere: make([]ExecElsewhere, MaxExecBound+1)},
		"a negative count":         {ExecBoundElsewhere: good, ExecBoundElsewhereOmitted: -1},
		"a name also in the store": {ExecBound: []ExecBound{{Name: "git", File: "/nix/store/a/bin/git"}}, ExecBoundElsewhere: good},
	} {
		c.RecordMinor = MinorAskResolverPath
		if got := FieldCode(c.ValidateFields()); got != "exec-bound" {
			t.Errorf("%s: [%s], want [exec-bound]", name, got)
		}
	}
	// Every name was left out (a name the record cannot hold): the count stands for them, and the run's own record is valid.
	if err := (&RunStartPayload{RecordMinor: MinorAskResolverPath, ExecBoundElsewhereOmitted: 2}).ValidateFields(); err != nil {
		t.Errorf("a count with an empty list: %v", err)
	}
	line := func(minor, members string) *Event {
		return actionEventAs(t, KindRunStart, `{"record_minor":`+minor+`,"tier":"landlock",`+members+`}`)
	}
	members := `"exec_bound_elsewhere":[{"class":"yours","name":"git"}],"exec_bound_elsewhere_omitted":2`
	if err := line("43", members).ValidateAt(MinorAskResolverPath); err != nil {
		t.Errorf("at 43: %v", err)
	}
	if got := FieldCode(line("42", members).ValidateAt(MinorAttemptMarks)); got != "below-minor" {
		t.Errorf("a line at 42: [%s], want [below-minor]", got)
	}
	if err := line("43", `"exec_bound_elsewhere_omitted":2`).ValidateAt(MinorAskResolverPath); err != nil {
		t.Errorf("a line with a count and no list: %v", err)
	}
	for name, m := range map[string]string{"an empty list": `"exec_bound_elsewhere":[]`, "a zero count": `"exec_bound_elsewhere_omitted":0`,
		"a case variant": `"Exec_Bound_Elsewhere":[{"class":"yours","name":"git"}]`, "a null": `"exec_bound_elsewhere":null`} {
		if err := line("43", m).ValidateAt(MinorAskResolverPath); err == nil {
			t.Errorf("%s was accepted at 43", name)
		}
	}
}

// TestCoreToolsMembersOfRunStart (ADR 0174 D17): core_tools_protected_hardlinks is one of its named values, refused below
// revision 43 by presence and empty at 43, and the line round-trips to the same bytes. core_tools_proc_self_exe, which no
// rule read, is no member: a line of a development build that holds it reads as an unknown key does.
func TestCoreToolsMembersOfRunStart(t *testing.T) {
	for _, v := range []string{CoreToolsHardlinks0, CoreToolsHardlinks1, CoreToolsUnreadable} {
		ok := RunStartPayload{RecordMinor: MinorAskResolverPath, CoreToolsProtectedHardlinks: v}
		if err := ok.ValidateFields(); err != nil {
			t.Fatalf("a run that read %q: %v", v, err)
		}
	}
	for name, c := range map[string]RunStartPayload{
		"hardlinks not named": {CoreToolsProtectedHardlinks: "2"},
		"another fact's word": {CoreToolsProtectedHardlinks: "readable"},
	} {
		c.RecordMinor = MinorAskResolverPath
		if got := FieldCode(c.ValidateFields()); got != "core-tools" {
			t.Errorf("%s: [%s], want [core-tools]", name, got)
		}
	}
	below := RunStartPayload{RecordMinor: MinorAttemptMarks, CoreToolsProtectedHardlinks: CoreToolsHardlinks1}
	if got := FieldCode(below.ValidateFields()); got != "below-minor" {
		t.Errorf("at 42: [%s], want [below-minor]", got)
	}
	line := func(minor, members string) *Event {
		return actionEventAs(t, KindRunStart, `{"record_minor":`+minor+`,"tier":"landlock",`+members+`}`)
	}
	m := `"core_tools_protected_hardlinks":""`
	if got := FieldCode(line("42", m).ValidateAt(MinorAttemptMarks)); got != "below-minor" {
		t.Errorf("42 with %s: [%s], want [below-minor]", m, got)
	}
	if got := FieldCode(line("43", m).ValidateAt(MinorAskResolverPath)); got != "core-tools" {
		t.Errorf("43 with %s: [%s], want [core-tools]", m, got)
	}
	for minor, at := range map[string]int{"42": MinorAttemptMarks, "43": MinorAskResolverPath} {
		if err := line(minor, `"core_tools_proc_self_exe":"readable"`).ValidateAt(at); err != nil {
			t.Errorf("%s with core_tools_proc_self_exe, a key no build reads: %v", minor, err)
		}
	}
	// A run without the fact writes no member: the payload's bytes are those of a build without it.
	b, err := json.Marshal(RunStartPayload{RecordMinor: MinorAskResolverPath, Tier: "landlock"})
	if err != nil || strings.Contains(string(b), "core_tools") {
		t.Errorf("a run without the fact: %s %v", b, err)
	}
}
