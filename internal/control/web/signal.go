// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"net/url"
	"strings"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/control/ledgerview"
)

// logsURL is the Logs view of one run's lines matching q (and the verdicts, when given): every Highlights item and
// refusal group links to the lines it counts.
func logsURL(run, q string, verdicts ...string) string {
	v := url.Values{"run": {run}}
	if q != "" {
		v.Set("q", q)
	}
	for _, x := range verdicts {
		v.Add("verdict", x)
	}
	return "/logs?" + v.Encode()
}

// secretWhy says what makes a touched path a secret: the contract entry that named it on the line, the entry it
// is under, or the well-known secret places (ledgerview.IsSecretPath).
func secretWhy(t ledgerview.SecretTouch) string {
	switch {
	case strings.HasPrefix(t.Rule, "fs.deny_read[") && t.Allowed+t.Observed > t.Unread:
		// The rule's label beside a read that went through (a watched run, a deny_read Landlock could not hold) read as
		// "this file was never read" next to the count that says it was.
		return "Never-read rule, not enforced"
	case strings.HasPrefix(t.Rule, "fs.deny_read["):
		return "Never read"
	case strings.HasPrefix(t.Rule, "fs.ask_read["):
		return "Ask before read"
	case strings.HasPrefix(t.Rule, "fs.ask["):
		return "Ask first"
	case t.Entry != "":
		return "Contract: " + t.Entry
	}
	if k := fileKind(t.Path); k != "" {
		return k
	}
	return "Known secret"
}

// ownSignIn says that a touched path is a sign-in file of the agent r ran, "" for any other file and for one a rule of the
// person's names. The Secrets box says it in place of the offer to refuse the file, which can sign the agent out. It says
// no more than whose the file is: an agent signed in by a variable runs without it, and it may hold tool servers' tokens.
func ownSignIn(t ledgerview.SecretTouch, r *ledgerview.Run) string {
	a := agentknow.ByProgram(r.CommandAgent())
	if a == nil || t.Rule != "" || agentknow.LoginKind(t.Path) == "" || !ledgerview.AgentOwn(a.Name, t.Path) {
		return ""
	}
	return a.Display + "'s own sign-in file"
}

// tailCut keeps a path's end, where its file name is: "…/home/.ssh/id_rsa".
func tailCut(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return "…" + string(r[len(r)-n+1:])
}
