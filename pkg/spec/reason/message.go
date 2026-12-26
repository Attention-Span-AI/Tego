// SPDX-License-Identifier: AGPL-3.0-only

package reason

import (
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// MaxShownBytes is how much of a target, an op or a rule a sentence shows: a longer one is cut to this many bytes,
// with an ellipsis and its length in bytes.
const MaxShownBytes = 200

// facts is what each reason code means, as a fact about the run (never a command: a harness shows the sentence to a
// model, and text framed as an instruction reads as a prompt injection). Every code of record's closed set has one
// (TestEveryReasonCodeHasASentence). The wording is reviewed as the goldens under testdata; a wording change changes
// only them.
var facts = map[record.Reason]string{
	record.ReasonWriteOutsideContract:  "this run may not write to that path",
	record.ReasonDeleteOutsideContract: "this run may not delete files at that path",
	record.ReasonRenameOutsideContract: "this run may not rename files at that path",
	record.ReasonMkdirOutsideContract:  "this run may not create directories at that path",
	record.ReasonReadDenied:            "files under that path are not readable in this run",
	record.ReasonPathUnresolved:        "the path could not be resolved to a file the run's rules can judge, so it is refused",
	record.ReasonExecNotAllowed:        "that program is not allowed to run in this run",
	record.ReasonFSGate:                "this run's action gate refused that file operation",
	record.ReasonExecGate:              "this run's action gate refused running that program",
	record.ReasonNetNotAllowed:         "that destination is not allowed in this run",
	record.ReasonNetGate:               "this run's action gate refused that connection",
	record.ReasonNetHTTP:               "that HTTP request is not allowed in this run",
	record.ReasonAskDenied:             "it needed a person's approval, and the person declined",
	record.ReasonAskTimeout:            "it needed a person's approval, and no answer came in time",
	record.ReasonAskUnavailable:        "it needed a person's approval, and no one could be asked",
	record.ReasonAskUnreadable:         "it needed a person's approval, and the request could not be read reliably enough to ask",
	record.ReasonLandlockTopology:      "it reaches a process outside this run",
	record.ReasonLimitTokens:           "the run reached its token limit",
	record.ReasonLimitCost:             "the run reached its cost limit",
	record.ReasonLimitWall:             "the run reached its time limit",
	record.ReasonLimitStall:            "the run made no progress for longer than its stall limit",
	record.ReasonLimitRepeats:          "the run repeated one action more times than its limit",
	record.ReasonOOM:                   "the run reached its memory limit",
	record.ReasonPids:                  "the run reached its process limit",
	record.ReasonCredentialNotAllowed:  "that credential may not be sent there; Tego puts a key only into requests to the endpoints it is allowed for",
	record.ReasonCredentialRevoked:     "that credential was revoked in Tego's vault",
	record.ReasonCredentialUnavailable: "Tego's vault does not hold that credential, or could not read it",
	record.ReasonMCPToolDenied:         "that MCP tool is not allowed in this run",
	record.ReasonModelRouteChanged:     "a person moved this model endpoint to another route while the request waited for approval; send it again",
}

// BuiltInNameMove identifies a rename refused by ADR 0043's built-in label (D1 or D5), distinct from
// ordinary fs.write/REFER refusals and literal deny_read targets. A label alone does not say whether
// the object is a file or a directory. The compiler reserves ** in labels, outside glob syntax.
func BuiltInNameMove(why record.Reason, rule string) bool {
	return why == record.ReasonRenameOutsideContract && strings.HasPrefix(rule, "fs.deny_read[") &&
		(strings.HasSuffix(rule, "/**/.env]") || strings.HasSuffix(rule, "/**/.env.*]"))
}

const nameMoveFact = "the built-in .env protection, and any other name rule, refuses this rename: a file it hides may not take a name it does not hide; at Basic a folder rename is " +
	"refused only when the folder held such a file as the run started and the file would lose that protection; at Plus and Max any folder inside the project, the folder the run " +
	"starts in or the contract's folder, whether or not it holds a file a name rule covers (the rule asks about the place, so cargo's empty staging folder is one), is refused when it takes the name of a dependency folder (target, " +
	"node_modules, vendor, .git, .venv or venv), when it moves beneath one, and when it moves out of the project, since directory moves that lose " +
	"protected-name coverage are refused; a build that makes target by renaming a new folder to it, as cargo does, meets the first case whenever target " +
	"is missing (a fresh clone, after cargo clean), and with target in place, in the folder cargo builds from (the workspace root), it writes inside it " +
	"and renames no folder to that name; explicit fs.write entries grant staging and destination access but add no name coverage; a pre-created target " +
	"used as the launch working directory retains built-in protection, with the contract outside writable paths (C55)"

// unlistedStartFact is exec-not-allowed's sentence for a start that no entry lists, of a program some entry does let
// start (unlistedStart). It is one sentence for three cases the refused line cannot tell apart, and true of each: a
// tool named with command words ("kubectl get") may run its listed commands; a name of a one-file core-tools program
// that no entry grants (rm beside a granted ls) may not start at all; the hook's binary starts only as the run's own
// hook. "That program is not allowed to run" is false of the first and the third, and a model told so stops using a
// tool it may use; "allowed only for the commands they list" is false of the second.
const unlistedStartFact = "this run's rules list the names and commands that may start, and this start of that program is not among them"

// unlistedRules are the rules of such a refusal: exec.args[<name>] (the matcher's rule for an unlisted start of a
// constrained tool or core-tools file) and the run's own exact grant of its harness hook, exec.harness-hook[<binary>]
// (ADR 0064), under which every other start of that binary is refused. The prefixes are Tego's own; what follows is
// the name the start used. A test in internal/policy/decide holds them to what the matcher writes.
var unlistedRules = []string{"exec.args[", "exec.harness-hook["}

// unlistedStart reports a refusal under one of unlistedRules.
func unlistedStart(why record.Reason, rule string) bool {
	return why == record.ReasonExecNotAllowed &&
		slices.ContainsFunc(unlistedRules, func(prefix string) bool { return strings.HasPrefix(rule, prefix) })
}

// noRule is the record's rule when no entry of the contract names the action. It is no rule's name, so a sentence never
// shows it as one.
const noRule = "unmatched"

// noRuleReasons are the refusals an entry of the contract could have allowed: for them the sentence adds that none does.
// The other sentences say so already ("not allowed in this run"), or refuse for a reason no entry changes.
var noRuleReasons = []record.Reason{
	record.ReasonWriteOutsideContract, record.ReasonDeleteOutsideContract, record.ReasonRenameOutsideContract,
	record.ReasonMkdirOutsideContract, record.ReasonReadDenied,
}

// RelayedServer is the tool server whose start was refused because Tego's relay carries its calls (rule
// mcp[<server>].relay, ADR 0126), "" for any other refusal. The program may be one the rules allow for everything else.
func RelayedServer(why record.Reason, rule string) string {
	name, ok := strings.CutPrefix(rule, "mcp[")
	name, end := strings.CutSuffix(name, "].relay")
	if why != record.ReasonExecNotAllowed || !ok || !end {
		return ""
	}
	return name
}

// Text is the one plain sentence a refusal is told in: what Tego refused, why, and the rule, as facts. The target is
// quoted, and the op and the rule are when they hold anything but plain printable text, so a string the agent chose
// cannot pass for text of the sentence's own (Quote); each is cut to MaxShownBytes. A code outside the closed set
// is named as it is.
func Text(reason record.Reason, op, target, rule string) string {
	return text(reason, op, target, rule, "", len(op), len(target), len(rule))
}

// aboutWords is a refused destination's `what` as the end of its sentence, "" for none and for one that is not plain
// text: the supervisor writes it (an address the lookups of an allowed name did not return), and a file from anywhere
// else must not put a tag or a line of its own into the sentence.
func aboutWords(reason record.Reason, what string) string {
	if reason != record.ReasonNetNotAllowed || what == "" || len(what) > MaxFieldBytes {
		return ""
	}
	for i := 0; i < len(what); i++ {
		if c := what[i]; c < ' ' || c >= 0x7f || c == '"' || c == '\\' || c == '<' || c == '>' || c == '`' {
			return ""
		}
	}
	return "; it is " + what
}

// text is Text of op, target and rule, each a string of the length given or a cut of one (Refusal.Cut): a string
// it cuts states that length. what is the line's own (aboutWords).
func text(reason record.Reason, op, target, rule, what string, opLen, targetLen, ruleLen int) string {
	var b strings.Builder
	b.WriteString("Tego refused ")
	switch {
	case op != "" && target != "":
		b.WriteString(show(op, opLen) + " " + quote(target, targetLen))
	case op != "":
		b.WriteString(show(op, opLen))
	case target != "":
		b.WriteString(quote(target, targetLen))
	default:
		b.WriteString("an action")
	}
	b.WriteString(": ")
	if BuiltInNameMove(reason, rule) {
		b.WriteString(nameMoveFact)
	} else if unlistedStart(reason, rule) {
		b.WriteString(unlistedStartFact)
	} else if server := RelayedServer(reason, rule); server != "" {
		b.WriteString("Tego carries the calls of tool server " + Show(server) + ", so nothing starts that server directly; its entry, which starts it through Tego, is in the file TEGO_MCP_CONFIG names")
	} else if f, ok := facts[reason]; ok {
		b.WriteString(f)
	} else {
		b.WriteString("the reason code is " + Show(string(reason)))
	}
	b.WriteString(aboutWords(reason, what))
	switch {
	case rule == noRule:
		if slices.Contains(noRuleReasons, reason) {
			b.WriteString(" (no rule allows it)")
		}
	case rule != "":
		b.WriteString(" (rule " + show(rule, ruleLen) + ")")
	}
	b.WriteString(".")
	return b.String()
}

// Quote is s, cut to MaxShownBytes, as a double-quoted string in which every byte that is not printable is escaped
// (a newline as \n, a control byte as \x01, invalid UTF-8 as \xff) and so are < and > (\u003c, \u003e), so no
// target can close or open a tag the text is shown inside. A cut string is followed by "… (N bytes)".
func Quote(s string) string { return quote(s, len(s)) }

// quote is Quote of s, a string of full bytes or a cut of one whose first MaxShownBytes are the string's: a cut
// states full.
func quote(s string, full int) string {
	shown, more := s, ""
	if full > MaxShownBytes {
		k := min(MaxShownBytes, len(s))
		for k > 0 && k < len(s) && !utf8.RuneStart(s[k]) {
			k--
		}
		shown, more = s[:k], "… ("+strconv.Itoa(full)+" bytes)"
	}
	q := strconv.Quote(shown)
	q = strings.ReplaceAll(q, "<", `\u003c`)
	q = strings.ReplaceAll(q, ">", `\u003e`)
	return q + more
}

// Show is s as it is when it is plain printable text with no space, quote, backslash or angle bracket, and no
// longer than MaxShownBytes; else Quote(s).
func Show(s string) string { return show(s, len(s)) }

// show is Show of s, a string of full bytes or a cut of one (quote).
func show(s string, full int) string {
	if full > MaxShownBytes || s == "" {
		return quote(s, full)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || c == '"' || c == '\\' || c == '<' || c == '>' || c == '`' {
			return quote(s, full)
		}
	}
	return s
}
