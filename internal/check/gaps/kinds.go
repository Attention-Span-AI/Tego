// SPDX-License-Identifier: AGPL-3.0-only

package gaps

import (
	"fmt"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// KindCount is how many gap lines carry one why.
type KindCount struct {
	Why string
	N   int
}

// kindWords is one short phrase for each why a gap line can carry: what kind of gap it is, said so a person can tell the
// kinds apart in a line that counts them. TestEveryGapReasonHasWords holds it to every Gap<Name> constant of the code.
// A live change and a price gap have longer sentences of their own (record.LiveChangeWords, record.PriceGapWords), which
// KindWords falls back to.
var kindWords = map[string]string{
	// model traffic capture (R37)
	"no-openssl":            "a program whose TLS library capture could not find",
	"static-tls-no-symbols": "a program with a TLS library of its own that capture cannot read",
	"h2":                    "an HTTP/2 exchange that capture cannot read",
	"malformed":             "HTTP that capture could not follow to the end",
	"ring-buffer-drop":      "model traffic the kernel dropped before capture read it",
	"size-cap":              "model traffic cut at a size limit",
	"emit-queue-full":       "model traffic dropped because the recording queue was full",
	"no-models":             "capture asked for, with no model endpoint in the contract",
	"mechanism-unavailable": "a capture mechanism that could not run",
	"codex-unrouted":        "a Codex that is not routed through the forwarder",
	"pi-unrouted":           "a Pi that is not routed through the forwarder, so its model cannot be reached",
	"hook-queue-full":       "program starts the capture hook never received, its queue was full",
	// a process joined from outside (adoption)
	"adoption-pre-attach":         "what adopted processes did before the run began",
	"adoption-not-moved":          "processes that could not be moved into the run",
	"adoption-open-sockets":       "sockets held by adopted processes before the run",
	"adoption-open-descriptors":   "files adopted processes held open across a rule",
	"adoption-descriptors-unread": "adopted processes whose open files could not all be read",
	"adoption-left-in-scope":      "processes a release could not move out of the run",
	"adoption-exec-in-flight":     "an adopted process that changed program while it was moved",
	"adoption-no-syscall-filter":  "an adopted process the system-call filter does not cover",
	// the kernel's file watcher (fanotify)
	"fanotify-timeout":            "a file open the watcher did not decide in time",
	"fanotify-overflow":           "file events the kernel dropped, its queue was full",
	"fanotify-path-unresolved":    "a file open whose path could not be read back",
	"fanotify-membership-unread":  "a refusal whose opener's run could not be checked",
	"fanotify-close-backlog":      "the file watcher gave up, its descriptors piled up",
	"fanotify-overdue-ceiling":    "the file watcher gave up, too many decisions were overdue",
	"fanotify-malformed-record":   "a file-watcher record that could not be read",
	"fanotify-response-failed":    "a file-watcher answer that could not be written",
	"fanotify-listener-abandoned": "the file watcher stopped with decisions still held",
	"events-channel-full":         "events dropped, the sink was full",
	// the recorder and the pipeline
	"reason-unavailable":           "no file to carry the harness's reasons to the agent",
	"landlock-audit-unavailable":   "the kernel audit of Landlock refusals, asked for and unavailable",
	"kernel-audit-off":             "the kernel audit of Landlock refusals, asked for while the kernel's audit is off",
	"kernel-audit-unknown":         "the kernel audit of Landlock refusals, asked for and its state unknown",
	"ledger-ceiling-overshoot":     "the record grew past its size limit",
	"exec-pin-unproven":            "a program start the kernel was not shown to have held to its checked facts",
	"exec-pin-kill-failed":         "a program start that differed from its check and was stopped late",
	"ringbuf-full":                 "kernel events dropped, the buffer was full",
	SharedTracingSkip:              "executions that shared tracing programs skipped",
	SharedTracingUnavailable:       "shared tracing counters that could not be read",
	"malformed-record":             "kernel records that could not be decoded",
	"path-truncated":               "a path too long to record whole",
	"argv-truncated":               "a command line too long to record whole",
	"dir-unresolved":               "a change in a folder that no rule entry names",
	"exec-unresolved":              "a program start whose relative name could not be resolved",
	"exec-metadata-missing":        "a program start with no matching attempt in the record",
	"bind-metadata-missing":        "a listener with no matching attempt in the record",
	"exec-argv-mismatch":           "a program start whose arguments differed from the ones checked",
	"exec-fragment-overflow":       "program starts the recorder dropped before their result came",
	"dir-unindexed":                "folders the recorder could not index by their device",
	"aggregate-overflow":           "reads recorded in a batch because the table was full",
	"kernel-record-failed":         "the kernel record stopped being read",
	"channel-full":                 "events lost, the pipeline fell behind",
	"stage-refused":                "events a stage of the record refused",
	"kernel-record-unavailable":    "kernel events nothing read",
	"ringbuf-undrained":            "kernel events left unread at the end",
	"source-stop-timeout":          "a source that did not stop in time, what it held is not recorded",
	"budget-unmetered":             "a budget with no model traffic to count",
	"unmetered-after-exit":         "model exchanges that could not be counted after the run quiesced",
	"cgroup-events-unavailable":    "memory and process-count events of the run that could not be watched",
	"memory-swap-uncapped":         "a memory cap that does not cover swap here",
	"cgroup-tracking-failed":       "the run's membership that could not be kept up",
	"window-carried":               "spend of earlier runs counted against this run's budget",
	"window-unanchored":            "earlier runs counted although the chain has no line for them",
	"window-unattributed":          "run folders left out of a budget window, their owner unknown",
	record.GapLauncherLost:         "the run's supervisor was gone before the run ended",
	record.GapOwnStateModeRestored: "a file of tego's own whose rights were taken and given back",
	record.GapUnprivilegedTier:     "reads this tier does not record as lines",
	"torn-tail":                    "a last line cut off when the supervisor died",
	record.GapLiveBlockUnreadable:  "the live blocks could not be read, the last ones read stay in force",
	record.GapLiveBlockLost:        "live changes lost from the record",
	record.GapLiveBlockPartial:     "a live block that does not cover every name of its file",
	// the kernel plane and the shared programs
	record.GapPlaneMismatch:          "files that changed identity while the kernel plane checked them",
	record.GapPlaneUnresolved:        "paths the kernel plane could not resolve",
	record.GapPlaneBound:             "paths too deep for the kernel plane to walk",
	record.GapPlaneNoRows:            "actions the kernel plane had no rules for",
	record.GapPlaneCountersUnread:    "the kernel plane's counters, unread at the end",
	record.GapDecidingSkip:           "executions that shared deciding programs skipped",
	record.GapTrackingSkip:           "executions that the shared tracking program skipped",
	record.GapSkipCounterUnavailable: "skip counters that could not be read",
	record.GapSkipCounterRestored:    "skip counters readable again after failed readings",
	record.GapModelRouteChanged:      "a change of a model route",
	record.GapModelRouteUnreadable:   "model routes that could not be read",
	record.GapMCPToolChanged:         "a change of an MCP tool",
	record.GapMCPResponseOversize:    "an MCP answer too large for the relay",
	record.GapMCPStreamOversize:      "an MCP stream message too large for the relay",
	Unknown:                          "a gap line that could not be read",
}

// KindWords is the short phrase for a gap's why: what kind of gap it is, for the lines that count gaps.
func KindWords(why string) (string, bool) {
	if w, ok := kindWords[why]; ok {
		return w, true
	}
	if w, ok := record.LiveChangeWords(why); ok {
		return w, true
	}
	return record.PriceGapWords(why)
}

// KindsWords says each kind of gap in words with its reason beside it, the most frequent first, and how often where
// it is more than once: "an HTTP/2 exchange that capture cannot read (h2, 3 times)". A reason this tego has no phrase
// for is named as the record spells it.
func KindsWords(kinds []KindCount) string {
	sorted := slices.Clone(kinds)
	slices.SortStableFunc(sorted, func(a, b KindCount) int {
		if a.N != b.N {
			return b.N - a.N
		}
		return strings.Compare(a.Why, b.Why)
	})
	parts := make([]string, 0, len(sorted))
	for _, k := range sorted {
		words, ok := KindWords(k.Why)
		if !ok {
			words = "a gap of a kind this tego does not know"
		}
		why := record.Printable(k.Why)
		if k.N > 1 {
			why = fmt.Sprintf("%s, %d times", why, k.N)
		}
		parts = append(parts, words+" ("+why+")")
	}
	return strings.Join(parts, "; ")
}

// KindsOf is the kinds of gap among cs that Classify gives class, with how many gap lines each had.
func KindsOf(cs []Count, class Class) []KindCount {
	var out []KindCount
	for _, c := range cs {
		if c.class() == class {
			out = append(out, KindCount{Why: c.Why, N: c.Events})
		}
	}
	return out
}
