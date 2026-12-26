// SPDX-License-Identifier: AGPL-3.0-only

package decide

import (
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// gitDirLinked is res, or the refusal of what the git directories of rt.GitDirs refuse at every enforcing tier when
// every other rule allowed it (agent.GitDirLinkRule): a symbolic link made at a name in one (an fs.write with Link),
// and a rename or hard link that puts a symbolic link, or anything made outside them, at a name in one. The plane asks
// the same last, on the rows' git directory flag (PlaneRows.GitDirAt); the supervisor asks it of where the task's
// walks land.
func gitDirLinked(rt *agent.RuleTable, a agent.Action, tier backend.Tier, res agent.EvalResult) agent.EvalResult {
	if res.Verdict != agent.VerdictAllow || rt == nil || len(rt.GitDirs) == 0 {
		return res
	}
	if tier == "" || tier == backend.TierAuto || !tier.Valid() {
		tier = rt.Tier
	}
	if tier == backend.TierObserve {
		return res
	}
	if refused, kind := gitDirLinkAsked(a, rt.GitDirAt, canonicalOf(rt)); refused {
		return agent.EvalResult{Verdict: agent.VerdictRefused, Rule: agent.GitDirLinkRule, Reason: agent.FSReason(kind)}
	}
	return res
}

// canonicalOf is the canonical spellings of rt's paths: a made name's directory, as a rename's and a link's ends are.
func canonicalOf(rt *agent.RuleTable) func(string) string {
	return func(p string) string { return canonicalEnd(rt, cleanPath(p)) }
}

// gitDirLinkAsked is gitDirLinked's question on a, with in the git directories' test and end the canonical spelling of
// an action's name: refused, and the action kind whose reason a refusal carries.
func gitDirLinkAsked(a agent.Action, in func(string) bool, end func(string) string) (bool, agent.ActionKind) {
	switch a.Kind {
	case agent.ActionFSWrite:
		return a.Link && a.Path != "" && in(end(a.Path)), a.Kind
	case agent.ActionFSRename, agent.ActionFSLink:
		if a.Path == "" || a.DestPath == "" {
			return false, a.Kind
		}
		src, dst := end(a.Path), end(a.DestPath)
		return in(dst) && (a.Link || !in(src)), a.Kind
	}
	return false, a.Kind
}
