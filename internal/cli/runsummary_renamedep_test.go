// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/receipt"
	receiptspec "github.com/attention-span-ai/tego/pkg/spec/receipt"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestRunSummaryExplainsARenameToADependencyFolderName: cargo makes `target` by creating a folder and renaming it, and
// at the decision plane a directory is not renamed to a dependency folder's name (ADR 0043 D5), so `cargo build` in a
// fresh project failed with "Permission denied" and nothing said why. The summary says once what was refused and the
// one-line cure; a rename to any other name, and a refusal for another reason, get no line.
func TestRunSummaryExplainsARenameToADependencyFolderName(t *testing.T) {
	refusal := func(target, reason string) receiptspec.Refusal {
		return receiptspec.Refusal{Kind: string(record.KindFS), Op: "rename", Target: target, Rule: "fs.deny_read[.env]", Reason: reason}
	}
	rename := string(record.ReasonRenameOutsideContract)
	rc := &receipt.Receipt{}
	rc.Refusals.List = []receiptspec.Refusal{
		refusal("/p/target/.tmpAb -> /p/other", rename),
		refusal("/p/.tmp1 -> /p/target", rename),
		refusal("/p/.tmp2 -> /p/target", rename),
		refusal("/p/.tmp3 -> /p/node_modules", rename),
		refusal("/p/.tmp4 -> /p/vendor", string(record.ReasonWriteOutsideContract)),
	}
	got := renameToDependencyLine(rc)
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, "target and node_modules") || !strings.Contains(got, "mkdir -p target node_modules") ||
		strings.Contains(got, "vendor") {
		t.Errorf("line %q", got)
	}
	if !strings.Contains((&endSummary{rc: rc}).disclosures(), "mkdir -p target node_modules") {
		t.Error("the closing summary does not carry the line")
	}
	// A rename refused for another reason (outside the write folders, beneath a deny_write target) is no D5 refusal: the
	// cause and the cure the line gives would both be wrong.
	other := &receipt.Receipt{}
	for _, rule := range []string{"unmatched", "fs.deny_write[/p/out]", "fs.write[/p/out]"} {
		r := refusal("/p/out/x -> /p/vendor", rename)
		r.Rule = rule
		other.Refusals.List = append(other.Refusals.List, r)
	}
	if got := renameToDependencyLine(other); got != "" {
		t.Errorf("a rename refused outside the contract got the dependency-folder line: %q", got)
	}
	none := &receipt.Receipt{}
	none.Refusals.List = []receiptspec.Refusal{refusal("/p/.tmp -> /p/build", rename), refusal("/p/.tmp -> /p/target", string(record.ReasonPathUnresolved))}
	if got := renameToDependencyLine(none); got != "" {
		t.Errorf("no dependency name was refused: %q", got)
	}
}

// TestRunSummaryRenameLinesFollowTheArm: the line a refused rename gets is the one of the way it was refused, read from its
// two ends and the rule's scope: `mkdir -p target` is the cure of a folder renamed to a dependency folder's name and of
// nothing else; `mv app vendor/app` takes no such name and passes beneath one, and a move out of the project is told so.
func TestRunSummaryRenameLinesFollowTheArm(t *testing.T) {
	const rule = "fs.deny_read[/p/**/.env]"
	one := func(target string) string {
		rc := &receipt.Receipt{}
		rc.Refusals.List = []receiptspec.Refusal{{Kind: string(record.KindFS), Op: "rename", Target: target, Rule: rule,
			Reason: string(record.ReasonRenameOutsideContract)}}
		return renameToDependencyLine(rc)
	}
	takes := one("/p/.tmpAb -> /p/target")
	for _, want := range []string{"renamed to target", "`mkdir -p target`", "whenever it is missing", "after `cargo clean`", "folder the build runs from", "Plus and Max"} {
		if !strings.Contains(takes, want) {
			t.Errorf("takes the name: %q lacks %q", takes, want)
		}
	}
	beneath := one("/p/app -> /p/vendor/app")
	if !strings.Contains(beneath, "moved beneath vendor") || !strings.Contains(beneath, "does not help") || strings.Contains(beneath, "mkdir -p") {
		t.Errorf("passes beneath: %q", beneath)
	}
	leaves := one("/p/sub -> /tmp/x")
	if !strings.Contains(leaves, "moved out of the folders") || strings.Contains(leaves, "mkdir -p") || strings.Contains(leaves, "beneath") {
		t.Errorf("leaves the scope: %q", leaves)
	}
	for _, line := range []string{takes, beneath, leaves} {
		if strings.Contains(line, "CARGO_TARGET_DIR") || strings.Contains(line, " once") {
			t.Errorf("%q advises CARGO_TARGET_DIR or says once", line)
		}
	}
	if got := one("/p/a -> /p/b"); got != "" {
		t.Errorf("a rename taking no dependency name and leaving nothing got %q", got)
	}
}
