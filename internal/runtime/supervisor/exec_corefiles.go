// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"fmt"
	"path"
	"slices"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch/rows"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// coreFile recognises a core tools file compile holds to its grants' names at a path (GNU's single-binary coreutils,
// kind ""; the Rust core tools, agent.CoreKindRust), with its identity; tests replace it.
var coreFile = agent.IsCoreFile

// coreKindWords names a core tools file's kind in a sentence.
func coreKindWords(kind string) string {
	if kind == agent.CoreKindRust {
		return "the Rust core tools"
	}
	return "GNU's core tools"
}

// heldCoreFiles refuses a run whose exec grants hold a core tools file the table did not read (ADR 0174 D18 and D23):
// compile decided which names may start each such file from the file it stat'ed, and the matcher keys that on the file's
// identity, so a file the grant holds now that compile did not see (a system switch or a package update between the
// compile and the run's start) would start under every name. A run whose images are unrestricted holds no grant to read.
func heldCoreFiles(c *compiled) error {
	if c.execUnrestricted {
		return nil
	}
	for id, files := range c.execIDs {
		held := execmatch.ID{Dev: id.dev, Ino: id.ino}
		for _, f := range files {
			kind, cid, ok := coreFile(f.path)
			if !ok {
				continue
			}
			if _, known := c.pol.Rules.CoreFileOf(cid); known && cid == held {
				continue
			}
			return fmt.Errorf("%w: exec entry %s leads to %s, %s as one program file, which is not the file the "+
				"contract was compiled with (it changed since): compile and start the run again", ErrPolicy, f.value, f.path, coreKindWords(kind))
		}
	}
	return nil
}

// coreFileRule names an admitted start of a core tools file the table constrains by the entry of the program it ran
// (ADR 0174 D18): the image floor names the file's first entry, so rm admitted beside ls read exec[ls]. A floor rule
// that is no entry of the file, or a start no entry of the file names, keeps rule. entry says an entry of such a file
// names the tool the start ran: the plane holds one entry per file too, so the kernel's line takes named from the
// exec's naming (ExecNaming.RuntimeRule).
func (c *compiled) coreFileRule(rule string, img execImage, argv []string) (named string, entry bool) {
	if len(argv) == 0 {
		return rule, false
	}
	id := execmatch.ID{Dev: img.id.dev, Ino: img.id.ino}
	core, ok := c.pol.Rules.CoreFileOf(id)
	if !ok {
		return rule, false
	}
	files := c.execIDs[img.id]
	if !slices.ContainsFunc(files, func(f execFile) bool { return f.name == rule }) {
		return rule, false
	}
	tool := execmatch.GNUTool
	if core.Kind == agent.CoreKindRust {
		// An admitted start's names all pick one tool (execmatch uutils.go), so argv[0] names it.
		file := c.cmds.Uutils[id]
		tool = func(name string) string {
			t, _ := execmatch.UutilsGrantOf(rows.Builtin(), file, name)
			return t
		}
	}
	want := tool(argv[0])
	for _, f := range files {
		if f.path == img.link && want != "" && tool(path.Base(f.value)) == want {
			return f.name, true
		}
	}
	return rule, false
}
