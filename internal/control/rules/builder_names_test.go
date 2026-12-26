// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// A value the page's builder writes reads back as itself, alone, whatever characters it holds.
func TestBuilderWritesAnyValueAsOne(t *testing.T) {
	t.Parallel()
	const base = "version: 0\nname: b\ncommand: [\"true\"]\nfs:\n  write: []\nexec:\n  allow: []\n"
	odd := []string{"a", " ", "\n", "\r", "\t", "#", " #", ":", ": ", "'", `"`, `\`, "- ", "&", "*", "!", "|", ">", "{", "[", "]", ",", "~",
		"\x1b", "\x01", "\u0085", "\u2028", "\ufeff", "\n  b\n"}
	rnd := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		var v strings.Builder
		v.WriteString("./x")
		for range 1 + rnd.IntN(8) {
			v.WriteString(odd[rnd.IntN(len(odd))])
		}
		argv, writes := []string{"/bin/sh", "-c", v.String()[3:] + "x"}, []string{strings.ReplaceAll(v.String(), "\n", "") + "x", "./out/"} // the schema takes no line break in a path
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte(base), &doc); err != nil {
			t.Fatal(err)
		}
		for key, value := range map[string][]string{"command": argv, "fs.write": writes} {
			if err := setNode(&doc, key, value); err != nil {
				t.Fatal(err)
			}
		}
		text, err := encodeIndented(&doc)
		if err != nil {
			t.Fatalf("%q: %v", argv, err)
		}
		c, ds, err := agent.LoadBytes("b.yaml", text, nil)
		if err != nil {
			t.Fatalf("%q does not load back: %v %v\n%s", argv, err, ds, text)
		}
		if !slices.Equal(c.Command, argv) || !slices.Equal(c.FS.Write, writes) || c.FS.DenyRead != nil {
			t.Fatalf("command %q, fs.write %q read back as %q, %q\n%s", argv, writes, c.Command, c.FS.Write, text)
		}
	}
}
