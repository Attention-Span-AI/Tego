// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// exitNeedsPerson is what -regen answers when it wrote everything it can and something is left for a person.
const exitNeedsPerson = 3

// regen rewrites what the tree decides in tools/fdcheck's files and reports each change as a "REGEN:" line
// (scripts/regen.sh runs it): producers.txt and edges.txt as -producers -w and -edges -w; baseline.txt from the
// measured counts, unless that would raise a kind's total, which only a person may do (A9: no new raw site; make
// the number an owner); and each F4 list lowered to the sites the code has, a list entry whose sites are gone
// removed. A list entry is never raised, and a raw site no list admits is never listed: that is the review.
func regen(root string, stdout io.Writer) (int, error) {
	status := 0
	for _, g := range []struct {
		name string
		make func(string) ([]byte, error)
	}{{"producers.txt", generatedProducers}, {"edges.txt", generatedEdges}} {
		content, err := g.make(root)
		if err != nil {
			return 2, err
		}
		if err := writeIfChanged(root, g.name, content, stdout); err != nil {
			return 2, err
		}
	}
	m, _, err := measure(root, nil)
	if err != nil {
		return 2, err
	}
	cfg, err := loadConfig(root)
	if err != nil {
		return 2, err
	}
	measured := MeasuredBaseline(cfg.Sites, m.findings)
	before, after := cfg.Baseline.KindTotals(), measured.KindTotals()
	var rose []string
	for kind, n := range after {
		if n > before[kind] {
			rose = append(rose, fmt.Sprintf("%s %d -> %d", kind, before[kind], n))
		}
	}
	sort.Strings(rose)
	if len(rose) > 0 {
		fmt.Fprintf(stdout, "REGEN: NEEDS A PERSON: baseline.txt not written, the raw sites of a kind rose (%s): ADR 0023 A9 allows no new raw site; make the number an owner, or list it in an F4 list\n", strings.Join(rose, ", "))
		status = exitNeedsPerson
	} else if err := writeIfChanged(root, "baseline.txt", FormatBaseline(measured), stdout); err != nil {
		return 2, err
	}
	_, seen := admit(cfg.Sites, m.findings)
	for kind, name := range listedKinds {
		src, err := readFile(root, name)
		if err != nil {
			return 2, err
		}
		var out bytes.Buffer
		sc := bufio.NewScanner(bytes.NewReader(src))
		for sc.Scan() {
			t := strings.TrimSpace(sc.Text())
			f := strings.Fields(t)
			if t == "" || strings.HasPrefix(t, "#") || len(f) != 3 {
				out.WriteString(sc.Text() + "\n")
				continue
			}
			have := len(seen[siteKey{kind, f[0], f[1]}])
			admits, _ := strconv.Atoi(f[2])
			switch {
			case have == 0:
				fmt.Fprintf(stdout, "REGEN: %s: entry removed, the code has no such site: %s %s\n", name, f[0], f[1])
			case have < admits:
				fmt.Fprintf(stdout, "REGEN: %s: %s %s lowered %s -> %d\n", name, f[0], f[1], f[2], have)
				fmt.Fprintf(&out, "%s %s %d\n", f[0], f[1], have)
			default:
				out.WriteString(sc.Text() + "\n")
			}
		}
		if err := writeIfChanged(root, name, out.Bytes(), stdout); err != nil {
			return 2, err
		}
	}
	return status, nil
}

// writeIfChanged writes tools/fdcheck/name when its content differs, and says so.
func writeIfChanged(root, name string, content []byte, stdout io.Writer) error {
	path := filepath.Join(root, "tools", "fdcheck", name)
	old, err := os.ReadFile(path)
	if err == nil && bytes.Equal(old, content) {
		return nil
	}
	fmt.Fprintf(stdout, "REGEN: %s rewritten\n", name)
	return os.WriteFile(path, content, 0o644)
}
