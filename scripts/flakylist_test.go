// SPDX-License-Identifier: AGPL-3.0-only

package scripts

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestFlakyListNamesTestsThatExist: every line of test/flaky-tests.txt reads as scripts/flaky.sh reads it (package,
// test, tags or "-", then "# reason"), names a directory of this module and a top-level test of one of its _test.go
// files whose build constraint the line's tags satisfy, and names no test twice. A renamed test would otherwise leave
// `make flaky` building a binary that runs nothing and printing a row of zeros.
func TestFlakyListNamesTestsThatExist(t *testing.T) {
	root := filepath.Join("..")
	data, err := os.ReadFile(filepath.Join(root, "test", "flaky-tests.txt"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	lines := 0
	for i, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines++
		before, reason, ok := strings.Cut(line, " # ")
		f := strings.Fields(before)
		if !ok || strings.TrimSpace(reason) == "" || len(f) != 3 {
			t.Errorf("line %d: %q is not \"<package> <test> <tags or -> # <reason>\"", i+1, line)
			continue
		}
		pkg, test, tags := f[0], f[1], f[2]
		if key := pkg + " " + test; seen[key] {
			t.Errorf("line %d: %s is listed twice", i+1, key)
		} else {
			seen[key] = true
		}
		if !strings.HasPrefix(pkg, "./") {
			t.Errorf("line %d: package %q is not ./<folder>", i+1, pkg)
			continue
		}
		files, _ := filepath.Glob(filepath.Join(root, strings.TrimPrefix(pkg, "./"), "*_test.go"))
		found := false
		decl := regexp.MustCompile(`(?m)^func ` + regexp.QuoteMeta(test) + `\(`)
		for _, name := range files {
			src, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if !decl.Match(src) {
				continue
			}
			found = true
			wantsIntegration := regexp.MustCompile(`(?m)^//go:build .*\bintegration\b`).Match(src)
			if wantsIntegration != (tags == "integration") {
				t.Errorf("line %d: %s is in %s, whose integration constraint is %v, but the line's tags are %q", i+1, test, filepath.Base(name), wantsIntegration, tags)
			}
		}
		if !found {
			t.Errorf("line %d: no `func %s(` in a _test.go file of %s", i+1, test, pkg)
		}
	}
	if lines == 0 {
		t.Error("test/flaky-tests.txt lists no test")
	}
}
