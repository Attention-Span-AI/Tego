// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// withFeatureData registers a feature whose folder holds a file mark and a folder parts with files one and two.
func withFeatureData(t *testing.T) {
	t.Helper()
	was := featureData
	t.Cleanup(func() { featureData = was })
	featureData = nil
	RegisterFeatureData(FeatureData{Kind: "things", What: "the things of a feature", Names: func(dir *os.Root) ([]string, bool, error) {
		if _, err := dir.Lstat("mark"); err != nil {
			return nil, false, nil
		}
		return []string{"parts/one", "parts/two", "parts", "mark"}, true, nil
	}})
}

// featureFolder makes such a folder outside the home, and lists it.
func featureFolder(r *uninstallRig) string {
	dir := filepath.Join(filepath.Dir(r.home), "elsewhere", "things")
	for _, name := range []string{"mark", "parts/one", "parts/two"} {
		write(r.t, filepath.Join(dir, name), "x")
	}
	rigList(r, createdThing{Kind: "things", Path: dir})
	return dir
}

func there(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

// TestUninstallTakesAFeaturesFolder: --everything removes the folder and its line in the list. Without it the folder stays
// whole, and the closing text names it.
func TestUninstallTakesAFeaturesFolder(t *testing.T) {
	withFeatureData(t)
	r := newRig(t)
	dir := featureFolder(r)
	r.env.yes, r.env.interactive = true, false
	if code := r.run(""); code != identity.ExitOK || !there(filepath.Join(dir, "parts", "two")) || !strings.Contains(r.out.String(), "Kept: "+dir+", the things of a feature. To remove it: rm -r ") {
		t.Errorf("a plain removal: exit %d\n%s", code, r.out)
	}
	if got := r.list().of("things"); len(got) != 1 {
		t.Errorf("the list has %v", got)
	}

	r = newRig(t)
	dir = featureFolder(r)
	if code := r.everythingYes(); code != identity.ExitOK || there(dir) || !there(filepath.Dir(dir)) || r.exists(".config/tego/created.json") {
		t.Errorf("--everything: exit %d, the folder is there: %v\n%s", code, there(dir), r.out)
	}
}

// TestUninstallLeavesWhatIsNotTheFeatures: a file somebody put into the folder stays with it. A folder that the feature
// does not know, a link, and a path Tego does not write are left alone and named.
func TestUninstallLeavesWhatIsNotTheFeatures(t *testing.T) {
	withFeatureData(t)
	r := newRig(t)
	dir := featureFolder(r)
	write(t, filepath.Join(dir, "mine.yaml"), "mine")
	write(t, filepath.Join(dir, "parts", "mine"), "mine")
	r.everythingYes()
	if !there(filepath.Join(dir, "mine.yaml")) || !there(filepath.Join(dir, "parts", "mine")) || there(filepath.Join(dir, "mark")) || there(filepath.Join(dir, "parts", "one")) ||
		!strings.Contains(r.out.String(), "it holds files of yours (mine.yaml, parts)") {
		t.Errorf("files of a person:\n%s", r.out)
	}

	r = newRig(t)
	dir = featureFolder(r)
	other, link := filepath.Join(filepath.Dir(dir), "other"), filepath.Join(filepath.Dir(dir), "link")
	write(t, filepath.Join(other, "parts", "one"), "x")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	rigList(r, createdThing{Kind: "things", Path: other}, createdThing{Kind: "things", Path: link}, createdThing{Kind: "things", Path: dir + "/../things"})
	r.everythingYes()
	if got := strings.Count(r.out.String(), "the list's entry is not one Tego could have written"); got != 3 || !there(filepath.Join(other, "parts", "one")) || !there(filepath.Join(dir, "mark")) {
		t.Errorf("%d entries are refused, want 3\n%s", got, r.out)
	}
}

// TestUninstallSparesASwappedFolder: a folder that took the place of the one the plan saw is not touched.
func TestUninstallSparesASwappedFolder(t *testing.T) {
	withFeatureData(t)
	r := newRig(t)
	dir := featureFolder(r)
	planned, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, dir+"-old"); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "mark"), "x")
	if _, err := removeFeatureData(dir, planned, featureData[0]); !errors.Is(err, errChangedWhileRunning) || !there(filepath.Join(dir, "mark")) {
		t.Errorf("got %v", err)
	}
}

// TestUninstallAsRootNamesFeatures: root is sent to the account that has Tego, and is told what a feature keeps for root.
func TestUninstallAsRootNamesFeatures(t *testing.T) {
	r := newRig(t)
	r.env.euid = 0
	r.env.featureNotes = func(context.Context) []string { return []string{"A feature keeps root's things here."} }
	if code := r.run(""); code != identity.ExitUsage || !strings.Contains(r.out.String(), "A feature keeps root's things here.") {
		t.Errorf("exit %d\n%s", code, r.out)
	}
}
