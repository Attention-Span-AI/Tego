// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"strings"
	"testing"
)

// The record names a refused file watch by its system call (R36). The line page's sentence and its "operation" field say
// "watch"; a refused fcntl under the signal's rule is no watch and stays as it is.
func TestRefusedFileWatchIsWordedWatch(t *testing.T) {
	x, seqs := codexShaped(t)
	refused := func(op, rule string) string {
		return `"kind":"refused","source":"supervisor","rule":"` + rule + `","reason":"read-denied","op":"` + op + `","target":"/home/u/proj/.env"`
	}
	seqs["inotify_add_watch"] = x.add(400, refused("inotify_add_watch", "fs.deny_read[.env]"))
	seqs["fanotify_mark"] = x.add(400, refused("fanotify_mark", "deny-read-watch"))
	seqs["fcntl"] = x.add(400, refused("fcntl", "fs.deny_read[.env]"))
	seqs["signal"] = x.add(400, refused("fcntl", "signal-scope"))
	r := x.write(t)
	for name, want := range map[string]string{"inotify_add_watch": "watch", "fanotify_mark": "watch", "fcntl": "watch", "signal": "fcntl"} {
		lv, err := Explain(x.root, r, seqs[name])
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(lv.Sentence, "tried to "+want+" ") {
			t.Errorf("%s: sentence %q, want the verb %q", name, lv.Sentence, want)
		}
		got := ""
		for _, f := range lv.Fields {
			if f.Key == "op" {
				got = f.Value
			}
		}
		if got != want {
			t.Errorf("%s: the operation field says %q, want %q", name, got, want)
		}
	}
}
