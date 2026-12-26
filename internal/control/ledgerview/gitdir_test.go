// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import "testing"

// A write to a hook or a config of a git directory runs code at the next git command, whether the directory is a
// repository's .git, a submodule's, a linked worktree's or a bare repository named <name>.git. What a path cannot say
// stays Medium: no ordinary folder reads High for holding a file called config.
func TestGitDirectoryWrites(t *testing.T) {
	for _, c := range []struct {
		path string
		want Severity
	}{
		{"/w/p/.git/modules/lib/config", SevHigh},
		{"/w/p/.git/modules/lib/hooks", SevHigh},
		{"/w/p/.git/modules/lib/hooks/pre-commit", SevHigh},
		{"/w/p/.git/modules/vendor/lib/config.worktree", SevHigh},
		{"/w/p/.git/modules/a/modules/b/commondir", SevHigh},
		{".git/modules/lib/config", SevHigh}, // as a relative line holds it
		{"/w/p/.git/worktrees/fix/config.worktree", SevHigh},
		{"/w/p/.git/worktrees/fix/commondir", SevHigh},
		{"/w/p/.git/worktrees/fix/hooks/post-checkout", SevHigh},
		{"/srv/git/app.git/config", SevHigh},
		{"/srv/git/app.git/hooks/pre-receive", SevHigh},
		{"/srv/git/app.git/modules/lib/config", SevHigh},
		{"/srv/git/app.git/worktrees/w/config.worktree", SevHigh},
		// A checkout folder named <name>.git holds its own git directories.
		{"/w/app.git/.git/modules/lib/config", SevHigh},
		{"/w/app.git/.git/modules/lib/hooks/pre-commit", SevHigh},
		{"/w/app.git/.git/worktrees/fix/config.worktree", SevHigh},
		{"/w/app.git/mirror.git/config", SevHigh},
		{"/srv/git/app.git/hooks", SevHigh},
		{"/srv/git/app.git/hooks/pre-receive.d/10-mail", SevHigh},
		{"/w/p/.git/modules/lib/hooks/pre-push.sample", SevHigh},
		// A folder named hooks that is not git's: in a submodule's path, and in a checkout named <name>.git.
		{"/w/p/.git/modules/src/hooks/packed-refs", SevMedium},
		{"/w/p/.git/modules/src/hooks/index", SevMedium},
		{"/w/p/.git/modules/src/hooks/objects/ab/cdef", SevMedium},
		{"/w/app.git/hooks/useAuth.ts", SevMedium},
		{"/w/app.git/hooks/update.test.ts", SevMedium},
		{"/w/app.git/hooks/forms/update", SevMedium},

		// What git itself writes on a fetch or a commit, a ref named config or hooks among it.
		{"/w/p/.git/modules/lib/index", SevMedium},
		{"/w/p/.git/modules/lib/objects/ab/cdef", SevMedium},
		{"/w/p/.git/modules/lib/refs/heads/config", SevMedium},
		{"/w/p/.git/modules/lib/logs/refs/remotes/origin/hooks/x", SevMedium},
		{"/w/p/.git/worktrees/fix/HEAD.lock", SevMedium},
		{"/w/p/.git/worktrees/fix/refs/heads/config", SevMedium},
		{"/srv/git/app.git/refs/tags/config", SevMedium},
		{"/srv/git/app.git/packed-refs", SevMedium},
		{"/w/app.git/.git/modules/lib/index", SevMedium},
		{"/w/app.git/.git/modules/lib/refs/heads/config", SevMedium},
		// Ordinary folders.
		{"/w/p/modules/lib/config", SevMedium},
		{"/w/p/worktrees/fix/commondir", SevMedium},
		{"/w/p/hooks/useAuth.ts", SevMedium},
		{"/w/p/app.git/src/config", SevMedium},
		{"/w/p/app.git/src/hooks/useAuth.ts", SevMedium},
		{"/w/p/.github/config", SevMedium},
		{"/w/p/.git/modules", SevMedium},
		{"/w/p/.git/modules/config", SevMedium}, // no submodule's name before the file
		// A bare repository under another name: the path cannot tell it from a folder.
		{"/srv/git/app/config", SevMedium},
	} {
		write := Group{Class: "fs", Subject: c.path, Write: true}
		if got := groupSeverity(&write, "", nil); got != c.want {
			t.Errorf("a write to %s reads %v, want %v", c.path, got, c.want)
		}
		// Reading one of these runs nothing.
		read := Group{Class: "fs", Subject: c.path}
		if got := groupSeverity(&read, "", nil); got != SevMedium {
			t.Errorf("a read of %s reads %v, want Medium", c.path, got)
		}
	}
}
