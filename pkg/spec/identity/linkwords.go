// SPDX-License-Identifier: AGPL-3.0-only

package identity

// LinkRefusedWords is the sentence for a folder of Tego's that is a symbolic link: what it is, why Tego does not
// follow it, and the two ways out. Bind mounts are named because a person who moved a folder elsewhere (a persistent
// disk under a root that is reset at boot) wants it to stay there. Pure.
func LinkRefusedWords(path string) string {
	return path + " is a link, and Tego does not follow a link here: a link can be pointed somewhere else after Tego has checked it. " +
		"Either make " + path + " a real folder (move what the link points to into its place), " +
		"or keep the other folder and make " + path + " a bind mount of it (mount --bind <the other folder> " + path + "); a bind mount works, a link does not"
}
