// SPDX-License-Identifier: AGPL-3.0-only

// Package beneath makes and opens files and folders beneath a folder held open by a descriptor, the folder a caller
// checked, without ever following a symbolic link. It is the one way tego creates in a folder someone else may also
// write: the project folder (tego init, setup.CreateAt, the dashboard's rulefile.Create), whose path an agent
// that ran there, or any process of the person, could change between a check and a write.
//
// Root opens a checked absolute path with no link anywhere on it. MkdirAll, Open and Walk then go from that
// descriptor a component at a time: each folder is opened with openat2 RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS (no link,
// inside the root or out of it, dangling or not, and no ".." past the folder it starts from; RESOLVE_NO_MAGICLINKS is
// implied, and named) and made with mkdirat first when it is missing; the final file is created with O_CREAT|O_EXCL,
// so nothing that is already there (a link, a FIFO, a file) is followed or truncated, or, where the caller asks for a
// file that may exist, opened only after an O_PATH look at it says it is a regular file with one name and a second
// open proves it is the same file. A relative path that is absolute or holds ".." is refused before anything is
// opened.
//
// Where openat2 is refused (ENOSYS: a kernel before 5.6, or a seccomp filter such as tego's own run filter, so `tego
// init` inside a run meets it; EPERM: a container profile that predates the call) each component is opened with
// openat O_NOFOLLOW instead, one name at a time (a name is never "..", never holds a "/"), and fstatat tells a link
// from a file: the same answers, never the old by-path code. The supported kernels (5.14 and later) all have openat2,
// so the fallback is for filters.
//
// After the final step, a folder walked through on the way is looked up again from the root: when it is no longer
// the folder the walk held (a folder on the way was moved out of the root while the walk held it), what the call made
// at the final step is removed and the call fails; an O_TRUNC empties a file only after this check. The check is of
// one moment: what a call that succeeds proves is that, when it looked, the folder holding its object was the one at
// that path beneath the root. A folder moved out after that carries the object with it, and the file the call opened
// is emptied or written wherever it now is; whoever moved it needed write access to the folder and to where it went,
// so could have written the file there anyway.
// Left: an empty folder made after such a move, before the final step, stays where the move put it, which only a
// process that could write there could have caused. A real folder renamed into the path (not a link) is used: it is
// beneath the root.
//
// A refusal is an *Error naming the component, with the path the caller gave the root for words: a link is "<path>
// is a symbolic link where a folder was expected".
//
// Imports: internal/platform/sys (the owned descriptors), golang.org/x/sys/unix and the standard library.
// Must not import: anything above internal/platform.
package beneath
