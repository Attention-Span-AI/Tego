// SPDX-License-Identifier: AGPL-3.0-only

package mcprelay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// ServerCommand is the child stage dispatched before CLI setup. It waits for the shim to register its pidfd with
// the relay before execing the declared command, so the server's exec cannot race ahead of its admission.
const ServerCommand = "__mcp_server"

// maxEnv bounds the server's environment as EncodeEnv writes it: it travels in one control frame, as a line does.
const maxEnv = MaxLine

// ErrNoServerEnv is a server start with no environment from the relay: the stage execs nothing rather than fall back
// on the environment it inherited, which the agent chose.
var ErrNoServerEnv = errors.New("mcprelay: the relay gave no environment for the server")

// EncodeEnv writes env as the kernel lays an environment out: each entry followed by a NUL. A value that is not UTF-8
// survives, as a line does.
func EncodeEnv(env []string) []byte {
	var b bytes.Buffer
	for _, kv := range env {
		b.WriteString(kv)
		b.WriteByte(0)
	}
	return b.Bytes()
}

// decodeEnv reads what EncodeEnv wrote.
func decodeEnv(b []byte) []string {
	var env []string
	for len(b) > 0 {
		entry, rest, _ := bytes.Cut(b, []byte{0})
		env = append(env, string(entry))
		b = rest
	}
	return env
}

// Program is the file a relayed stdio server's command[0] named when the run started, as the launcher pinned it
// (PinProgram): its symlink-resolved path, the identity of the file there, and whether it starts with #!. The server's
// stage runs this file and no other, whatever a name on the command's way leads to by then (ADR 0126, amendment
// 2026-12-22 (8)). Name is the argv[0] the server starts with (serverName).
type Program struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Dev    uint64 `json:"dev"`
	Ino    uint64 `json:"ino"`
	Script bool   `json:"script,omitempty"`
}

// PinProgram opens the file path leads to without reading it, and returns it with the descriptor that holds it: a
// regular executable file, which check (compile's checks, made again; nil checks nothing more) passes where it lies.
// The caller keeps the descriptor for as long as a server may start, so the inode cannot be freed and its number taken
// by another file.
func PinProgram(path string, check func(resolved string) error) (Program, *sys.FD, error) {
	fd, err := sys.Own(unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0))
	if err != nil {
		return Program{}, nil, fmt.Errorf("the program %s: %w", path, err)
	}
	prog, err := pinned(fd, check)
	if err != nil {
		_ = fd.Close()
		return Program{}, nil, fmt.Errorf("the program %s: %w", path, err)
	}
	return prog, fd, nil
}

// pinned is PinProgram's reading of the open descriptor: what it is, where it lies, whether it starts with #!.
func pinned(fd *sys.FD, check func(resolved string) error) (Program, error) {
	var st unix.Stat_t
	if err := fd.Fstat(&st); err != nil {
		return Program{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o111 == 0 {
		return Program{}, errors.New("is not an executable file")
	}
	var resolved string
	if err := fd.ProcPath(func(p string) error {
		var err error
		resolved, err = os.Readlink(p)
		return err
	}); err != nil {
		return Program{}, err
	}
	// The stage opens the file again by this path: it must name this file in this view, which a file unlinked since
	// the open, or one in a mount this view does not show the same way, does not.
	var here unix.Stat_t
	if !filepath.IsAbs(resolved) || unix.Stat(resolved, &here) != nil || here.Dev != st.Dev || here.Ino != st.Ino {
		return Program{}, fmt.Errorf("leads to %s, which does not name the same file", resolved)
	}
	if check != nil {
		if err := check(resolved); err != nil {
			return Program{}, err
		}
	}
	script, err := startsWithShebang(fd)
	if err != nil {
		return Program{}, err
	}
	return Program{Path: resolved, Dev: st.Dev, Ino: st.Ino, Script: script}, nil
}

// startsWithShebang reads the first two bytes of the pinned file through its own descriptor. A file the launcher may
// not read is no script it can tell of: its interpreter could not read it either, so it would not run as one.
func startsWithShebang(fd *sys.FD) (bool, error) {
	var rd *sys.FD
	err := fd.ProcPath(func(p string) error {
		var err error
		rd, err = sys.Own(unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOCTTY, 0))
		return err
	})
	if errors.Is(err, unix.EACCES) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	f, err := rd.Release("a relayed server's program")
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	var head [2]byte
	switch _, err := io.ReadFull(f, head[:]); {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return false, nil
	case err != nil:
		return false, err
	}
	return head == [2]byte{'#', '!'}, nil
}

// Release lets the waiting stage exec the server, with env (EncodeEnv's form) as the server's whole environment and
// prog's identity as the file to run: a release byte, the length, env, then the device and inode and a script byte.
// The stage's own environment is the shim's, which the agent chose when it ran the shim, so the server takes nothing
// from it (ADR 0126, amendment 2026-12-21 (4)).
func Release(w io.Writer, env []byte, prog Program) error {
	if len(env) == 0 {
		return ErrNoServerEnv
	}
	if len(env) > maxEnv {
		return fmt.Errorf("mcprelay: the server's environment is %d bytes, over %d", len(env), maxEnv)
	}
	msg := make([]byte, 5, 5+len(env)+releaseTail)
	msg[0] = 1
	binary.BigEndian.PutUint32(msg[1:], uint32(len(env)))
	msg = append(msg, env...)
	msg = binary.BigEndian.AppendUint64(msg, prog.Dev)
	msg = binary.BigEndian.AppendUint64(msg, prog.Ino)
	script := byte(0)
	if prog.Script {
		script = 1
	}
	_, err := w.Write(append(msg, script))
	return err
}

// releaseTail is what follows the environment in Release's message: device, inode, script byte.
const releaseTail = 8 + 8 + 1

// readRelease reads Release's message: the environment to exec the server with and the identity of the file to run
// (prog.Path is the stage's to fill).
func readRelease(r io.Reader) ([]string, Program, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, Program{}, fmt.Errorf("mcprelay: not released: %w", err)
	}
	if head[0] != 1 {
		return nil, Program{}, errors.New("mcprelay: not released")
	}
	n := binary.BigEndian.Uint32(head[1:])
	if n == 0 || n > maxEnv {
		return nil, Program{}, ErrNoServerEnv
	}
	msg := make([]byte, int(n)+releaseTail)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, Program{}, fmt.Errorf("mcprelay: the server's environment: %w", err)
	}
	tail := msg[n:]
	prog := Program{Dev: binary.BigEndian.Uint64(tail), Ino: binary.BigEndian.Uint64(tail[8:]), Script: tail[16] == 1}
	return decodeEnv(msg[:n]), prog, nil
}

// execProgram replaces the stage with the server: argv and env, and the file at prog.Path only while it is the pinned
// one. A binary is run through the stage's own descriptor of it, as /proc/self/fd/<n>, so the kernel takes the open file
// and looks up no name; syscall.Exec, unlike a raw execveat, gives the server back the soft RLIMIT_NOFILE Go raised in
// this process (handoff.Exec takes the same form). A #! script is run by its resolved path: a descriptor would hand the
// interpreter /dev/fd/<n> for the script's name, which breaks a script that finds its files beside itself, and every
// name on that path lies outside the places the run writes, which compile checked and the launcher checked again.
// It returns only on failure.
func execProgram(prog Program, argv, env []string) error {
	fd, err := sys.Own(unix.Open(prog.Path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0))
	if err != nil {
		return fmt.Errorf("the server's program %s: %w", prog.Path, err)
	}
	defer func() { _ = fd.Close() }()
	var st unix.Stat_t
	if err := fd.Fstat(&st); err != nil {
		return fmt.Errorf("the server's program %s: %w", prog.Path, err)
	}
	if st.Dev != prog.Dev || st.Ino != prog.Ino {
		return fmt.Errorf("%s is not the file the run found for the server when it started", prog.Path)
	}
	if prog.Script {
		return syscall.Exec(prog.Path, argv, env)
	}
	return fd.ProcPath(func(p string) error { return syscall.Exec(p, argv, env) })
}

// ServerMain runs the waiting server stage. args is the program's resolved path followed by the original argv.
// Descriptor 3 is the shim's private control socket: Release's message permits exec and gives the server's environment
// and the identity of the pinned program, EOF refuses it; close-on-exec reports success to the shim, while an exec
// error is written back. It reads no machine config and never forks another process.
func ServerMain(args []string) int {
	fd, err := sys.Inherited(3, sys.KindSocket, "MCP server release")
	if err != nil {
		return identity.ExitError
	}
	defer func() { _ = fd.Close() }()
	if err := fd.Borrow(func(n int) error {
		_, err := unix.FcntlInt(uintptr(n), unix.F_SETFD, unix.FD_CLOEXEC)
		return err
	}); err != nil {
		return identity.ExitError
	}
	control, err := fd.Release("mcp-server-release")
	if err != nil {
		return identity.ExitError
	}
	defer func() { _ = control.Close() }()
	env, prog, err := readRelease(control)
	if err != nil {
		_, _ = fmt.Fprint(control, err)
		return identity.ExitError
	}
	if len(args) < 2 || !filepath.IsAbs(args[0]) {
		_, _ = fmt.Fprint(control, "missing server argv")
		return identity.ExitError
	}
	prog.Path = args[0]
	// The server keeps its stdio and nothing else: a descriptor the agent left open in the shim, which the shim's
	// start passes on as any exec does, ends here.
	if err := sys.CloexecFrom(3); err != nil {
		_, _ = fmt.Fprint(control, err)
		return identity.ExitError
	}
	if err := execProgram(prog, args[1:], env); err != nil {
		_, _ = fmt.Fprint(control, err)
	}
	return identity.ExitError
}
