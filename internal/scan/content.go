// SPDX-License-Identifier: AGPL-3.0-only

package scan

import (
	"context"
	"io"
	"os"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"golang.org/x/sys/unix"
)

// contentFileCount leaves tenfold headroom above the measured desktop trees.
const contentFileCount = 2048

// contentBudget is shared by D/E. A parser can consume at most 1 MiB from a
// regular pinned inode; failed reads are charged too. Nothing buffers the file.
type contentBudget struct {
	remaining, files int
	fileLimit        int
	units            *unitWorkBudget
	unitCache        *unitReadCache
}

func (b *contentBudget) maxFiles() int {
	if b.fileLimit > 0 {
		return b.fileLimit
	}
	return contentFileCount
}

type chargedReader struct {
	r      io.Reader
	budget *contentBudget
}

func (r chargedReader) Read(p []byte) (int, error) {
	if r.budget.remaining <= 0 {
		return 0, errLimit
	}
	if len(p) > r.budget.remaining {
		p = p[:r.budget.remaining]
	}
	n, e := r.r.Read(p)
	r.budget.remaining -= n
	return n, e
}

func readContent(ctx context.Context, root *sys.FD, name string, uid uint32, budget *contentBudget, parse func(io.Reader) error) error {
	return readContentWithRootMode(ctx, root, name, uid, budget, nil, parse)
}

func readContentWithRootMode(ctx context.Context, root *sys.FD, name string, uid uint32, budget *contentBudget, rootMode func(unix.Stat_t) error, parse func(io.Reader) error) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if budget.files >= budget.maxFiles() || budget.remaining <= 0 {
		return errLimit
	}
	budget.files++
	pin, e := projectPath(root, name)
	if e != nil {
		return e
	}
	defer func() { _ = pin.Close() }()
	var before unix.Stat_t
	if e = pin.Fstat(&before); e != nil {
		return e
	}
	if e = checkRegularFile(before, uid); e != nil {
		return e
	}
	if e = checkPinnedMode(ctx, pin, before, uid); e != nil {
		return e
	}
	recheckParents, e := contentParentsWithRootMode(ctx, root, name, uid, rootMode)
	if e != nil {
		return e
	}
	if before.Size < 0 || before.Size > manifestBytes {
		return errSize
	}
	f, e := openPinned(pin, "scan-content")
	if e != nil {
		return e
	}
	defer func() { _ = f.Close() }()
	var after unix.Stat_t
	if e = sys.FstatFile(f, &after); e != nil {
		return e
	}
	if !sameInode(before, after) {
		return errChanged
	}
	parseErr := parse(chargedReader{io.LimitReader(f, manifestBytes+1), budget})
	if e = sys.FstatFile(f, &after); e != nil {
		return e
	}
	if !sameInode(before, after) {
		return errChanged
	}
	if e = recheckName(root, name, before); e != nil {
		return e
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	if e = recheckParents(); e != nil {
		return e
	}
	return parseErr
}

// checkRegularFile refuses a file that is a link, is not a regular file, has other hard links, or is owned by a user
// other than uid and root.
func checkRegularFile(st unix.Stat_t, uid uint32) error {
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return unix.ELOOP
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		return errType
	}
	if st.Uid != uid && st.Uid != 0 {
		return errOwner
	}
	return nil
}

// openPinned opens the file a pin names for reading, without blocking, and hands its descriptor to an *os.File named
// purpose.
func openPinned(pin *sys.FD, purpose string) (*os.File, error) {
	var fd *sys.FD
	err := pin.ProcPath(func(path string) error {
		var e error
		fd, e = sys.Own(unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0))
		return e
	})
	if err != nil {
		return nil, err
	}
	f, err := fd.Release(purpose)
	if err != nil {
		_ = fd.Close()
		return nil, err
	}
	return f, nil
}

// openDirectoryFile reopens a pinned directory for listing its entries, adding flags to the open, and hands its
// descriptor to an *os.File named purpose.
func openDirectoryFile(pin *sys.FD, purpose string, flags int) (*os.File, error) {
	fd, err := pin.Openat(".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|flags, 0)
	if err != nil {
		return nil, err
	}
	f, err := fd.Release(purpose)
	if err != nil {
		_ = fd.Close()
		return nil, err
	}
	return f, nil
}

// recheckName confirms that name under root still names the inode that was checked.
func recheckName(root *sys.FD, name string, before unix.Stat_t) error {
	current, e := projectPath(root, name)
	if e != nil {
		return errChanged
	}
	defer func() { _ = current.Close() }()
	var after unix.Stat_t
	if e = current.Fstat(&after); e != nil {
		return e
	}
	if !sameInode(before, after) {
		return errChanged
	}
	return nil
}
