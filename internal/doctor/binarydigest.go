// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

// The binary's content identity. The run-probe cache's machine half is read by any root asker whose binary has the
// same content, so the key names the executable by the sha-256 of its bytes, never by its inode, size and
// modification time: a copy of the same bytes at another inode (the boot copy a later stage runs) judges with the
// same code and may share an answer, and a different binary never does.
//
// Hashing a Go binary of a few tens of megabytes costs tens of milliseconds, so the digest is remembered twice. In
// the process: an executable that is running cannot be written (ETXTBSY), so its content is the same for the life of
// the process. On disk, in the cache directory, as a small file named by the executable's device and inode that holds
// the size, modification time and status-change time it was hashed at: a later process reads the digest back only
// while all three still match. A user cannot set the status-change time, so a rewrite of the file by any means moves
// it. The memo is read and written exactly as an entry is (root's, mode 0600, one link, its own file system, opened
// O_NOFOLLOW below a checked directory), and it is not authority: a memo that does not match, or cannot be trusted, is
// hashed again. Whoever can change the binary a root process runs already runs their own code as root, so the digest
// is about correctness, not trust.

// binaryMemo is the on-disk memo of one executable's digest.
type binaryMemo struct {
	Version int    `json:"version"`
	Dev     uint64 `json:"dev"`
	Ino     uint64 `json:"ino"`
	Size    int64  `json:"size"`
	Mtime   string `json:"mtime"`
	Ctime   string `json:"ctime"`
	SHA256  string `json:"sha256"`
}

// binaryDigestPrefix starts every Key.Binary.
const binaryDigestPrefix = "sha256:"

// ownBinaryDigest is the digest of the running executable (/proc/self/exe), computed once per process.
func (c *runCache) ownBinaryDigest() (string, error) {
	if c.digest == nil {
		return c.binaryDigest("/proc/self/exe")
	}
	c.digest.mu.Lock()
	defer c.digest.mu.Unlock()
	if c.digest.val != "" {
		return c.digest.val, nil
	}
	d, err := c.binaryDigest("/proc/self/exe")
	if err != nil {
		return "", err
	}
	c.digest.val = d
	return d, nil
}

// binaryDigest is the digest of the file at path, read from the memo when the memo still matches the file.
func (c *runCache) binaryDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || fi.Mode()&os.ModeType != 0 {
		return "", errors.New("the executable is not a regular file")
	}
	want := binaryMemo{Version: runCacheVersion, Dev: uint64(st.Dev), Ino: st.Ino, Size: st.Size,
		Mtime: fmt.Sprintf("%d.%09d", st.Mtim.Sec, st.Mtim.Nsec), Ctime: fmt.Sprintf("%d.%09d", st.Ctim.Sec, st.Ctim.Nsec)}
	name := fmt.Sprintf("bin-%d-%d.json", st.Dev, st.Ino)
	if b, _, ok := c.readFile(name); ok {
		var m binaryMemo
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if dec.Decode(&m) == nil && validDigestHex(m.SHA256) {
			sha := m.SHA256
			m.SHA256 = ""
			if m == want {
				return binaryDigestPrefix + sha, nil
			}
		}
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", err
	}
	if n != st.Size {
		return "", errors.New("the executable changed while it was hashed")
	}
	// The file was not written while it was hashed when its status-change time is still the one read before.
	after, err := f.Stat()
	if err != nil {
		return "", err
	}
	if a, ok := after.Sys().(*syscall.Stat_t); !ok || a.Ctim != st.Ctim || a.Size != st.Size {
		return "", errors.New("the executable changed while it was hashed")
	}
	want.SHA256 = hex.EncodeToString(h.Sum(nil))
	if b, err := json.Marshal(want); err == nil {
		_, _ = c.writeFile(name, b) // a memo that cannot be written is hashed again next time
	}
	return binaryDigestPrefix + want.SHA256, nil
}

// validDigestHex reports whether s is a sha-256 in lower-case hex.
func validDigestHex(s string) bool {
	if len(s) != 2*sha256.Size || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
