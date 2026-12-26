// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/testutil"
)

// writeELF writes a minimal ELF64 file whose dynamic section names the needed libraries and a RUNPATH: what debug/elf
// reads for ImportedLibraries and DynString, and no more.
func writeELF(t *testing.T, path string, needed []string, runpath string) {
	t.Helper()
	dynstr := []byte{0}
	add := func(s string) uint64 {
		off := uint64(len(dynstr))
		dynstr = append(append(dynstr, s...), 0)
		return off
	}
	type entry struct{ tag, val uint64 }
	var dyn []entry
	for _, n := range needed {
		dyn = append(dyn, entry{uint64(elf.DT_NEEDED), add(n)})
	}
	if runpath != "" {
		dyn = append(dyn, entry{uint64(elf.DT_RUNPATH), add(runpath)})
	}
	dyn = append(dyn, entry{uint64(elf.DT_NULL), 0})
	var dynamic bytes.Buffer
	for _, e := range dyn {
		_ = binary.Write(&dynamic, binary.LittleEndian, e)
	}
	shstr := []byte("\x00.dynstr\x00.dynamic\x00.shstrtab\x00")
	const ehsize, shsize = 64, 64
	dynstrOff := uint64(ehsize)
	dynamicOff := dynstrOff + uint64(len(dynstr))
	shstrOff := dynamicOff + uint64(dynamic.Len())
	shOff := (shstrOff + uint64(len(shstr)) + 7) &^ 7
	var b bytes.Buffer
	hdr := make([]byte, ehsize)
	copy(hdr, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	le := binary.LittleEndian
	le.PutUint16(hdr[16:], uint16(elf.ET_DYN))
	le.PutUint16(hdr[18:], uint16(elf.EM_X86_64))
	le.PutUint32(hdr[20:], 1)
	le.PutUint64(hdr[40:], shOff)
	le.PutUint16(hdr[52:], ehsize)
	le.PutUint16(hdr[58:], shsize)
	le.PutUint16(hdr[60:], 4) // sections
	le.PutUint16(hdr[62:], 3) // the section name table
	b.Write(hdr)
	b.Write(dynstr)
	b.Write(dynamic.Bytes())
	b.Write(shstr)
	for uint64(b.Len()) < shOff {
		b.WriteByte(0)
	}
	section := func(name uint32, typ elf.SectionType, off, size uint64, link uint32, entsize uint64) {
		sh := make([]byte, shsize)
		le.PutUint32(sh[0:], name)
		le.PutUint32(sh[4:], uint32(typ))
		le.PutUint64(sh[24:], off)
		le.PutUint64(sh[32:], size)
		le.PutUint32(sh[40:], link)
		le.PutUint64(sh[56:], entsize)
		b.Write(sh)
	}
	b.Write(make([]byte, shsize)) // the null section
	section(1, elf.SHT_STRTAB, dynstrOff, uint64(len(dynstr)), 0, 0)
	section(9, elf.SHT_DYNAMIC, dynamicOff, uint64(dynamic.Len()), 1, 16)
	section(18, elf.SHT_STRTAB, shstrOff, uint64(len(shstr)), 0, 0)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b.Bytes(), 0o755); err != nil {
		t.Fatal(err)
	}
}

// TestLibSSLIsFoundThroughAProgram: where libsslDirs holds none (NixOS keeps libssl in the store, named only by the
// RUNPATH of the programs that use it), D7 reads the ELF files of curl and openssl on PATH down to libssl, and says
// where it looked when it finds none.
func TestLibSSLIsFoundThroughAProgram(t *testing.T) {
	root := t.TempDir()
	lib := filepath.Join(root, "store", "h-openssl", "lib")
	curlLib := filepath.Join(root, "store", "h-curl", "lib")
	if err := os.MkdirAll(lib, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lib, "libssl.so.3"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeELF(t, filepath.Join(curlLib, "libcurl.so.4"), []string{"libc.so.6", "libssl.so.3"}, lib)
	writeELF(t, filepath.Join(root, "store", "h-curl", "bin", "curl"), []string{"libcurl.so.4"}, curlLib)
	bin := filepath.Join(root, "profile", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "store", "h-curl", "bin", "curl"), filepath.Join(bin, "curl")); err != nil {
		t.Fatal(err)
	}
	empty := t.TempDir()

	got := findLibSSL([]string{empty}, bin)
	if got.err != nil || got.path != filepath.Join(lib, "libssl.so.3") {
		t.Errorf("findLibSSL through curl = %+v, want %s", got, filepath.Join(lib, "libssl.so.3"))
	}
	// A libssl in the usual folders still wins, as on every other system.
	usual := t.TempDir()
	if err := os.WriteFile(filepath.Join(usual, "libssl.so.3"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := findLibSSL([]string{usual}, bin); got.path != filepath.Join(usual, "libssl.so.3") {
		t.Errorf("a libssl in the usual folders was not taken first: %+v", got)
	}
	// Nothing: the error says where it looked.
	none := findLibSSL([]string{empty}, t.TempDir())
	if none.err == nil || !strings.Contains(none.err.Error(), empty) || !strings.Contains(none.err.Error(), "curl") {
		t.Errorf("no libssl: %v", none.err)
	}
}

// TestLibsslSearchOpensOnlyRegularFiles: a FIFO named like a program on PATH (a folder a contract may let an agent
// write) is skipped without being opened, so doctor never waits on it, and the search goes on to the next folder.
func TestLibsslSearchOpensOnlyRegularFiles(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "curl")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	t.Cleanup(func() {
		// Release a search that did open it, so the test's goroutine ends.
		if fd, err := unix.Open(fifo, unix.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
			_ = unix.Close(fd)
		}
	})
	done := make(chan string, 1)
	go func() {
		lib, _ := libsslThroughPrograms([]string{"curl"}, dir)
		done <- lib
	}()
	if lib := testutil.Await(t, done, "the libssl search returns on a FIFO named curl"); lib != "" {
		t.Errorf("a FIFO gave %q", lib)
	}
}

// TestOpenProgramRefusesWhatIsNoProgramFile: only a regular file of at most maxProgramSize bytes is read as an ELF.
func TestOpenProgramRefusesWhatIsNoProgramFile(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxProgramSize + 1); err != nil { // sparse: no disk is used
		t.Fatal(err)
	}
	_ = f.Close()
	small := filepath.Join(dir, "small")
	writeELF(t, small, []string{"libc.so.6"}, "")
	for p, ok := range map[string]bool{big: false, dir: false, "/dev/null": false, small: true} {
		_, f, err := openProgram(p)
		if (err == nil) != ok {
			t.Errorf("openProgram(%s): %v, want ok %v", p, err, ok)
		}
		if f != nil {
			_ = f.Close()
		}
	}
}
