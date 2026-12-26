// SPDX-License-Identifier: AGPL-3.0-only

package bpf

import (
	"encoding/binary"
	"errors"
	"testing"
	"unsafe"
)

// TestSSLStructSizes pins the capture wire widths to what bpf/include/events.h produces, the same way
// TestStructSizes does for the record's own structs.
func TestSSLStructSizes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"SSLKey", unsafe.Sizeof(SSLKey{}), 16},
		{"SSLScratch", unsafe.Sizeof(SSLScratch{}), 32},
		{"SSLMeta", unsafe.Sizeof(SSLMeta{}), 80},
		{"SSLEvent", unsafe.Sizeof(SSLEvent{}), 80 + SSLChunkMax},
		{"SSLClose", unsafe.Sizeof(SSLClose{}), 56},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("sizeof(%s) = %d, want %d", tc.name, tc.got, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		name string
		v    any
		size uintptr
	}{
		{"SSLKey", SSLKey{}, unsafe.Sizeof(SSLKey{})},
		{"SSLScratch", SSLScratch{}, unsafe.Sizeof(SSLScratch{})},
		{"SSLMeta", SSLMeta{}, unsafe.Sizeof(SSLMeta{})},
		{"SSLEvent", SSLEvent{}, unsafe.Sizeof(SSLEvent{})},
	} {
		if got := binary.Size(tc.v); got < 0 || uintptr(got) != tc.size {
			t.Errorf("%s: packed size %d, Go size %d", tc.name, got, tc.size)
		}
	}
}

// sslRecord builds one chunk record the way the kernel would.
func sslRecord(kind Kind, size uint32, length uint32, dir uint8, payload []byte) []byte {
	b := make([]byte, SSLEventSize)
	o := binary.NativeEndian
	o.PutUint16(b[0:2], EventsVersion)
	o.PutUint16(b[2:4], uint16(kind))
	o.PutUint32(b[4:8], size)
	o.PutUint64(b[8:16], 4242)
	o.PutUint64(b[16:24], 99)
	o.PutUint32(b[24:28], 1234)
	o.PutUint32(b[28:32], 1235)
	o.PutUint64(b[HeaderSize:HeaderSize+8], 0xdeadbeef)
	o.PutUint32(b[HeaderSize+8:HeaderSize+12], length)
	b[HeaderSize+12] = dir
	copy(b[sslDataOffset:], payload)
	return b
}

// TestDecodeSSLChunk covers the decoder's happy path and every way a record can be wrong: it must never
// panic and never hand back a slice that runs past the record.
func TestDecodeSSLChunk(t *testing.T) {
	t.Parallel()
	payload := []byte("POST /v1/messages HTTP/1.1\r\n")

	t.Run("round trip", func(t *testing.T) {
		got, err := DecodeSSLChunk(sslRecord(KindSSLChunk, uint32(SSLEventSize), uint32(len(payload)), SSLWrite, payload))
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if string(got.Data) != string(payload) {
			t.Errorf("data = %q, want %q", got.Data, payload)
		}
		if got.SSLPtr != 0xdeadbeef || got.Direction != SSLWrite || got.Truncated {
			t.Errorf("chunk = %+v", got)
		}
		if got.Hdr.CgroupID != 99 || got.Hdr.PID != 1234 || got.Hdr.TID != 1235 {
			t.Errorf("header = %+v", got.Hdr)
		}
	})

	// The length of the hole after a chunk's data reaches the reader, which is what lets it step over R6's dropped tail
	// inside a body instead of waiting for bytes that never come.
	t.Run("hole after the data", func(t *testing.T) {
		rec := sslRecord(KindSSLChunk, uint32(SSLEventSize), uint32(len(payload)), SSLWrite, payload)
		binary.NativeEndian.PutUint64(rec[sslSkippedOffset:sslSkippedOffset+8], 400061-4*SSLChunkMax)
		got, err := DecodeSSLChunk(rec)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if got.Skipped != 400061-4*SSLChunkMax || string(got.Data) != string(payload) {
			t.Errorf("skipped %d, data %q", got.Skipped, got.Data)
		}
	})

	t.Run("empty chunk", func(t *testing.T) {
		got, err := DecodeSSLChunk(sslRecord(KindSSLChunk, uint32(SSLEventSize), 0, SSLRead, nil))
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(got.Data) != 0 || got.Direction != SSLRead {
			t.Errorf("chunk = %+v", got)
		}
	})

	bad := []struct {
		name string
		rec  []byte
		want error
	}{
		{"short", make([]byte, 8), ErrShortRecord},
		{"truncated record", sslRecord(KindSSLChunk, uint32(SSLEventSize), 4, SSLWrite, payload)[:1024], ErrShortRecord},
		{"wrong kind", sslRecord(KindExec, uint32(SSLEventSize), 4, SSLWrite, payload), ErrKind},
		{"wrong declared size", sslRecord(KindSSLChunk, 64, 4, SSLWrite, payload), ErrShortRecord},
		{"length past the cap", sslRecord(KindSSLChunk, uint32(SSLEventSize), SSLChunkMax+1, SSLWrite, payload), ErrShortRecord},
		{"unknown direction", sslRecord(KindSSLChunk, uint32(SSLEventSize), 4, 7, payload), ErrKind},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeSSLChunk(tc.rec); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}

	t.Run("wrong version", func(t *testing.T) {
		rec := sslRecord(KindSSLChunk, uint32(SSLEventSize), 4, SSLWrite, payload)
		binary.NativeEndian.PutUint16(rec[0:2], EventsVersion+1)
		if _, err := DecodeSSLChunk(rec); !errors.Is(err, ErrVersion) {
			t.Fatalf("error = %v, want ErrVersion", err)
		}
	})

	t.Run("full chunk", func(t *testing.T) {
		big := make([]byte, SSLChunkMax)
		for i := range big {
			big[i] = byte(i)
		}
		got, err := DecodeSSLChunk(sslRecord(KindSSLChunk, uint32(SSLEventSize), SSLChunkMax, SSLRead, big))
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(got.Data) != SSLChunkMax || got.Data[SSLChunkMax-1] != big[SSLChunkMax-1] {
			t.Fatalf("full chunk decoded %d bytes", len(got.Data))
		}
	})
}

// TestDecodeSSLChunkSizeClasses: the kernel reserves each chunk record at the smallest size class that holds
// it, and a stale read's hole as the head alone (R6, edge case #3). One fixed 32 KiB record let about 255
// chunks fill the default 8 MiB ring however few bytes a streamed response's reads carried. Every class
// decodes, a length past its own record's data is refused, and a size that is no class is refused.
func TestDecodeSSLChunkSizeClasses(t *testing.T) {
	t.Parallel()
	payload := []byte("data: {\"type\":\"ping\"}\n\n")
	for _, size := range SSLRecordSizes {
		room := size - sslDataOffset
		n := min(len(payload), room)
		rec := sslRecord(KindSSLChunk, uint32(size), uint32(n), SSLRead, payload[:n])[:size]
		got, err := DecodeSSLChunk(rec)
		if err != nil {
			t.Fatalf("a %d-byte record: %v", size, err)
		}
		if string(got.Data) != string(payload[:n]) {
			t.Errorf("a %d-byte record decoded %q", size, got.Data)
		}
		over := sslRecord(KindSSLChunk, uint32(size), uint32(room+1), SSLRead, nil)
		if _, err := DecodeSSLChunk(over); !errors.Is(err, ErrShortRecord) {
			t.Errorf("a %d-byte record declaring %d bytes of data: %v, want ErrShortRecord", size, room+1, err)
		}
	}
	for _, size := range []int{sslDataOffset + 8, sslDataOffset + SSLClassSmall + 8, SSLEventSize + 8} {
		rec := append(sslRecord(KindSSLChunk, uint32(size), 0, SSLRead, nil), make([]byte, 8)...)
		if _, err := DecodeSSLChunk(rec); !errors.Is(err, ErrShortRecord) {
			t.Errorf("a %d-byte record, which is no size class: %v, want ErrShortRecord", size, err)
		}
	}
	if SSLRecordSizes[1] != 80+SSLClassSmall || SSLRecordSizes[2] != 80+SSLClassMedium {
		t.Errorf("record sizes %v", SSLRecordSizes)
	}

	hole := sslRecord(KindSSLChunk, uint32(sslDataOffset), 0, SSLRead, nil)[:sslDataOffset]
	hole[HeaderSize+14] = SSLHoleStale
	binary.NativeEndian.PutUint64(hole[sslSkippedOffset:sslSkippedOffset+8], 21)
	got, err := DecodeSSLChunk(hole)
	if err != nil {
		t.Fatalf("a stale read's hole: %v", err)
	}
	if got.Hole != SSLHoleStale || got.Skipped != 21 || len(got.Data) != 0 {
		t.Errorf("a stale read's hole decoded as %+v", got)
	}
}

// TestDecodeSSLClose covers SSL_free's record: its pointer and header come back, and a record that is short, of
// another kind or of another size is refused rather than read.
func TestDecodeSSLClose(t *testing.T) {
	t.Parallel()
	rec := func(kind Kind, size uint32) []byte {
		b := make([]byte, SSLCloseSize)
		o := binary.NativeEndian
		o.PutUint16(b[0:2], EventsVersion)
		o.PutUint16(b[2:4], uint16(kind))
		o.PutUint32(b[4:8], size)
		o.PutUint32(b[24:28], 4321)
		o.PutUint64(b[HeaderSize:HeaderSize+8], 0x5200)
		return b
	}
	got, err := DecodeSSLClose(rec(KindSSLClose, uint32(SSLCloseSize)))
	if err != nil || got.SSLPtr != 0x5200 || got.Hdr.PID != 4321 {
		t.Fatalf("close = %+v, %v", got, err)
	}
	if k := PeekKind(rec(KindSSLClose, uint32(SSLCloseSize))); k != KindSSLClose {
		t.Errorf("PeekKind = %s", k)
	}
	if k := PeekKind(make([]byte, 3)); k != 0 {
		t.Errorf("PeekKind of 3 bytes = %s, want 0", k)
	}
	for name, b := range map[string][]byte{
		"short":      rec(KindSSLClose, uint32(SSLCloseSize))[:HeaderSize+4],
		"chunk kind": rec(KindSSLChunk, uint32(SSLCloseSize)),
		"size":       rec(KindSSLClose, uint32(SSLCloseSize)+8),
	} {
		if _, err := DecodeSSLClose(b); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}

// FuzzDecodeSSLChunk fuzzes the one decoder that reads kernel-supplied lengths: no input may panic, and a
// success may never alias past the record (§9 "every reader of foreign memory gets one").
func FuzzDecodeSSLChunk(f *testing.F) {
	f.Add(sslRecord(KindSSLChunk, uint32(SSLEventSize), 3, SSLWrite, []byte("abc")))
	f.Add(sslRecord(KindSSLChunk, uint32(SSLEventSize), SSLChunkMax, SSLRead, nil))
	f.Add(make([]byte, HeaderSize))
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := DecodeSSLChunk(b)
		if err != nil {
			return
		}
		if len(got.Data) > SSLChunkMax {
			t.Fatalf("decoded %d bytes of plaintext", len(got.Data))
		}
		if sslDataOffset+len(got.Data) > len(b) {
			t.Fatalf("data slice runs past the record")
		}
	})
}
