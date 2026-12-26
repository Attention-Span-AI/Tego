// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

// TestWebSocketInputEndingInsideAFrameIsNotACleanEnd: a peer whose input stopped after a frame's first two bytes, or
// anywhere before its last byte, was reported as io.EOF whenever the cut fell on a read's first byte, and runDuplex
// takes io.EOF as the peer closing its side between frames and half-closes the other. An end inside a frame is
// io.ErrUnexpectedEOF; io.EOF stays for an end between frames.
func TestWebSocketInputEndingInsideAFrameIsNotACleanEnd(t *testing.T) {
	for _, tc := range []struct {
		name      string
		frame     []byte
		masked    bool
		forwarded int
		want      error
	}{
		{"nothing", nil, false, 0, io.EOF},
		{"whole frame then end", []byte{0x81, 1, 'a'}, false, 3, io.EOF},
		{"first byte only", []byte{0x81}, false, 0, io.ErrUnexpectedEOF},
		{"control payload missing", []byte{0x88, 0x30}, false, 0, io.ErrUnexpectedEOF},
		{"data payload missing", []byte{0x81, 5}, false, 2, io.ErrUnexpectedEOF},
		{"data payload cut", []byte{0x81, 5, 'a'}, false, 2, io.ErrUnexpectedEOF},
		{"16-bit length missing", []byte{0x81, 126}, false, 0, io.ErrUnexpectedEOF},
		{"64-bit length missing", []byte{0x81, 127, 0, 0}, false, 0, io.ErrUnexpectedEOF},
		{"mask missing", []byte{0x81, 0x80}, true, 0, io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := websocketFrames(&out, bytes.NewReader(tc.frame), tc.masked, 1024, &tunnelBudget{max: 1024})
			if !errors.Is(err, tc.want) || (tc.want == io.ErrUnexpectedEOF) == errors.Is(err, io.EOF) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if out.Len() != tc.forwarded || !bytes.HasPrefix(tc.frame, out.Bytes()) {
				t.Fatalf("forwarded %x of %x, want %d bytes", out.Bytes(), tc.frame, tc.forwarded)
			}
		})
	}
}
