// SPDX-License-Identifier: AGPL-3.0-only

package mcprelay

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/attention-span-ai/tego/internal/runtime/derive/mcp"
)

// The shim's control protocol (ADR 0126 §4 "Stdio shim"): newline-delimited JSON frames over one TCP connection to
// the service's control listener. The shim says hello, waits for ok (which carries the server's environment, Env, and
// its pinned Program), prepares Stage, waits for ok, starts a waiting child, sends Child and waits for the service to
// pin it and answer ok, then releases it to exec that program with that environment (Release), says started and waits
// for ok, which the service gives only when the supervisor's gate saw that child exec the declared program
// (Service.Relayed); from then on every client line goes to the service as C and every server line as S, and the shim
// writes to the server only what a ToServer frame carries and to the client only what a ToClient frame carries. A line
// travels as bytes (base64 in JSON), so a line that is not UTF-8 reaches the service unchanged. The service answers it:
// a server line passes as it came, a client line goes to the server only in its wire form (wireLine).

// ProtocolVersion is the hello's v.
const ProtocolVersion = 3

// EnvRelay is the variable naming the control listener (127.0.0.1:<port>) in the run's environment.
const EnvRelay = "TEGO_MCP_RELAY"

// EnvConfig is the variable naming the run's MCP client config file (Claude Code's mcpServers shape).
const EnvConfig = "TEGO_MCP_CONFIG"

// ConfigName is the client config file's name in the run's runtime directory.
const ConfigName = "tego-mcp.json"

// MaxLine bounds one JSON-RPC line the shim forwards: derive/mcp's MaxMessage. A longer line is dropped and
// reported (Frame.Oversize), never forwarded unread.
const MaxLine = mcp.MaxMessage

// maxFrame bounds one control frame: a line in base64 and its frame.
const maxFrame = MaxLine/3*4 + 4096

// StageRequest identifies the fresh release socket and exact argv the shim is about to give its child. It lets the
// supervisor admit that child's internal exec under a shim-only command grant, before proc.Start can return its PID.
type StageRequest struct {
	Socket uint64   `json:"socket"`
	Argv   []string `json:"argv"`
}

// Frame is one control message, either way.
type Frame struct {
	// Hello (shim -> service).
	V      int      `json:"v,omitempty"`
	Server string   `json:"server,omitempty"`
	Argv   []string `json:"argv,omitempty"`
	PID    int      `json:"pid,omitempty"`
	// Answer to the hello (service -> shim).
	OK    bool   `json:"ok,omitempty"`
	Error string `json:"error,omitempty"`
	// Env is the environment the server starts with, in the ok to the hello (service -> shim): the run's start
	// environment as EncodeEnv writes it, never the shim's own (ADR 0126, amendment 2026-12-21 (4)).
	Env []byte `json:"env,omitempty"`
	// Dir is the folder the server starts in, in the same ok: the run's start folder, never the shim's (the same amendment, item 6).
	Dir string `json:"dir,omitempty"`
	// Program is the file the server's stage runs, in the same ok: the one the launcher pinned when the run started,
	// never what the command's first word leads to when the shim runs (amendment 2026-12-22 (8)).
	Program *Program `json:"program,omitempty"`
	// Stage prepares the private child exec before the shim starts it (shim -> service).
	Stage *StageRequest `json:"stage,omitempty"`
	// Child is the waiting child's pid, registered and acknowledged before its server exec (shim -> service).
	Child int `json:"child,omitempty"`
	// Started is the server's pid, once the shim started it (shim -> service), answered ok or with an error.
	Started int `json:"started,omitempty"`
	// C is a client line and S a server line (shim -> service).
	C []byte `json:"c,omitempty"`
	S []byte `json:"s,omitempty"`
	// Oversize says a line of "c" or "s" over MaxLine was dropped (shim -> service), and Size how many bytes it had
	// (0 from a shim that did not count).
	Oversize string `json:"oversize,omitempty"`
	Size     int64  `json:"size,omitempty"`
	// Head and Tail are the two ends of a dropped server line (LineEnds), from which the service reads whose answer
	// it was. Absent for a client's line.
	Head []byte `json:"head,omitempty"`
	Tail []byte `json:"tail,omitempty"`
	// Exit is the server's exit status once it ended (shim -> service).
	Exit *int `json:"exit,omitempty"`
	// ToServer and ToClient are lines the shim writes, with a newline (service -> shim).
	ToServer []byte `json:"to_server,omitempty"`
	ToClient []byte `json:"to_client,omitempty"`
}

// ErrFrame is a control frame that cannot be read.
var ErrFrame = errors.New("mcprelay: bad control frame")

// FrameReader reads frames of at most limit bytes.
type FrameReader struct {
	r     *bufio.Reader
	limit int
}

// NewFrameReader reads frames from r.
func NewFrameReader(r io.Reader, limit int) *FrameReader {
	if limit <= 0 {
		limit = maxFrame
	}
	return &FrameReader{r: bufio.NewReaderSize(r, 64<<10), limit: limit}
}

// Read is the next frame.
func (f *FrameReader) Read() (Frame, error) {
	line, oversize, err := ReadLine(f.r, f.limit)
	if err != nil {
		return Frame{}, err
	}
	if oversize {
		return Frame{}, fmt.Errorf("%w: longer than %d bytes", ErrFrame, f.limit)
	}
	var fr Frame
	if err := json.Unmarshal(line, &fr); err != nil {
		return Frame{}, fmt.Errorf("%w: %w", ErrFrame, err)
	}
	return fr, nil
}

// FrameWriter writes frames; it is safe for concurrent use.
type FrameWriter struct {
	mu sync.Mutex
	w  io.Writer
}

// NewFrameWriter writes frames to w.
func NewFrameWriter(w io.Writer) *FrameWriter { return &FrameWriter{w: w} }

// Write sends one frame.
func (f *FrameWriter) Write(fr Frame) error {
	b, err := json.Marshal(fr)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	_, err = f.w.Write(append(b, '\n'))
	return err
}

// ReadLine reads one newline-terminated line without its newline (and a trailing \r). A line longer than limit is
// read to its end and dropped: oversize is true and line nil. io.EOF with no bytes is the end; a last line with no
// newline is returned as a line.
func ReadLine(r *bufio.Reader, limit int) (line []byte, oversize bool, err error) {
	line, size, err := ReadLineSize(r, limit)
	return line, size > 0, err
}

// ReadLineSize is ReadLine that says how long a dropped line was: size is 0 for a line returned whole, else the
// bytes the line had, newline excluded (the number the limit was compared with, to within the line ending).
func ReadLineSize(r *bufio.Reader, limit int) (line []byte, size int64, err error) {
	line, size, _, err = ReadLineEnds(r, limit)
	return line, size, err
}

// What is kept of a dropped line: the first headBytes and the last tailBytes of it, where a JSON-RPC message's id is.
const (
	headBytes = 4 << 10
	tailBytes = 256
)

// LineEnds are the two ends of a line dropped for its length, both nil for a line returned whole.
type LineEnds struct{ Head, Tail []byte }

// ReadLineEnds is ReadLineSize that keeps a bounded part of each end of a dropped line.
func ReadLineEnds(r *bufio.Reader, limit int) (line []byte, size int64, ends LineEnds, err error) {
	var buf []byte
	var oversize bool
	var total int64
	for {
		chunk, err := r.ReadSlice('\n')
		total += int64(len(chunk))
		if !oversize {
			if len(buf)+len(chunk) > limit+2 {
				oversize = true
				ends.Head = append(ends.Head, buf[:min(len(buf), headBytes)]...)
				ends.Tail = lastBytes(nil, buf)
				buf = nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		if oversize {
			ends.Head = append(ends.Head, chunk[:min(len(chunk), headBytes-len(ends.Head))]...)
			ends.Tail = lastBytes(ends.Tail, chunk)
		}
		switch {
		case err == nil:
			if oversize {
				ends.Tail = bytes.TrimRight(ends.Tail, "\r\n")
				return nil, total - 1, ends, nil
			}
			return trimEOL(buf), 0, LineEnds{}, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && (len(buf) > 0 || oversize):
			if oversize {
				return nil, total, ends, nil
			}
			return trimEOL(buf), 0, LineEnds{}, nil
		default:
			return nil, 0, LineEnds{}, err
		}
	}
}

// lastBytes is the last tailBytes of tail followed by chunk, in tail's own array.
func lastBytes(tail, chunk []byte) []byte {
	if len(chunk) >= tailBytes {
		return append(tail[:0], chunk[len(chunk)-tailBytes:]...)
	}
	if over := len(tail) + len(chunk) - tailBytes; over > 0 {
		tail = tail[:copy(tail, tail[over:])]
	}
	return append(tail, chunk...)
}

func trimEOL(b []byte) []byte {
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
	}
	if n := len(b); n > 0 && b[n-1] == '\r' {
		b = b[:n-1]
	}
	if len(b) == 0 {
		return []byte{}
	}
	return b
}
