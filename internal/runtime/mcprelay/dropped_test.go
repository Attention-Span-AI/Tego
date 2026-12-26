// SPDX-License-Identifier: AGPL-3.0-only

package mcprelay

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ends is what a shim keeps of a dropped line: the two ends of it.
func ends(line string) Frame {
	_, _, e, err := ReadLineEnds(bufio.NewReader(strings.NewReader(line+"\n")), 16)
	if err != nil {
		panic(err)
	}
	return Frame{Oversize: "s", Size: MaxLine + 1, Head: e.Head, Tail: e.Tail}
}

func gapBinary(t *testing.T, sk *sink) string {
	t.Helper()
	gs := oversizeGaps(t, sk)
	if len(gs) != 1 || gs[0].Why != record.GapMCPResponseOversize {
		t.Fatalf("gap lines %+v, want the one line of the dropped answer", gs)
	}
	return gs[0].Binary
}

// The client's waiting call is answered with an error that says the answer was too large and the limit, wherever the
// server wrote the id: first, as most write it, or last, as the TypeScript SDK does.
func TestADroppedAnswerIsAnsweredForTheWaitingCall(t *testing.T) {
	big := strings.Repeat("x", 2*headBytes)
	for name, line := range map[string]string{
		"id first":            `{"jsonrpc":"2.0","id":3,"result":{"content":"` + big + `"}}`,
		"id last":             `{"result":{"content":"` + big + `"},"jsonrpc":"2.0","id":3}`,
		"id last, spaced":     `{"result":{"content":"` + big + `"}, "jsonrpc":"2.0", "id": 3 }`,
		"an error, id first":  `{"jsonrpc":"2.0","id":3,"error":{"code":1,"message":"` + big + `"}}`,
		"a float spelling":    `{"jsonrpc":"2.0","id":3.0,"result":{"content":"` + big + `"}}`,
		"both ends say three": `{"id":3,"result":{"content":"` + big + `"},"id":3}`,
	} {
		t.Run(name, func(t *testing.T) {
			s, sk, _ := start(t, nil, filesServer())
			sh, _ := dial(t, s, "files", filesCmd)
			sh.client(toolCall(3, "read_file"))
			_ = sh.read()
			// The record's line is written before the client is answered (a run that ends on the answer has it): while
			// the line is held, no answer comes.
			release := sk.hold(t)
			sh.send(ends(line))
			_ = sh.c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if f, err := sh.fr.Read(); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("answered before the record's line was written: %+v %v", f, err)
			}
			release()
			f := sh.read()
			var got struct {
				ID    json.Number `json:"id"`
				Error struct {
					Code    int    `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(f.ToClient, &got); err != nil {
				t.Fatalf("the client's answer %s: %v", f.ToClient, err)
			}
			if n, _ := got.ID.Float64(); n != 3 || got.Error.Code != -32603 || !strings.Contains(got.Error.Message, "too large") ||
				!strings.Contains(got.Error.Message, strconv.Itoa(MaxLine)+" bytes") {
				t.Fatalf("the client's answer %s", f.ToClient)
			}
			if b := gapBinary(t, sk); strings.HasSuffix(b, record.OversizeUnanswered) {
				t.Fatalf("the gap line %q says no call was answered", b)
			}
			// The id is free again.
			sh.client(toolCall(3, "read_file"))
			if f := sh.read(); string(f.ToServer) != toolCall(3, "read_file") {
				t.Fatalf("the id was not freed: %+v", f)
			}
		})
	}
}

// Where no id of a waiting request can be read for certain from the ends, nothing is invented: no one is answered and
// the record's line says so.
func TestADroppedAnswerWithNoReadableIDAnswersNothing(t *testing.T) {
	big := strings.Repeat("x", 2*headBytes)
	for name, frame := range map[string]Frame{
		"no id":                      ends(`{"jsonrpc":"2.0","result":{"content":"` + big + `"}}`),
		"id in the middle":           ends(`{"result":{"content":"` + big + `"},"id":3,"pad":"` + big + `"}`),
		"a nested id at the end":     ends(`{"result":{"content":"` + big + `","meta":{"id":3}}}`),
		"the id as text in a string": ends(`{"result":{"content":"` + big + `,\"id\":3}"}}`),
		"an id nobody waits for":     ends(`{"jsonrpc":"2.0","id":4,"result":{"content":"` + big + `"}}`),
		"the server's own request":   ends(`{"jsonrpc":"2.0","id":3,"method":"sampling/createMessage","params":{"p":"` + big + `"}}`),
		"its request, method first":  ends(`{"method":"sampling/createMessage","params":{"p":"` + big + `"},"jsonrpc":"2.0","id":3}`),
		"no result seen":             ends(`{"jsonrpc":"2.0","id":3,"params":{"p":"` + big + `"}}`),
		"two ids that differ":        ends(`{"jsonrpc":"2.0","id":4,"result":{"content":"` + big + `"},"id":3}`),
		"a batch":                    ends(`[{"jsonrpc":"2.0","id":3,"result":{"content":"` + big + `"}}]`),
		"an id that is an object":    ends(`{"id":{"a":3},"result":{"content":"` + big + `"}}`),
		"a shim that kept no ends":   {Oversize: "s", Size: MaxLine + 1},
	} {
		t.Run(name, func(t *testing.T) {
			s, sk, _ := start(t, nil, filesServer())
			sh, _ := dial(t, s, "files", filesCmd)
			sh.client(toolCall(3, "read_file"))
			_ = sh.read()
			sh.send(frame)
			sh.client(toolCall(5, "read_file"))
			if f := sh.read(); string(f.ToServer) != toolCall(5, "read_file") {
				t.Fatalf("something was answered: %+v (%s)", f, f.ToClient)
			}
			if b := gapBinary(t, sk); !strings.HasSuffix(b, record.OversizeUnanswered) {
				t.Fatalf("the gap line %q does not say no call was answered", b)
			}
		})
	}
}

// The ends of a dropped line are bounded whatever its length, and a line that fits is returned whole with none.
func TestReadLineEndsKeepsBoundedEnds(t *testing.T) {
	const limit = 16
	line := "HEAD" + strings.Repeat("m", 1<<20) + "TAIL"
	br := bufio.NewReaderSize(strings.NewReader(line+"\r\nshort\n"+line), 64)
	for i := range 2 {
		got, size, e, err := ReadLineEnds(br, limit)
		if err != nil || got != nil || size < int64(len(line)) {
			t.Fatalf("read %d: line %q size %d err %v", i, got, size, err)
		}
		if len(e.Head) != headBytes || !bytes.HasPrefix(e.Head, []byte("HEAD")) || len(e.Tail) > tailBytes || !bytes.HasSuffix(e.Tail, []byte("TAIL")) {
			t.Fatalf("read %d: head %d bytes, tail %d bytes %q", i, len(e.Head), len(e.Tail), e.Tail[max(0, len(e.Tail)-8):])
		}
		if i == 0 {
			got, size, e, err = ReadLineEnds(br, limit)
			if string(got) != "short" || size != 0 || e.Head != nil || e.Tail != nil || err != nil {
				t.Fatalf("a line that fits: %q size %d ends %+v err %v", got, size, e, err)
			}
		}
	}
}
