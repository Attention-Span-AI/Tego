// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// relayLogLimit is the size the relay's log stays under.
const relayLogLimit = 1 << 20

// relayLog is the relay's own log, %LOCALAPPDATA%\Tego\relay.log. A relay stays open for days and Linux writes into
// this log, so the file is emptied when the next line would take it past the limit.
type relayLog struct {
	mu   sync.Mutex
	f    *os.File
	path string
	size int64
}

// newRelayLog appends to the file at path. A log that cannot be opened takes nothing.
func newRelayLog(path string) *relayLog {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return &relayLog{}
	}
	l := &relayLog{f: f, path: path}
	if fi, err := f.Stat(); err == nil {
		l.size = fi.Size()
	}
	return l
}

func (l *relayLog) printf(format string, args ...any) {
	line := fmt.Sprintf("%s pid %d: %s\n", time.Now().UTC().Format(time.RFC3339), os.Getpid(), fmt.Sprintf(format, args...))
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return
	}
	if l.size+int64(len(line)) > relayLogLimit {
		// By its path: the handle appends only, which on Windows does not allow it to cut the file.
		if os.Truncate(l.path, 0) != nil {
			return
		}
		l.size = 0
	}
	n, _ := io.WriteString(l.f, line)
	l.size += int64(n)
}

// Write takes the Linux end's standard error into the log, line by line as it comes.
func (l *relayLog) Write(p []byte) (int, error) {
	l.printf("linux: %s", oneLine(string(p)))
	return len(p), nil
}
