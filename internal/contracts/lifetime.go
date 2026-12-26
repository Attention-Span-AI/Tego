// SPDX-License-Identifier: AGPL-3.0-only

package contracts

import (
	"context"
	"errors"
	"os"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
)

// A worker lives no longer than its caller (ADR 0144, "A worker ends with its caller"). The request pipe says when the
// caller has gone: its writing end is the caller's alone, and it closes when the caller gives the check up, when its
// session ends, and, by the kernel, when the caller's process ends in any way. The parent's death says none of that: the
// parent is the launcher, which exits before the worker is asked anything.
//
// The end is not left to the operation. The operation runs beside the worker's main goroutine, which returns when the
// caller has gone, so an operation that never looks at its context does not keep the process. What must not be cut in
// the middle says so (KeepWorker).

// helperLifetime is a worker's lifetime: the context its operations get, and what decides that the process ends.
type helperLifetime struct {
	context.Context
	cancel context.CancelFunc
	input  *os.File

	mu sync.Mutex
	// gone: the caller has gone. operating: an operation is under way. kept: the holds KeepWorker gave out.
	gone, operating bool
	kept            int
	// abandoned is closed when the caller has gone and the operation under way is not to be waited for.
	abandoned chan struct{}
}

type helperLifetimeKey struct{}

// helperRequestContext starts the worker's lifetime on input, its request pipe. Watching only HUP/ERR
// preserves framing: no watcher reads or consumes request bytes. One watcher per
// worker cancels a recovered operation before it can submit a deferred change.
func helperRequestContext(input *os.File) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	lifetime := &helperLifetime{Context: ctx, cancel: cancel, input: input, abandoned: make(chan struct{})}
	ctx = context.WithValue(lifetime, helperLifetimeKey{}, lifetime)
	go func() {
		defer lifetime.leave()
		for lifetime.Context.Err() == nil {
			if lifetime.disconnected(100) {
				return
			}
		}
	}()
	return ctx, cancel
}

// lifetimeOf is the worker's lifetime ctx belongs to, nil outside a worker.
func lifetimeOf(ctx context.Context) *helperLifetime {
	l, _ := ctx.Value(helperLifetimeKey{}).(*helperLifetime)
	return l
}

func (l *helperLifetime) disconnected(timeout int) bool {
	for {
		disconnected := false
		err := sys.FileDo(l.input, func(fd int) error {
			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLHUP | unix.POLLERR}}
			_, err := unix.Poll(fds, timeout)
			disconnected = fds[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0
			return err
		})
		if errors.Is(err, unix.EINTR) {
			if l.Context.Err() != nil {
				return true
			}
			continue
		}
		return err != nil || disconnected
	}
}

func (l *helperLifetime) Err() error {
	// A resumed read can reach a pre-write check before the watcher is scheduled.
	// Check the pipe here too, without consuming any framed request bytes.
	if l.Context.Err() == nil && l.disconnected(0) {
		l.cancel()
	}
	return l.Context.Err()
}

// leave says the caller has gone: the operation under way is cancelled, and is not waited for unless it is kept.
func (l *helperLifetime) leave() {
	l.cancel()
	l.change(func() { l.gone = true })
}

// change makes one change of the state above and closes abandoned when it has come to that.
func (l *helperLifetime) change(to func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	to()
	if !l.gone || !l.operating || l.kept > 0 {
		return
	}
	select {
	case <-l.abandoned:
	default:
		close(l.abandoned)
	}
}

// begin says an operation starts. It is false when the caller has gone, and then nothing may start.
func (l *helperLifetime) begin() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.gone {
		return false
	}
	l.operating = true
	return true
}

// finish says the operation has returned. The worker then ends by itself: its next read finds the end of the pipe.
func (l *helperLifetime) finish() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.operating = false
}

// KeepWorker keeps the helper that runs ctx alive, although its caller goes, until the returned function is called. It
// is for a stretch that must not be cut in the middle: a change of a person's files with its journal line, or a child
// process that this one ends. It fails when the caller has gone already, so nothing such begins for a caller that will
// not hear of it. ctx is still cancelled when the caller goes, and what runs under KeepWorker must then come to its end
// by itself: every wait in it looks at ctx or has a bound of its own.
//
// Outside a helper nothing ends early, and the returned function does nothing.
func KeepWorker(ctx context.Context) (done func(), err error) {
	l := lifetimeOf(ctx)
	if l == nil {
		return func() {}, nil
	}
	if err := l.Err(); err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.gone {
		return nil, context.Canceled
	}
	l.kept++
	return sync.OnceFunc(func() { l.change(func() { l.kept-- }) }), nil
}
