// SPDX-License-Identifier: AGPL-3.0-only

package derive

import (
	"fmt"
	"net/url"
	pathpkg "path"
	"strings"
)

// CutOffError is an answer a closed connection or a capture cap cut short: a schema error whose note says so (an
// UnmeteredNoter), so a person is told the answer was cut and is not told to ask the API for usage.
type CutOffError struct {
	Provider string
	Route    string
}

func (e CutOffError) Error() string {
	return e.Provider + ": " + e.Route + " answer was cut short before its end"
}

// Is makes the error a schema error for the Dispatcher's mapping.
func (CutOffError) Is(target error) bool { return target == ErrSchema }

// UnmeteredNote is NoteAnswerCutOff.
func (CutOffError) UnmeteredNote() string { return NoteAnswerCutOff }

// Preflight is the check every usage reader makes before it reads a body: both halves exist, the body was decoded, it is
// not a prefix of the answer (a body a capture cap or an early close cut short, in which a usage found may be an
// earlier count) and it is no longer than maxBody. The error wraps ErrSchema or ErrEncoding, or is a CutOffError, so a
// Dispatcher turns it into one unparsed decision.
func Preflight(provider string, req, resp *Message, maxBody int) error {
	if req == nil || resp == nil {
		return fmt.Errorf("%w: %s: parse needs both halves of the exchange", ErrSchema, provider)
	}
	switch {
	case resp.ContentEncoding != "" && !resp.Decoded:
		return fmt.Errorf("%w: %s: response body is %s and was not decoded", ErrEncoding, provider, resp.ContentEncoding)
	case resp.Truncated:
		return CutOffError{Provider: provider, Route: Route(req.Method, req.Path)}
	case len(resp.Body) > maxBody:
		return fmt.Errorf("%w: %s: response body is %d bytes, past the %d this parser reads", ErrSchema, provider, len(resp.Body), maxBody)
	}
	return nil
}

// NormalizePath is a request target as the upstream reads it: no query or fragment, percent-encoding undone, repeated
// slashes collapsed, dot segments resolved and no trailing slash. A parser classifies this form, so an encoded or
// dotted spelling of an endpoint reaches the answer the upstream gives, and a spelling a server may resolve
// differently is not read (AmbiguousPath).
func NormalizePath(path string) string {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if u, err := url.PathUnescape(path); err == nil {
		path = u
	}
	for strings.Contains(path, "//") {
		path = strings.ReplaceAll(path, "//", "/")
	}
	if path != "" {
		path = pathpkg.Clean("/" + path)
	}
	return strings.TrimSuffix(path, "/")
}

// AmbiguousPath reports that a normalized path holds a backslash, a ; (a path parameter), a % left after the one
// decode, or a control, space or non-ASCII byte: bytes a server may drop, rewrite or read as a separator.
func AmbiguousPath(p string) bool {
	for i := 0; i < len(p); i++ {
		if c := p[i]; c == '\\' || c == ';' || c == '%' || c <= ' ' || c >= 0x7f {
			return true
		}
	}
	return false
}
