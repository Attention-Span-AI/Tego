// SPDX-License-Identifier: AGPL-3.0-only

package httppolicy

import (
	"net/url"
	"path"
	"strings"
	"testing"
)

// FuzzMatch compiles one allow rule from arbitrary text and matches an arbitrary method and escaped path against
// it. Compile and Match must give an answer for every input. A request that is allowed has a method that is a
// token, a path that Compile's own canonical form accepts, and, once decoded, no dot segment or doubled separator
// that would let it climb out of the prefix the rule names; and it lies under that prefix.
func FuzzMatch(f *testing.F) {
	f.Add("/v1/messages", "POST", "/v1/messages")
	f.Add("/v1/messages", "POST", "/v1/messages/count_tokens")
	f.Add("/v1/messages", "POST", "/v1/messages/../admin")
	f.Add("/v1/messages", "POST", "/v1/messages/..%2fadmin")
	f.Add("/v1/messages", "POST", "/v1/messages/..;/admin")
	f.Add("/v1/messages", "POST", "/v1/%252fmessages")
	f.Add("/", "GET", "//")
	f.Add("/status/", "PATCH", "/status/health")
	f.Add("/a%2", "G ET", "/a%")
	f.Fuzz(func(t *testing.T, allow, method, escapedPath string) {
		p, err := Compile([]Rule{{Host: "api.example.com", Port: 443, Allow: []string{allow}}})
		if err != nil {
			return
		}
		rule, allowed, err := p.Match("api.example.com:443", method, escapedPath)
		if !allowed {
			return
		}
		if err != nil || rule == "invalid-action" || rule == "unmatched" {
			t.Fatalf("allowed with rule %q and error %v", rule, err)
		}
		if !ValidMethod(method) || method == "CONNECT" || method == "PRI" {
			t.Fatalf("allowed method %q", method)
		}
		decoded, err := CanonicalPath(escapedPath)
		if err != nil {
			t.Fatalf("allowed path %q that is not canonical: %v", escapedPath, err)
		}
		want, err := CanonicalPath(allow)
		if err != nil {
			t.Fatalf("compiled an allow entry %q that is not canonical: %v", allow, err)
		}
		want = strings.TrimSuffix(want, "/")
		if want != "" && decoded != want && !strings.HasPrefix(decoded, want+"/") {
			t.Fatalf("path %q decoded to %q, which is outside the allowed prefix %q", escapedPath, decoded, want)
		}
		if strings.Contains(decoded, "//") || (decoded != "/" && path.Clean(decoded) != strings.TrimSuffix(decoded, "/")) {
			t.Fatalf("path %q decoded to %q, which another reading resolves elsewhere", escapedPath, decoded)
		}
		if again, err := url.PathUnescape(escapedPath); err != nil || again != decoded {
			t.Fatalf("path %q: decoded %q here and %q (%v) by net/url", escapedPath, decoded, again, err)
		}
	})
}
