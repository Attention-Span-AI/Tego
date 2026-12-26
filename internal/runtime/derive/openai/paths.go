// SPDX-License-Identifier: AGPL-3.0-only

package openai

import (
	"net/http"
	"net/url"
	pathpkg "path"
	"strings"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
)

// pathKind is what a request's path says its response carries.
type pathKind int

const (
	// pathOther is a path this parser does not read usage from: an unparsed decision, spend unknown (fail closed).
	pathOther pathKind = iota
	// pathChat is POST /v1/chat/completions.
	pathChat
	// pathResponses is POST /v1/responses.
	pathResponses
	// pathSilent spends no tokens: a GET or HEAD of the root path (a health check) and of a model listing.
	pathSilent
)

// classifyPath names what a request reaches. The path is normalized first, so an encoded or dotted spelling of an
// endpoint reaches the same answer the upstream does, and a spelling a server may resolve differently is not read.
// The silent list is an allow-list as the Anthropic parser's is: every path not on it, and not read for usage, is an
// unparsed decision and, answered 2xx, unmetered.
//
// An endpoint is known by how its path ends, since hosts serve these APIs under a prefix of their own (Groq's
// /openai/v1, OpenRouter's /api/v1, Z.ai's /api/coding/paas/v4, DeepSeek's none). Reading one more path for usage hides
// no spend: an answer there that states none is unreadable, as on a path not read at all.
func classifyPath(method, target string) pathKind {
	_, target, ok := derive.SplitTarget(target)
	if !ok {
		return pathOther
	}
	p := normalizePath(target)
	get := strings.EqualFold(method, http.MethodGet) || strings.EqualFold(method, http.MethodHead)
	post := strings.EqualFold(method, http.MethodPost)
	switch {
	case p == "" || p == "/":
		// The root path is a health check for a GET or HEAD only: a gateway or local server may serve inference at its
		// root, and a POST there that stated usage would count nothing and let the run go on.
		if get {
			return pathSilent
		}
		return pathOther
	case ambiguous(p):
		return pathOther
	case post && strings.HasSuffix(p, chatCompletionsEnd):
		return pathChat
	case post && strings.HasSuffix(p, responsesEnd):
		return pathResponses
	case get && (strings.HasPrefix(p, "/v1/models/") || modelListing(p)):
		return pathSilent
	}
	return pathOther
}

// The ends of the two endpoints' paths, whatever prefix a host serves them under.
const (
	chatCompletionsEnd = "/chat/completions"
	responsesEnd       = "/responses"
)

// modelListing reports that p ends in models, or in models and one more segment: a host's model listing, or one
// model's description (OpenRouter's /api/v1/models/user lists the models a key may use).
func modelListing(p string) bool {
	dir, last := pathpkg.Split(p)
	return last == "models" || strings.HasSuffix(dir, "/models/")
}

// classifyAzurePath is classifyPath for an Azure OpenAI resource: the v1 API's /openai/v1/chat/completions and
// /openai/v1/responses, and the deployment form /openai/deployments/{deployment}/chat/completions (the api-version query
// is dropped with every query). The same allow-list rule holds: any other path is not read.
func classifyAzurePath(method, target string) pathKind {
	_, target, ok := derive.SplitTarget(target)
	if !ok {
		return pathOther
	}
	p := normalizePath(target)
	if ambiguous(p) {
		return pathOther
	}
	get := strings.EqualFold(method, http.MethodGet) || strings.EqualFold(method, http.MethodHead)
	post := strings.EqualFold(method, http.MethodPost)
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	switch {
	case (p == "" || p == "/") && get:
		return pathSilent
	case post && p == "/openai/v1/chat/completions":
		return pathChat
	case post && p == "/openai/v1/responses":
		return pathResponses
	case post && len(segs) == 5 && segs[0] == "openai" && segs[1] == "deployments" && segs[2] != "" &&
		segs[3] == "chat" && segs[4] == "completions":
		return pathChat
	case get && (p == "/openai/models" || p == "/openai/v1/models" || strings.HasPrefix(p, "/openai/v1/models/")):
		return pathSilent
	}
	return pathOther
}

// ambiguous reports that a normalized path holds a backslash, a ; (a path parameter), a % left after the one decode,
// or a control, space or non-ASCII byte: bytes a server may drop, rewrite or read as a separator.
func ambiguous(p string) bool {
	for i := 0; i < len(p); i++ {
		if c := p[i]; c == '\\' || c == ';' || c == '%' || c <= ' ' || c >= 0x7f {
			return true
		}
	}
	return false
}

// normalizePath is a request target as the upstream reads it: no query or fragment, percent-encoding undone,
// repeated slashes collapsed, dot segments resolved and no trailing slash.
func normalizePath(path string) string {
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
