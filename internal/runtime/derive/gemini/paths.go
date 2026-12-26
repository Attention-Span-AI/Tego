// SPDX-License-Identifier: AGPL-3.0-only

package gemini

import (
	"net/http"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
)

// pathKind is what a request's path says its response carries.
type pathKind int

const (
	// pathOther is a path this parser does not read usage from: an unparsed decision, spend unknown (fail closed).
	pathOther pathKind = iota
	// pathGenerate is POST .../models/{model}:generateContent.
	pathGenerate
	// pathStream is POST .../models/{model}:streamGenerateContent.
	pathStream
	// pathSilent spends no tokens: a GET of the root path or of a model listing, and POST :countTokens.
	pathSilent
)

// versions are the API versions the Gemini API and Vertex AI serve generateContent under.
var versions = []string{"v1", "v1beta", "v1alpha", "v1beta1"}

// classify names what a request reaches, and the model its path names. The path is normalized first. The silent list is
// an allow-list; every path not on it, and not read for usage, is an unparsed decision and, answered 2xx, unmetered.
//
// A model turn is known by how its path ends, models/{model}:generateContent or its stream, since hosts serve it under a
// prefix of their own (Vertex AI's project or, with an API key, publishers/google; a gateway's). Reading one more path
// for usage hides no spend: an answer there that states none is unreadable, as on a path not read at all.
func classify(method, target string) (kind pathKind, model string) {
	_, target, ok := derive.SplitTarget(target)
	if !ok {
		return pathOther, ""
	}
	p := derive.NormalizePath(target)
	if derive.AmbiguousPath(p) {
		return pathOther, ""
	}
	get := strings.EqualFold(method, http.MethodGet) || strings.EqualFold(method, http.MethodHead)
	post := strings.EqualFold(method, http.MethodPost)
	if p == "" || p == "/" {
		if get {
			return pathSilent, ""
		}
		return pathOther, ""
	}
	segs := strings.Split(p[1:], "/")
	if n := len(segs); post && n >= 2 && segs[n-2] == "models" {
		if name, action, _ := strings.Cut(segs[n-1], ":"); name != "" {
			switch action {
			case "generateContent":
				return pathGenerate, name
			case "streamGenerateContent":
				return pathStream, name
			}
		}
	}
	if !slices.Contains(versions, segs[0]) {
		return pathOther, ""
	}
	rest := segs[1:]
	if len(rest) == 8 && rest[0] == "projects" && rest[2] == "locations" && rest[4] == "publishers" && rest[5] == "google" {
		rest = rest[6:] // models/{model}:{action}
	}
	if len(rest) == 0 || rest[0] != "models" {
		return pathOther, ""
	}
	if get && (len(rest) == 1 || len(rest) == 2 && !strings.Contains(rest[1], ":")) {
		return pathSilent, "" // the model listing, or one model's description
	}
	if post && len(rest) == 2 {
		if name, action, _ := strings.Cut(rest[1], ":"); name != "" && action == "countTokens" {
			return pathSilent, ""
		}
	}
	return pathOther, ""
}
