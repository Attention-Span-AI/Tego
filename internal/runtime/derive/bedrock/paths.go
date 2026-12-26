// SPDX-License-Identifier: AGPL-3.0-only

package bedrock

import (
	"net/http"
	"strings"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
)

// pathKind is what a request's path says its response carries.
type pathKind int

const (
	// pathOther is a path this parser does not read usage from: an unparsed decision, spend unknown (fail closed).
	pathOther pathKind = iota
	// pathConverse is POST /model/{modelId}/converse.
	pathConverse
	// pathStream is POST /model/{modelId}/converse-stream.
	pathStream
)

// classify names what a request reaches and the model its path names. The path is normalized first (the id of an
// inference profile or an ARN may be sent with its slash encoded). Nothing is on a silent list: Bedrock's runtime
// endpoint has no health or listing path this parser knows.
func classify(method, target string) (pathKind, string) {
	_, target, ok := derive.SplitTarget(target)
	if !ok || !strings.EqualFold(method, http.MethodPost) {
		return pathOther, ""
	}
	p := derive.NormalizePath(target)
	if derive.AmbiguousPath(p) || !strings.HasPrefix(p, "/model/") {
		return pathOther, ""
	}
	rest := strings.TrimPrefix(p, "/model/")
	switch {
	case strings.HasSuffix(rest, "/converse-stream"):
		return modelOf(strings.TrimSuffix(rest, "/converse-stream"), pathStream)
	case strings.HasSuffix(rest, "/converse"):
		return modelOf(strings.TrimSuffix(rest, "/converse"), pathConverse)
	}
	return pathOther, ""
}

func modelOf(id string, kind pathKind) (pathKind, string) {
	if id == "" {
		return pathOther, ""
	}
	return kind, id
}
