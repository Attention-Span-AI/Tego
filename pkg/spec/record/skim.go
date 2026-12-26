// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"bytes"
	"encoding/json"
	"time"
)

// Skim is what SkimLine reads of a line it does not decode: the common fields a fold that decodes only some kinds
// still keeps from every line.
type Skim struct {
	Kind      Kind
	TS        time.Time
	MonoNS    uint64
	Seq       uint64
	Run       string
	Agent     string
	PID       int
	Rule      string
	Verdict   Verdict
	Authority Authority
	Reason    Reason
	// Step is the line's attribution step, 0 for a line with no attribution.
	Step int
	// DecisionStep and DecisionTool are a decision line's payload step and whether it names a tool (tool or
	// tool_use_id not empty), as DecisionPayload would decode them; 0 and false for every other kind.
	DecisionStep int
	DecisionTool bool
}

// FoldEvent returns the fields a skim carries as an Event without a payload. A fold uses it only for a kind whose
// payload it does not read.
func (s Skim) FoldEvent() *Event {
	e := &Event{Kind: s.Kind, TS: s.TS, MonoNS: s.MonoNS, Seq: s.Seq, Run: s.Run, Agent: s.Agent,
		PID: s.PID, Rule: s.Rule, Verdict: s.Verdict, Authority: s.Authority, Reason: s.Reason}
	if s.Step != 0 {
		e.Attr = &Attribution{Step: s.Step}
	}
	return e
}

// skimKeys are the thirteen keys every line opens with, in the order a writer emits them (R1).
var skimKeys = [...]string{"v", "seq", "id", "prev", "ts", "mono_ns", "run", "agent", "pid", "tid", "cgroup", "kind", "source"}

// The optional common keys in the order a writer emits them after source (R1): the rank of each.
const (
	rankRule = iota + 1
	rankVerdict
	rankAuthority
	rankReason
	rankAttribution
)

// SkimLine reads the common fields of line without decoding it, for a fold that needs the whole payload of
// only some kinds, and of a decision line the two facts a fold takes from it. It reports ok only when Decode(line)
// would succeed and give the same common fields carried by Skim, and a decision line's payload
// decode the same step and tool; for every other line it reports false and the caller decodes the line, which gives
// the same result or error it always did. A line is refused when:
//   - decode(kind) says the kind's payload is wanted, or it is a run_start (Decode checks its baseline);
//   - it is not in the form a writer emits: the first thirteen keys in order, the optional common keys in order,
//     then payload keys in strictly ascending order, no whitespace between tokens, and every key plain ASCII
//     (so a duplicate key, which Decode refuses, cannot hide in an escape or a reordering);
//   - json.Valid refuses it, or a common field does not parse as Decode parses it;
//   - it is a decision whose payload is not plain: a key spelled as a DecisionPayload field in other letters, a
//     field of another type or a null.
//
// So a line another writer spelled differently, an older build's, a torn or a malformed one costs the full decode
// and is never dropped.
func SkimLine(line []byte, decode func(Kind) bool) (Skim, bool) {
	line = bytes.TrimSuffix(line, []byte{'\n'})
	if len(line) < len(canonicalPrefix) || !bytes.HasPrefix(line, []byte(canonicalPrefix)) || line[len(line)-1] != '}' {
		return Skim{}, false
	}
	var sk Skim
	i, last := 1, false
	for n, want := range skimKeys {
		key, val, next, end := skimField(line, i)
		if next < 0 || string(key) != want || end && n < len(skimKeys)-1 {
			return Skim{}, false
		}
		i, last = next, end
		switch want {
		case "v":
			if string(val) != "1" {
				return Skim{}, false
			}
		case "seq", "cgroup":
			n, err := parseUint(val)
			if err != nil {
				return Skim{}, false
			}
			if want == "seq" {
				sk.Seq = n
			}
		case "mono_ns":
			v, err := parseUint(val)
			if err != nil {
				return Skim{}, false
			}
			sk.MonoNS = v
		case "pid", "tid":
			n, err := parseInt(val)
			if err != nil {
				return Skim{}, false
			}
			if want == "pid" {
				sk.PID = n
			}
		case "ts":
			ts, err := parseTime(compactValue(val))
			if err != nil {
				return Skim{}, false
			}
			sk.TS = ts
		case "kind":
			kind, ok := skimKind(val)
			if !ok {
				return Skim{}, false
			}
			sk.Kind = kind
			if sk.Kind == KindRunStart || decode(sk.Kind) {
				return Skim{}, false
			}
		default: // id, prev, run, agent, source: strings
			if !isStringToken(val) {
				return Skim{}, false
			}
			if want == "run" || want == "agent" {
				v, err := unquote(compactValue(val))
				if err != nil {
					return Skim{}, false
				}
				if want == "run" {
					sk.Run = v
				} else {
					sk.Agent = v
				}
			}
		}
	}
	if !json.Valid(line) {
		return Skim{}, false
	}
	rank, inPayload := 0, false
	var prevKey []byte
	for !last {
		key, val, next, end := skimField(line, i)
		if next < 0 {
			return Skim{}, false
		}
		i, last = next, end
		if r := optionalRank(key); r > 0 {
			if inPayload || r <= rank {
				return Skim{}, false
			}
			rank = r
			if r < rankAttribution {
				if !isStringToken(val) {
					return Skim{}, false
				}
				v, err := unquote(compactValue(val))
				if err != nil {
					return Skim{}, false
				}
				switch r {
				case rankRule:
					sk.Rule = v
				case rankVerdict:
					sk.Verdict = Verdict(v)
				case rankAuthority:
					sk.Authority = Authority(v)
				case rankReason:
					sk.Reason = Reason(v)
				}
				continue
			}
			step, ok := plainAttributionStep(val)
			if !ok {
				var a *Attribution
				if err := json.Unmarshal(compactValue(val), &a); err != nil {
					return Skim{}, false
				}
				if a != nil {
					step = a.Step
				}
			}
			sk.Step = step
			continue
		}
		if IsCommonField(string(key)) || inPayload && bytes.Compare(key, prevKey) <= 0 {
			return Skim{}, false
		}
		inPayload, prevKey = true, key
		if sk.Kind == KindDecision && !decisionField(&sk, key, val) {
			return Skim{}, false
		}
	}
	return sk, true
}

// optionalRank is the position of key among the optional common keys, 0 for any other key.
func optionalRank(key []byte) int {
	switch string(key) {
	case "rule":
		return rankRule
	case "verdict":
		return rankVerdict
	case "authority":
		return rankAuthority
	case "reason":
		return rankReason
	case "attribution":
		return rankAttribution
	}
	return 0
}

// isStringToken reports whether tok is one JSON string token, which is all unquote needs to give a string.
func isStringToken(tok []byte) bool {
	return len(tok) >= 2 && tok[0] == '"' && tok[len(tok)-1] == '"'
}

// skimField reads the field that starts at line[i] when it is spelled as a writer spells it: a plain ASCII key, a
// colon, a value, then a comma or the object's closing brace with no whitespace anywhere. next is the index of the
// following field (or len(line) after the last), -1 when the field is spelled otherwise; end reports that the
// brace closed the object.
func skimField(line []byte, i int) (key, val []byte, next int, end bool) {
	if i >= len(line) || line[i] != '"' {
		return nil, nil, -1, false
	}
	j := i + 1
	for j < len(line) && line[j] != '"' {
		if c := line[j]; c < 0x20 || c > 0x7e || c == '\\' {
			return nil, nil, -1, false
		}
		j++
	}
	if j+1 >= len(line) || line[j+1] != ':' {
		return nil, nil, -1, false
	}
	start := j + 2
	stop := scanValue(line, start)
	if stop <= start || stop >= len(line) {
		return nil, nil, -1, false
	}
	switch line[stop] {
	case ',':
		return line[i+1 : j], line[start:stop], stop + 1, false
	case '}':
		if stop != len(line)-1 {
			return nil, nil, -1, false
		}
		return line[i+1 : j], line[start:stop], len(line), true
	}
	return nil, nil, -1, false
}

// skimKind reads the kind token. The kinds a writer emits are returned as their constants, so the common case
// allocates nothing; any other spelling is unquoted as decodeCommon unquotes it.
func skimKind(tok []byte) (Kind, bool) {
	switch string(tok) {
	case `"fs"`:
		return KindFS, true
	case `"exec"`:
		return KindExec, true
	case `"net"`:
		return KindNet, true
	case `"mcp"`:
		return KindMCP, true
	case `"ssl_request"`:
		return KindSSLRequest, true
	case `"ssl_response"`:
		return KindSSLResponse, true
	case `"decision"`:
		return KindDecision, true
	case `"gap"`:
		return KindGap, true
	case `"run_start"`:
		return KindRunStart, true
	case `"run_end"`:
		return KindRunEnd, true
	case `"ask"`:
		return KindAsk, true
	case `"answer"`:
		return KindAnswer, true
	case `"refused"`:
		return KindRefused, true
	case `"limit"`:
		return KindLimit, true
	}
	s, err := unquote(compactValue(tok))
	return Kind(s), err == nil
}

// plainAttributionStep reads the step of an attribution spelled as a writer spells it (thread, step, tool_use_id,
// confidence and method in that order, plain strings, an unsigned step). ok is false for any other spelling,
// which json.Unmarshal then reads.
func plainAttributionStep(val []byte) (step int, ok bool) {
	if len(val) < 2 || val[0] != '{' || val[len(val)-1] != '}' {
		return 0, false
	}
	i, rank := 1, 0
	for i < len(val)-1 {
		if val[i] != '"' {
			return 0, false
		}
		j := bytes.IndexByte(val[i+1:], '"')
		if j < 0 || val[i+1+j+1] != ':' {
			return 0, false
		}
		key := val[i+1 : i+1+j]
		v := i + j + 3
		var end int
		var r int
		switch string(key) {
		case "thread":
			r = 1
		case "step":
			r = 2
		case "tool_use_id":
			r = 3
		case "confidence":
			r = 4
		case "method":
			r = 5
		default:
			return 0, false
		}
		if r <= rank {
			return 0, false
		}
		rank = r
		if r == 2 {
			end = v
			for end < len(val) && val[end] >= '0' && val[end] <= '9' {
				end++
			}
			if end == v || end-v > 18 {
				return 0, false
			}
			n, err := parseInt(val[v:end])
			if err != nil {
				return 0, false
			}
			step = n
		} else {
			if v >= len(val) || val[v] != '"' {
				return 0, false
			}
			k := bytes.IndexAny(val[v+1:], "\"\\")
			if k < 0 || val[v+1+k] != '"' {
				return 0, false
			}
			end = v + 1 + k + 1
		}
		switch {
		case end == len(val)-1:
			i = end
		case val[end] == ',':
			i = end + 1
		default:
			return 0, false
		}
	}
	return step, rank > 0
}

// decisionField reads one payload field of a decision line into sk as DecisionPayload would decode it. It
// reports false for any field it does not read as plain: another type, a null, or a key that encoding/json would
// match to a DecisionPayload field though it is spelled in other letters.
func decisionField(sk *Skim, key, val []byte) bool {
	switch string(key) {
	case "step":
		if len(val) == 0 || len(val) > 18 {
			return false
		}
		for _, c := range val {
			if c < '0' || c > '9' {
				return false
			}
		}
		n, err := parseInt(val)
		sk.DecisionStep = n
		return err == nil
	case "tool", "tool_use_id":
		if !isStringToken(val) {
			return false
		}
		if len(val) > 2 {
			sk.DecisionTool = true
		}
		return true
	case "name", "input_hash", "why":
		return isStringToken(val)
	case "text", "unparsed":
		return string(val) == "true" || string(val) == "false"
	}
	for _, f := range [...]string{"step", "tool_use_id", "tool", "name", "input_hash", "text", "unparsed", "why"} {
		if bytes.EqualFold(key, []byte(f)) {
			return false
		}
	}
	return true
}
