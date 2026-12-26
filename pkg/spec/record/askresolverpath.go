// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxAskID bounds the ask_id of a consequence line: the broker's ids are 34 bytes.
const MaxAskID = 128

// validateAskID checks the ask_id of an fs, net, exec, mcp, refused or ssl_request line (MinorAskResolverPath): a ledger below the
// revision is refused [below-minor], and the id must be one plain string, since a reader joins the line to its ask by it.
func validateAskID(k Kind, minor int, raw map[string][]byte) error {
	b, ok := raw["ask_id"]
	if !ok {
		return nil
	}
	f := string(k) + ".ask_id"
	if err := belowMinor(f, true, minor, MinorAskResolverPath); err != nil {
		return err
	}
	var id string
	if err := decodeField(f, b, &id); err != nil {
		return err
	}
	if id == "" || len(id) > MaxAskID || !utf8.ValidString(id) || strings.ContainsFunc(id, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) {
		return fieldErr("ask-id", f, "not a plain id of 1 to %d bytes", MaxAskID)
	}
	return nil
}

// validateBound checks a net line's bound (MinorAskResolverPath, ADR 0206): refused below the revision, and nothing but the
// address of this computer and the port that a bind got, in the one form Go writes them.
func validateBound(minor int, fields []field, raw []byte) error {
	const f = "net.bound"
	if err := belowMinor(f, true, minor, MinorAskResolverPath); err != nil {
		return err
	}
	var at string
	if err := decodeField(f, raw, &at); err != nil {
		return err
	}
	var op string
	for _, fl := range fields {
		if fl.key == "op" {
			_ = jsonv2.Unmarshal(fl.val, &op)
		}
	}
	ap, err := netip.ParseAddrPort(at)
	if err != nil || ap.String() != at || ap.Addr().Is4In6() || !ap.Addr().IsLoopback() || ap.Port() == 0 || op != "bind" {
		return fieldErr("bound", f, "%q on a line of op %q: only a bind carries the address of this computer it got", at, op)
	}
	return nil
}

// validateAbsent checks an fs line's absent (MinorAskResolverPath): refused below the revision, and nothing but true, on an
// open whose line says no other end of it.
func validateAbsent(minor int, fields []field, raw []byte) error {
	const f = "fs.absent"
	if err := belowMinor(f, true, minor, MinorAskResolverPath); err != nil {
		return err
	}
	var absent bool
	if err := decodeField(f, raw, &absent); err != nil {
		return err
	}
	var op, end string
	for _, fl := range fields {
		switch fl.key {
		case "op":
			_ = jsonv2.Unmarshal(fl.val, &op)
		case "created", "errno", "syscall_ret":
			end = fl.key
		}
	}
	if !absent || op != FSOpen || end != "" {
		return fieldErr("absent", f, "%v on a line of op %q (%s): only true, on an open whose line has no created, errno or syscall_ret", absent, op, end)
	}
	return nil
}

// FreesName reports whether the fs operation op takes a name away, so that the file can be written anew under it: the
// operations whose ask may cover that create too (AskPayload.CoversCreate).
func FreesName(op string) bool { return op == FSUnlink || op == FSRename }

// validateCoversCreate checks an ask's covers_create (MinorAskResolverPath): refused below the revision, and nothing but
// true, on an operation that takes a name away.
func validateCoversCreate(minor int, fields []field, raw []byte) error {
	const f = "ask.covers_create"
	if err := belowMinor(f, true, minor, MinorAskResolverPath); err != nil {
		return err
	}
	var covers bool
	if err := decodeField(f, raw, &covers); err != nil {
		return err
	}
	var op string
	for _, fl := range fields {
		if fl.key == "op" {
			_ = jsonv2.Unmarshal(fl.val, &op)
		}
	}
	if !covers || !FreesName(op) {
		return fieldErr("covers-create", f, "%t on the ask of %q: only the ask of a removal or a move carries it, as true", covers, op)
	}
	return nil
}

// validateAskResolverPath checks run_start's resolvers and exec_path members: each refused below MinorAskResolverPath
// [below-minor], resolvers as canonical address:port, at most MaxResolvers, none twice; exec_path as at most MaxExecPath
// elements of at most MaxExecPathElement bytes of printable UTF-8 (an empty one is the current directory), with its source
// named, and absent exactly when exec_path_omitted says it was not written.
func (p *RunStartPayload) validateAskResolverPath() error {
	m := p.RecordMinor
	has := len(p.Resolvers) > 0 || len(p.ExecPath) > 0 || p.ExecPathFrom != "" || p.ExecPathOmitted
	if err := belowMinor("run_start.resolvers or exec_path", has, m, MinorAskResolverPath); err != nil {
		return err
	}
	if len(p.Resolvers) > MaxResolvers {
		return fieldErr("resolvers", "run_start.resolvers", "%d resolvers, more than %d", len(p.Resolvers), MaxResolvers)
	}
	seen := make(map[string]bool, len(p.Resolvers))
	for _, r := range p.Resolvers {
		ap, err := netip.ParseAddrPort(r)
		if err != nil || ap.String() != r || ap.Port() == 0 {
			return fieldErr("resolvers", "run_start.resolvers", "%q is not a canonical address:port", r)
		}
		if seen[r] {
			return fieldErr("resolvers", "run_start.resolvers", "%q is named twice", r)
		}
		seen[r] = true
	}
	const f = "run_start.exec_path"
	switch {
	case len(p.ExecPath) > MaxExecPath:
		return fieldErr("exec-path", f, "%d elements, more than %d", len(p.ExecPath), MaxExecPath)
	case p.ExecPathOmitted && len(p.ExecPath) > 0:
		return fieldErr("exec-path", f, "written although exec_path_omitted says it was not")
	case (len(p.ExecPath) > 0 || p.ExecPathOmitted) && p.ExecPathFrom != ExecPathInherited && p.ExecPathFrom != ExecPathEnvSet:
		return fieldErr("exec-path", "run_start.exec_path_from", "%q is neither %s nor %s", p.ExecPathFrom, ExecPathInherited, ExecPathEnvSet)
	case len(p.ExecPath) == 0 && !p.ExecPathOmitted && p.ExecPathFrom != "":
		return fieldErr("exec-path", "run_start.exec_path_from", "names a source for no path")
	}
	for _, d := range p.ExecPath {
		if len(d) > MaxExecPathElement || !utf8.ValidString(d) || strings.ContainsFunc(d, unicode.IsControl) {
			return fieldErr("exec-path", f, "an element is not printable text of at most %d bytes", MaxExecPathElement)
		}
	}
	return nil
}

// SetAskID adds ask_id to e's payload, the id of the ask whose outcome the line records (MinorAskResolverPath). It
// refuses a payload that is no JSON object or already names one, so a writer never makes two members of the key.
func (e *Event) SetAskID(id string) error {
	b := bytes.TrimSpace(e.Payload)
	if len(b) < 2 || b[0] != '{' || b[len(b)-1] != '}' {
		return fmt.Errorf("record: ask_id on a payload that is no JSON object: %w", ErrInvalidEvent)
	}
	var have map[string]json.RawMessage
	if err := json.Unmarshal(b, &have); err != nil {
		return fmt.Errorf("record: payload: %w", err)
	}
	if _, ok := have["ask_id"]; ok {
		return fmt.Errorf("record: the payload already names an ask_id: %w", ErrInvalidEvent)
	}
	q, err := json.Marshal(id)
	if err != nil {
		return err
	}
	out := make([]byte, 0, len(b)+len(q)+10)
	out = append(out, b[:len(b)-1]...)
	if len(have) > 0 {
		out = append(out, ',')
	}
	out = append(out, `"ask_id":`...)
	out = append(out, q...)
	out = append(out, '}')
	e.Payload = out
	return nil
}

// DropAskID removes ask_id from the payload of an fs, net, exec, mcp, refused or ssl_request line: a ledger of a revision below
// MinorAskResolverPath has no such field. Every other byte of the payload stays as it was (the member and the comma that joins
// it are cut out, nothing is re-encoded). A line without one is left as it is.
func (e *Event) DropAskID() error {
	switch e.Kind {
	case KindFS, KindNet, KindExec, KindMCP, KindRefused, KindSSLRequest:
	default:
		return nil
	}
	if !bytes.Contains(e.Payload, []byte(`"ask_id"`)) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(e.Payload))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return fmt.Errorf("record: payload is no JSON object: %w", ErrInvalidEvent)
	}
	prevEnd := int(dec.InputOffset()) // just after the "{" or the previous member's value
	first := true
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return fmt.Errorf("record: payload: %w", err)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return fmt.Errorf("record: payload: %w", err)
		}
		end := int(dec.InputOffset())
		if k, _ := t.(string); k != "ask_id" {
			prevEnd, first = end, false
			continue
		}
		out := append([]byte(nil), e.Payload[:prevEnd]...)
		rest := e.Payload[end:]
		if first && dec.More() {
			// the first member of several: the comma after it goes with it
			rest = bytes.TrimPrefix(bytes.TrimLeft(rest, " \t\r\n"), []byte(","))
		}
		// Otherwise the comma that joined it to the member before it was left out of out, and the one after it, if any, stays.
		out = append(out, rest...)
		e.Payload = out
		return nil
	}
	return nil
}

// validateCoreTools checks run_start's core_tools_protected_hardlinks (MinorAskResolverPath, ADR 0174 D17): refused below the
// revision [below-minor], and one of its named values.
func (p *RunStartPayload) validateCoreTools() error {
	h := p.CoreToolsProtectedHardlinks
	if err := belowMinor("run_start.core_tools_protected_hardlinks", h != "", p.RecordMinor, MinorAskResolverPath); err != nil {
		return err
	}
	if h != "" && h != CoreToolsHardlinks0 && h != CoreToolsHardlinks1 && h != CoreToolsUnreadable {
		return fieldErr("core-tools", "run_start.core_tools_protected_hardlinks", "%q is not %q, %q or %q", h, CoreToolsHardlinks0, CoreToolsHardlinks1, CoreToolsUnreadable)
	}
	return nil
}

// validateAskResolverPathKeys is the check by presence, which the typed payload cannot make (a zero value is no absence): a
// ledger below MinorAskResolverPath refuses each of the members resolvers, exec_path, exec_path_from, exec_path_omitted,
// exec_bound, exec_bound_omitted, exec_bound_elsewhere, exec_bound_elsewhere_omitted and core_tools_protected_hardlinks even
// when it is empty, false, 0 or "", and at 43 an empty list, an empty source, a false omitted and a zero count are refused as
// secrets and shares refuse a present empty list.
func validateAskResolverPathKeys(minor int, raw map[string][]byte, p *RunStartPayload) error {
	for _, k := range [...]string{"resolvers", "exec_path", "exec_path_from", "exec_path_omitted", "exec_bound", "exec_bound_omitted", "exec_bound_elsewhere", "exec_bound_elsewhere_omitted", "core_tools_protected_hardlinks"} {
		if _, ok := raw[k]; !ok {
			continue
		}
		code := "exec-path"
		switch k {
		case "resolvers":
			code = "resolvers"
		case "exec_bound", "exec_bound_omitted", "exec_bound_elsewhere", "exec_bound_elsewhere_omitted":
			code = "exec-bound"
		case "core_tools_protected_hardlinks":
			code = "core-tools"
		}
		if err := belowMinor("run_start."+k, true, minor, MinorAskResolverPath); err != nil {
			return err
		}
		empty := (k == "resolvers" && len(p.Resolvers) == 0) || (k == "exec_path" && len(p.ExecPath) == 0) ||
			(k == "exec_path_from" && p.ExecPathFrom == "") || (k == "exec_path_omitted" && !p.ExecPathOmitted) ||
			(k == "exec_bound" && len(p.ExecBound) == 0) || (k == "exec_bound_omitted" && p.ExecBoundOmitted == 0) ||
			(k == "exec_bound_elsewhere" && len(p.ExecBoundElsewhere) == 0) || (k == "exec_bound_elsewhere_omitted" && p.ExecBoundElsewhereOmitted == 0) ||
			(k == "core_tools_protected_hardlinks" && p.CoreToolsProtectedHardlinks == "")
		if empty {
			return fieldErr(code, "run_start."+k, "present but empty: a run with none writes no member")
		}
	}
	return nil
}
