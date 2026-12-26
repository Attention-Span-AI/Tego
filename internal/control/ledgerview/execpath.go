// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"bytes"
	"encoding/json"
	"strconv"
)

// execPathKey is the run_start member that holds the PATH the contract's names were resolved on (record revision 43, ADR
// 0174 D15). A PATH names other projects and tools of the person (~/work/<client>/bin), which no view prints.
const execPathKey = "exec_path"

// withoutExecPath is raw, a run_start line, with its exec_path member replaced by exec_path_shown: the number of
// directories the line holds and the words that none is shown. It serves the line page's fields, its summary; the stored line
// (Raw, Pretty) is never passed through it. Any other line, and a run_start with no exec_path, comes back
// as it was; so does a line that is no JSON object.
func withoutExecPath(raw []byte) []byte {
	if !bytes.Contains(raw, []byte(`"`+execPathKey+`"`)) {
		return raw
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return raw
	}
	for dec.More() {
		keyStart := dec.InputOffset()
		t, err := dec.Token()
		if err != nil {
			return raw
		}
		k, _ := t.(string)
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return raw
		}
		if k != execPathKey {
			continue
		}
		var dirs []string
		_ = json.Unmarshal(v, &dirs)
		shown, _ := json.Marshal(strconv.Itoa(len(dirs)) + " directories, not shown: a PATH names other projects and tools")
		// keyStart is the offset after the previous value: it holds the comma that led to this member, which stays.
		member := bytes.IndexByte(raw[keyStart:], '"')
		start, end := int(keyStart)+member, int(dec.InputOffset())
		out := append([]byte(nil), raw[:start]...)
		out = append(out, `"exec_path_shown":`...)
		out = append(out, shown...)
		return append(out, raw[end:]...)
	}
	return raw
}
