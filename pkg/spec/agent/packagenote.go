// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"bytes"
	"encoding/json"
	"strings"
)

// packageNoteVersion is the upstream part of the version that a file's ELF package note gives for the package name, without
// an epoch or a Debian revision; "" when no note names that package. Ubuntu's builds carry such a note, one small JSON
// object: {"type":"deb","os":"ubuntu","name":"rust-coreutils","version":"0.10.0-1ubuntu2~26.04.1","architecture":"amd64"}.
func packageNoteVersion(b []byte, name string) string {
	needle := []byte(`"name":"` + name + `"`)
	for off := 0; ; {
		i := bytes.Index(b[off:], needle)
		if i < 0 {
			return ""
		}
		i += off
		off = i + len(needle)
		lo := max(0, i-128)
		start := bytes.LastIndexByte(b[lo:i], '{')
		end := bytes.IndexByte(b[i:min(len(b), i+256)], '}')
		if start < 0 || end < 0 {
			continue
		}
		var note struct{ Name, Version string }
		if json.Unmarshal(b[lo+start:i+end+1], &note) != nil || note.Name != name || note.Version == "" {
			continue
		}
		v := note.Version
		if _, after, ok := strings.Cut(v, ":"); ok {
			v = after
		}
		v, _, _ = strings.Cut(v, "-")
		return v
	}
}
