// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// namesALeaf reports whether a payload holds one of ids, as a number or as a string, under a key that names a cgroup, and
// the key.
func namesALeaf(payload []byte, ids []uint64) (string, bool) {
	if len(payload) == 0 {
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", false
	}
	var walk func(key string, v any) (string, bool)
	walk = func(key string, v any) (string, bool) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if hit, ok := walk(k, val); ok {
					return hit, true
				}
			}
		case []any:
			for _, val := range x {
				if hit, ok := walk(key, val); ok {
					return hit, true
				}
			}
		case json.Number:
			if strings.Contains(key, "cgroup") && slices.ContainsFunc(ids, func(id uint64) bool { return x.String() == strconv.FormatUint(id, 10) }) {
				return key, true
			}
		case string:
			if strings.Contains(key, "cgroup") && slices.ContainsFunc(ids, func(id uint64) bool { return x == strconv.FormatUint(id, 10) }) {
				return key, true
			}
		}
		return "", false
	}
	return walk("", v)
}

// The scan finds a leaf's id under a key that names a cgroup, as a number or a string, at any depth, and nothing else.
func TestNamesALeaf(t *testing.T) {
	ids := []uint64{4242, 4243}
	for _, tc := range []struct {
		payload string
		want    string
	}{
		{`{"cgroup_id":4242}`, "cgroup_id"},
		{`{"a":{"b":[{"parent_cgroup":"4243"}]}}`, "parent_cgroup"},
		{`{"cgroup":99,"pid":4242,"path":"/sys/fs/cgroup/4242"}`, ""},
		{``, ""},
	} {
		got, ok := namesALeaf([]byte(tc.payload), ids)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("namesALeaf(%s) = %q, %v; want %q", tc.payload, got, ok, tc.want)
		}
	}
}
