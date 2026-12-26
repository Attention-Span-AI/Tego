// SPDX-License-Identifier: AGPL-3.0-only

package draftcompile

import (
	"bytes"
	"path/filepath"
	"reflect"
	"testing"
	"unsafe"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// TestBindingHoldsEveryFieldOfTheTable: a change of any field of the compiled table, and of any field of the two
// structs the review view reaches into (the built-in refusals, the held reads), changes the binding or refuses it. No
// field is outside the binding, a field added later included; what the binding leaves out is rows of the session
// inventory, never a field (TestBindingLeavesOutTheSessionInventory).
func TestBindingHoldsEveryFieldOfTheTable(t *testing.T) {
	base := func() *agent.RuleTable {
		return &agent.RuleTable{Builtins: &agent.BuiltinRefusals{Runtime: []string{"/run/user/1000"}}}
	}
	want, err := compiledBinding("sources", nil, base())
	if err != nil {
		t.Fatal(err)
	}
	held := func(name string, rt *agent.RuleTable, field reflect.Value) {
		t.Helper()
		changeField(t, name, field)
		if got, err := compiledBinding("sources", nil, rt); err == nil && bytes.Equal(want, got) {
			t.Errorf("a changed %s leaves the binding as it was: the field is neither bound nor refused", name)
		}
	}
	for i, typ := 0, reflect.TypeFor[agent.RuleTable](); i < typ.NumField(); i++ {
		rt := base()
		held(typ.Field(i).Name, rt, reflect.ValueOf(rt).Elem().Field(i))
	}
	for i, typ := 0, reflect.TypeFor[agent.BuiltinRefusals](); i < typ.NumField(); i++ {
		rt := base()
		held("Builtins."+typ.Field(i).Name, rt, reflect.ValueOf(rt.Builtins).Elem().Field(i))
	}
	for i, typ := 0, reflect.TypeFor[agent.HeldReads](); i < typ.NumField(); i++ {
		rt := base()
		held("Reads."+typ.Field(i).Name, rt, reflect.ValueOf(&rt.Reads).Elem().Field(i))
	}
}

// changeField gives an addressable field another value than it has, an unexported field through its address. A kind it
// does not know fails the test, so a field of a new kind cannot go unchanged and pass.
func changeField(t *testing.T, name string, v reflect.Value) {
	t.Helper()
	if !v.CanSet() {
		v = reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem()
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		} else {
			v.Set(reflect.Zero(v.Type()))
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), v.Len()+1, v.Len()+1))
	case reflect.Map:
		if v.IsNil() {
			v.Set(reflect.MakeMap(v.Type()))
		} else {
			v.Set(reflect.Zero(v.Type()))
		}
	case reflect.String:
		v.SetString(v.String() + "changed")
	case reflect.Bool:
		v.SetBool(!v.Bool())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(v.Int() + 1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(v.Uint() + 1)
	case reflect.Array:
		changeField(t, name, v.Index(0))
	case reflect.Struct:
		if v.NumField() == 0 {
			t.Fatalf("%s: a struct with no field to change", name)
		}
		changeField(t, name, v.Field(0))
	default:
		t.Fatalf("%s: no change is written for a field of kind %s; write one, or the field is not held to the binding", name, v.Kind())
	}
}

// TestBindingLeavesOutTheSessionInventory: what the compile found in the invoking user's session folders (a pipe's
// built-in read refusal, the same row where a write entry lies over it, an ssh agent's socket found there and the pin
// of one) leaves the binding as it was, and only that: a row beside them that is not of that inventory changes it.
func TestBindingLeavesOutTheSessionInventory(t *testing.T) {
	const runtime = "/run/user/1000"
	const own = runtime + "/gnupg/S.gpg-agent.ssh"
	pin := func(p string) agent.BuiltinName {
		return agent.BuiltinName{Path: "builtin-peer:" + p, Parent: filepath.Dir(p), Name: filepath.Base(p)}
	}
	binding := func(change func(*agent.RuleTable)) []byte {
		t.Helper()
		rt := &agent.RuleTable{
			FS:       []agent.FSRule{{Path: "/p/out", Resolved: "/p/out", Kind: agent.FSWrite}},
			Builtins: &agent.BuiltinRefusals{Runtime: []string{runtime}, PeerSockets: []string{own, runtime + "/keyring/ssh"}, PeerNames: []agent.BuiltinName{pin(own)}},
		}
		change(rt)
		b, err := compiledBinding("sources", rt, rt)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pipe := func(p string) agent.FSRule {
		return agent.FSRule{Path: p, Resolved: p, Kind: agent.FSDenyRead, BuiltIn: true, BuiltinRule: agent.BuiltinHostIPC}
	}
	socket := func(rt *agent.RuleTable, p string) {
		rt.Builtins.PeerSockets = append(rt.Builtins.PeerSockets, p)
	}
	base := binding(func(*agent.RuleTable) {})
	other := runtime + "/gnupg/d.other/S.gpg-agent.ssh"
	nested := func(rule, p string) agent.NestedRead {
		return agent.NestedRead{Rule: rule, Path: p, Resolved: p, Write: runtime + "/app/", WriteResolved: runtime + "/app", BuiltIn: true}
	}
	session := binding(func(rt *agent.RuleTable) {
		rt.FS = append(rt.FS, pipe(runtime+"/a-pipe"), pipe(runtime+"/systemd/units"), pipe(runtime+"/app/a-pipe"))
		rt.Reads.Nested = append(rt.Reads.Nested, nested(agent.BuiltinHostIPC, runtime+"/app/a-pipe"))
		// Found: a socket of another GNUPGHOME, and the user's own beside the entry every table holds by its name.
		socket(rt, other)
		socket(rt, own)
		// A pin is in the table while its socket's folder exists: the keyring's was made, the gpg-agent's removed.
		rt.Builtins.PeerNames = []agent.BuiltinName{pin(runtime + "/keyring/ssh"), pin(other)}
	})
	if !bytes.Equal(base, session) {
		t.Error("the session's pipe, folder, sockets and pins changed the binding")
	}
	for _, tc := range []struct {
		name   string
		change func(*agent.RuleTable)
	}{
		{"a read refusal of the contract at a session place", func(rt *agent.RuleTable) {
			r := pipe(runtime + "/a-pipe")
			r.BuiltIn, r.BuiltinRule, r.Raw = false, "", "/run/user/1000/a-pipe"
			rt.FS = append(rt.FS, r)
		}},
		{"a built-in read refusal of another list", func(rt *agent.RuleTable) {
			r := pipe("/home/u/.ssh")
			r.BuiltinRule = ""
			rt.FS = append(rt.FS, r)
		}},
		{"a write refusal of the session folder", func(rt *agent.RuleTable) {
			r := pipe(runtime)
			r.Kind = agent.FSDenyWrite
			rt.DenyWrite = append(rt.DenyWrite, r)
		}},
		{"a read refusal of another built-in list beneath a write entry", func(rt *agent.RuleTable) {
			rt.Reads.Nested = append(rt.Reads.Nested, nested("fs.deny_read", "/p/out/.env"))
		}},
		{"a read refusal of the contract beneath a write entry, at a session place", func(rt *agent.RuleTable) {
			n := nested(agent.BuiltinHostIPC, runtime+"/app/a-pipe")
			n.BuiltIn = false
			rt.Reads.Nested = append(rt.Reads.Nested, n)
		}},
		{"a peer socket that is no ssh agent's", func(rt *agent.RuleTable) { socket(rt, runtime+"/docker.sock") }},
		{"an ssh agent's socket by its name, outside the session folders", func(rt *agent.RuleTable) { socket(rt, "/srv/gnupg/d.other/S.gpg-agent.ssh") }},
		{"another socket of a gpg-agent", func(rt *agent.RuleTable) { socket(rt, runtime+"/gnupg/d.other/S.gpg-agent") }},
		{"a named ssh agent's socket the table no longer holds by its name", func(rt *agent.RuleTable) {
			rt.Builtins.PeerSockets = []string{own}
		}},
		{"a pin of a container's socket in the session folder", func(rt *agent.RuleTable) {
			rt.Builtins.PeerNames = append(rt.Builtins.PeerNames, pin(runtime+"/podman/podman.sock"))
		}},
		{"a pin of an ssh agent's socket by its name, outside the session folders", func(rt *agent.RuleTable) {
			rt.Builtins.PeerNames = append(rt.Builtins.PeerNames, pin("/srv/keyring/ssh"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if bytes.Equal(base, binding(tc.change)) {
				t.Error("left out of the binding, and it is no row of the session inventory")
			}
		})
	}
}
