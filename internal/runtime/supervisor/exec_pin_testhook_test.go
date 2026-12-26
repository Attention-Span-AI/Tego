// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks && (amd64 || arm64)

package supervisor

import "testing"

// TestDenyWritePlaneOnlyVariableIsTheScenesName: the seam reads the variable the runtime package's plane-alone scene
// sets (TestRootDenyWritePlacesPlaneAlone), which cannot import it, and it is off unless the variable says 1.
func TestDenyWritePlaneOnlyVariableIsTheScenesName(t *testing.T) {
	if want := "TEGO_TEST_DENYWRITE_PLANE_ONLY"; EnvTestDenyWritePlaneOnly != want {
		t.Fatalf("the seam reads %q; the scene sets %q", EnvTestDenyWritePlaneOnly, want)
	}
	if denyWritePlaneOnlyTestHook {
		t.Fatal("the seam is on with no variable set")
	}
}
