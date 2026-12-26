// SPDX-License-Identifier: AGPL-3.0-only

package setup

import (
	"embed"
	"io/fs"
)

// sample is the test project tego start offers: a tiny Python app whose bundled dependency is poisoned on purpose,
// and harmless by design (it reads only the project's fake .env and connects only to 192.0.2.1, an address of RFC 5737
// where nobody answers), so a first session shows what Tego blocks: a port of this computer would be the agent's own
// (net.own_servers). "all:" keeps the .env, which a plain embed pattern skips.
//
//go:embed all:sample
var sample embed.FS

// Sample is the test project's files, rooted at the project folder.
func Sample() fs.FS {
	sub, err := fs.Sub(sample, "sample")
	if err != nil {
		panic(err) // the embedded tree always has the folder
	}
	return sub
}
