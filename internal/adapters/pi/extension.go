// SPDX-License-Identifier: AGPL-3.0-only

package pi

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

// extensionJS is the extension, with a %s for each value the run gives it, as JSON: the hook's argv, the base URLs of
// Pi's own providers, the models[] entries with their listeners and the path of the relay's client config. It is
// CommonJS with no import of Pi's packages, so Pi's loader evaluates it as it is on every Pi version that has
// extensions.
//
//go:embed extension.js
var extensionJS string

// extension is the extension file for a run whose hook is hookArgv, whose forwarder's listeners are routes and whose
// relay's client config is toolServers ("" for a run with no server behind the relay). Each goes in as JSON, which
// encoding/json writes so that it is also a JavaScript expression whatever a path holds (quotes, a newline, U+2028).
func extension(hookArgv []string, routes modelRoutes, toolServers string) ([]byte, error) {
	values := make([]any, 0, 4)
	for _, v := range []any{hookArgv, routes.home, routes.entries, toolServers} {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		values = append(values, b)
	}
	return fmt.Appendf(nil, extensionJS, values...), nil
}
