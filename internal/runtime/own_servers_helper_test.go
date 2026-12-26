// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
)

// ownHTTPArg selects ownHTTPHelper: the test binary run as `<binary> own-http <result file>` inside a run.
const ownHTTPArg = "own-http"

// ownHTTPHelper is a Go program's test in a run: it starts an httptest server, which listens on a port the system picks
// and panics when it cannot, and asks it for a page. It returns at once when the binary was not started as the helper.
func ownHTTPHelper() {
	if len(os.Args) != 3 || os.Args[1] != ownHTTPArg {
		return
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "served") }))
	defer srv.Close()
	said := "get: "
	if resp, err := http.Get(strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)); err != nil {
		said += err.Error()
	} else {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		said = string(body)
	}
	if err := os.WriteFile(os.Args[2], []byte(said), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}
