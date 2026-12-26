// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

// A Logs row whose words change after it was shown (a run that ended loses its Block links) kept the old words while
// logs.js followed the rows, because live.js leaves that region alone. The page now asks the first page again when
// the ledger moves and puts the changed cells in. Run it by hand through the box's memory slice, not while a gate runs:
//
//	go test -tags chrome -run TestLogsRowLosesItsBlockLinkInChrome ./internal/control/web

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestLogsRowLosesItsBlockLinkInChrome(t *testing.T) {
	chrome := os.Getenv("TEGO_CHROME")
	if chrome == "" {
		chrome = "google-chrome"
	}
	if _, err := exec.LookPath(chrome); err != nil {
		t.Fatalf("no %s: %v", chrome, err)
	}
	root := rowActsFixture(t)
	_, addr, _ := liveServer(t, root, 10*time.Second, 30*time.Second)

	cmdR, cmdW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	prof := filepath.Join(t.TempDir(), "profile")
	cmd := chromeCommand(t, chrome, "--headless=new", "--remote-debugging-pipe", "--user-data-dir="+prof, "--no-first-run",
		"--no-default-browser-check", "--disable-gpu", "--disable-extensions", "--disable-sync",
		"--disable-background-networking", "--disable-component-update", "about:blank")
	cmd.ExtraFiles = []*os.File{cmdR, outW}
	var stderr chromeOutput
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = cmdR.Close()
	_ = outW.Close()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("chrome stderr:\n%s", stderr.String())
		}
	})
	c := &cdp{w: cmdW, wait: map[int]chan json.RawMessage{}}
	go c.read(outR)

	lg := c.open(t, "logs", "http://"+addr+"/logs?run="+harmRun+"&t=tok123")
	lg.c.call(t, lg.session, "Emulation.setDeviceMetricsOverride", map[string]any{"width": 1440, "height": 1000, "deviceScaleFactor": 1, "mobile": false})
	lg.until(t, "loaded", `document.readyState === "complete" && document.documentElement.classList.contains("lq-js")`)
	lg.until(t, "a Block link", `!!document.querySelector("#lq-rows .act-block")`)
	lg.eval(t, `window.__tegoMark = "kept"`)

	// The run ends (its launcher is gone), and a line after it moves the ledger.
	letGo(filepath.Join(root, harmRun))
	appendLine(t, root, harmRun, line(harmRun, "demo-harm", 13, time.Date(2026, 10, 25, 13, 0, 0, 0, time.UTC), "net", `"verdict":"allow","rule":"net[late.example:443]","proto":"tcp","dst":"198.51.100.7:443","host":"late.example"`))
	lg.until(t, "the Block links gone", `!document.querySelector("#lq-rows .act-block")`)
	if lg.eval(t, `window.__tegoMark`) != `"kept"` {
		t.Fatal("the page reloaded")
	}
}
