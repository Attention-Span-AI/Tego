// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

// The receipt card's header line ("exited with code 0 · took 16 s") on a narrow screen: the "·" that separates the
// outcome from the time is shown only between the two. When the line wraps it must neither start the second line nor
// end the first. The stylesheet draws the dot before the time's box (its ::before) and the line clips what lies
// outside it, so the test reads the dot's place from the time's box. Headless Chrome (placeChrome) opens the clean
// run's Receipt tab and narrows the window from 430 px to 280 px in 10 px steps; at each width a dot the line shows must
// have the outcome's last words before it on its line, and no dot may be written into the line as text. The test also
// needs the line to have wrapped somewhere in that range and to have shown its dot somewhere, so it cannot pass over a
// page whose line never wraps or never has a dot.
//
//	go test -tags chrome -run TestReceiptHeaderDotSitsBetweenWordsInChrome ./internal/control/web

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// dotAlone is "" when the dot of the receipt's header line, where the line shows it, has the outcome's last words
// before it and the time after it on its line, else what is wrong. wrapped says the time sits below the outcome, dots
// how many dots are shown.
const dotAlone = `(function () {
	var out = "", wrapped = false, shown = 0;
	document.querySelectorAll(".rc-line").forEach(function (l) {
		var line = l.getBoundingClientRect(), words = l.querySelector(".rc-out"), took = l.querySelector(".rc-took");
		if (l.innerText.indexOf("·") >= 0) out += "a dot is written into the line: " + l.innerText.replace(/\s+/g, " ").trim() + "; ";
		if (!words || !took) return;
		var r = document.createRange();
		r.selectNodeContents(words);
		var boxes = r.getClientRects(), last = boxes[boxes.length - 1], t = took.getBoundingClientRect();
		var same = last.top < t.bottom && last.bottom > t.top;
		if (!same) wrapped = true;
		var dot = getComputedStyle(took, "::before");
		if (dot.content === "none" || dot.content === "normal" || t.left - parseFloat(dot.width) < line.left - 0.5) return;
		shown++;
		if (!same) out += "the dot starts its line: " + l.innerText.replace(/\s+/g, " ").trim() + "; ";
	});
	return JSON.stringify({bad: out, wrapped: wrapped, dots: shown});
})()`

func TestReceiptHeaderDotSitsBetweenWordsInChrome(t *testing.T) {
	c := placeChrome(t)
	root := fixture(t)
	_, addr, _ := liveServer(t, root, 10*time.Second, 30*time.Second)
	tb := sweepTab(t, c, "receipt header", 430, 900, "light")
	tb.c.call(t, tb.session, "Page.navigate", map[string]any{"url": "http://" + addr + "/?t=tok123"})
	arrive(t, tb, "the Overview", `location.pathname === "/" && !location.search`)
	tb.c.call(t, tb.session, "Page.navigate", map[string]any{"url": "http://" + addr + "/runs/" + cleanRun + "/receipt"})
	arrive(t, tb, "the clean run's receipt", `location.pathname === "/runs/`+cleanRun+`/receipt" && !!document.querySelector(".rc-line")`)
	wrapped, dots := false, 0
	for w := 430; w >= 280; w -= 10 {
		tb.c.call(t, tb.session, "Emulation.setDeviceMetricsOverride", map[string]any{"width": w, "height": 900, "deviceScaleFactor": 1, "mobile": true})
		tb.until(t, fmt.Sprintf("the page laid out at %d px", w), fmt.Sprintf(`document.documentElement.clientWidth === %d`, w))
		var got struct {
			Bad     string
			Wrapped bool
			Dots    int
		}
		var text string
		if err := json.Unmarshal([]byte(tb.eval(t, dotAlone)), &text); err != nil || json.Unmarshal([]byte(text), &got) != nil {
			t.Fatalf("the probe answered %q: %v", text, err)
		}
		if got.Bad != "" {
			t.Errorf("at %d px: %s", w, got.Bad)
		}
		wrapped, dots = wrapped || got.Wrapped, dots+got.Dots
	}
	if !wrapped || dots == 0 {
		t.Errorf("between 430 and 280 px the header line wrapped: %t, and showed its dot %d times: the test saw nothing it guards", wrapped, dots)
	}
}
