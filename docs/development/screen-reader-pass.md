# A screen-reader pass over the dashboard

The dashboard is Tego's main interface. Automated checks read the page's accessibility tree, which is what a screen
reader is given, and hold it to a list of rules (one main landmark, a named heading, no control without a name, and so
on; `internal/control/web/pages_ax_chrome_test.go`). They cannot say how a page sounds, whether the order makes sense
when it is heard, or whether a person who cannot see the screen can finish the task. Tego puts no language model in
that judgment either: this pass is done by a person, listening. It takes 30 to 45 minutes. Nothing here is
automated, and the results are the person's own.

## Before you start

- A Linux desktop with Orca (the GNOME screen reader) and Firefox or Chrome. Write down the Orca version
  (`orca --version`), the browser and its version, and the date.
- Turn Orca on (Super+Alt+S in GNOME), put the speech rate where you can follow it, and turn off the screen: close your
  eyes or turn the monitor off. If you cannot do without the screen, look only at what you must.
- Open the dashboard with `tego dashboard`. It opens the address with a one-time sign-in.
- You need a run that ended with at least one refused action, and a run with a request waiting for an answer. If you
  have no waiting request, mark that part "not tried" and say so in the findings.
- Orca's quick keys in a page, for what follows: H next heading, D next landmark, B next button, F next form field,
  T next table, L next list, K next link; Tab for the next control; Shift with any of them goes back. If your Orca
  uses other keys, use those.

## What to do on each page

For every page, first let it load and listen to what Orca says on arrival. Then go through the page by landmarks (D),
by headings (H), and once by Tab alone. Then do the task named under the page.

1. **The first-run guide** (the Guide link in the navigation, or More, then Guide). Listen to the heading and the step
   it is on. Do the step the page asks for with the keyboard only. A good result: you hear which step you are on and
   how many there are, what the step wants from you, and what the button does before you press it. After you press
   it, you hear that something happened, or you land on the next step's heading.
2. **A run's page and its record** (Runs, then the run that ended). Go to the heading: you should hear the agent's
   name, what ran and how it ended in words. Find the verdict sentence. Open the Receipt tab. A good result: the tab
   names say which one is current; the receipt reads as sentences and lists, not as a pile of cells; each count says
   what it counts; a table has a name and its column headings are read as you move across it.
3. **The refusals** (Detections, then Refusals by hour, and the Logs link for refused lines). Find the newest refused
   action. A good result: you hear what was refused, for which program, when, and why, in that order, without having
   to open anything; the chart or the strip of hours is also available as text or a table.
4. **The rules editor** (Rules, then New rules or Change rules). Move through the form by F. A good result: every
   field is announced with its name and what it takes; a group of options is announced with its group name; an error or
   a "checking" state is spoken when it appears, without you moving; you can save or leave without a mouse.
5. **An approval** (Approvals, with a request waiting). Reach the waiting request from the top of any page: it should
   come early and be announced. Listen to the request until you know what the agent asked for and where. Allow once or
   Deny with the keyboard. A good result: the request reads as one sentence you can understand, Allow and Deny are
   named by what they do, the focus stays somewhere you can continue from after you press one, and you hear the answer
   was recorded.

## What a good result sounds like, in short

You always know which page you are on and where you are in it. Headings are in an order that outlines the page.
A link says where it goes and a button says what it does without the words around it ("Open line 3", not "More").
Nothing is read twice in a row, and nothing important is skipped. A change that happens on its own (a new request,
a saved rule, a count that moves) is spoken once, politely, and does not pull the focus away. Words like Allowed,
Refused and Watched only are spoken, not only shown by colour.

## Findings

Copy this list into one issue and fill it in. For each page write "ok", "problem" or "not tried"; for a problem, say
what you heard, what you expected, and the page address.

- [ ] Tool and date: Orca version, browser and version, date, speech rate, who did it.
- [ ] First-run guide: heard the step and its position; the action was clear before pressing; the result was spoken.
- [ ] Run page: heading and verdict heard; the Receipt tab's current state heard; tables named, headings read.
- [ ] Refusals: what, who, when and why heard in order; the hours view available as text.
- [ ] Rules editor: every field named; groups named; checking and error states spoken; saved or left by keyboard.
- [ ] Approval: reached early; read as one understandable sentence; Allow and Deny named by effect; the answer
      spoken; the focus left in a usable place.
- [ ] Anything read twice, skipped, in the wrong order, or without a name on any page.
- [ ] Anything that moved the focus by itself.
- [ ] Anything only shown by colour or by position.
- [ ] Pages not tried, and why.

When the pass is done, write its date and the Orca version into `docs/DASHBOARD.md` under "Keyboard and screen
readers", and file each problem as an issue.
