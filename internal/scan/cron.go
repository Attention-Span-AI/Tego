// SPDX-License-Identifier: AGPL-3.0-only

package scan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strconv"
	"unicode/utf8"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"golang.org/x/sys/unix"
)

// CronRoots selects only the documented machine crontab and direct directories.
// Its fields are explicit to keep fixture collection away from actual user data.
type CronRoots struct{ Crontab, Directory, Spool, Crontabs string }

type cronObservation struct {
	Path    string
	UID     *uint32
	Program string
}
type cronSnapshot struct {
	Items   []cronObservation
	Sources []processSource
}
type cronEntry struct {
	UID     uint32
	Program string
}

// parseCron keeps only a known local uid and catalog program id. Schedule,
// account spelling, environment and command values live only in the bounded line.
func parseCron(ctx context.Context, r io.Reader, system bool, owner uint32, accounts map[string]uint32) ([]cronEntry, error) {
	out := []cronEntry{}
	s := bufio.NewScanner(io.LimitReader(r, manifestBytes+1))
	s.Buffer(make([]byte, unitLineBytes), unitLineBytes+1)
	s.Split(splitCronLines)
	total, tokens, jobs := 0, 0, 0
	shellKnown := true
	for s.Scan() {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		line := s.Bytes()
		total += len(line) + 1
		tokens++
		if total > manifestBytes {
			return nil, errSize
		}
		if tokens > unitTokenLimit {
			return nil, errLimit
		}
		if e := checkCronLine(line); e != nil {
			return nil, e
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if key, value, ok := cronEnvironment(line); ok {
			if bytes.Equal(key, []byte("SHELL")) {
				shellKnown = knownShell(value)
			}
			continue
		}
		if !shellKnown {
			return nil, errUnresolved
		}
		rest, e := skipCronSchedule(line)
		if e != nil {
			return nil, e
		}
		uid := owner
		if system {
			if uid, rest, e = cronAccount(rest, accounts); e != nil {
				return nil, e
			}
		}
		if len(rest) == 0 {
			return nil, errSyntax
		}
		jobs++
		if jobs > unitExecLimit {
			return nil, errLimit
		}
		x, e := parseCronCommand(rest)
		if e != nil {
			return nil, e
		}
		tokens += x.words
		if tokens > unitTokenLimit {
			return nil, errLimit
		}
		if x.Program != "" {
			out = append(out, cronEntry{uid, x.Program})
		}
	}
	if e := s.Err(); e != nil {
		if errors.Is(e, errSyntax) {
			return nil, errSyntax
		}
		return nil, errSize
	}
	return out, nil
}

// splitCronLines splits at newlines. Cron does not install an unterminated final entry, so one is a syntax error.
func splitCronLines(data []byte, eof bool) (int, []byte, error) {
	if n := bytes.IndexByte(data, '\n'); n >= 0 {
		return n + 1, data[:n], nil
	}
	if eof && len(data) > 0 {
		return 0, nil, errSyntax
	}
	return 0, nil, nil
}

// checkCronLine refuses invalid UTF-8 and control bytes other than tab.
func checkCronLine(line []byte) error {
	if !utf8.Valid(line) {
		return errSyntax
	}
	for _, b := range line {
		if b < 0x20 && b != '\t' || b == 0x7f {
			return errSyntax
		}
	}
	return nil
}

// knownShell says a SHELL= value names a shell whose command syntax the scan understands.
func knownShell(value []byte) bool {
	if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
		value = value[1 : len(value)-1]
	}
	return bytes.Equal(value, []byte("/bin/sh")) || bytes.Equal(value, []byte("/bin/bash")) || bytes.Equal(value, []byte("/bin/dash"))
}

// skipCronSchedule checks the five time fields, or the @ shortcut, and returns the rest of the line.
func skipCronSchedule(line []byte) ([]byte, error) {
	field, rest := cronField(line)
	if len(field) > 0 && field[0] == '@' {
		switch string(field) {
		case "@reboot", "@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly":
			return rest, nil
		}
		return nil, errUnresolved
	}
	for i := 0; i < 5; i++ {
		if !cronScheduleField(field, i) {
			return nil, errUnsupported
		}
		if i < 4 {
			field, rest = cronField(rest)
		}
	}
	return rest, nil
}

// cronAccount reads the user field of a system crontab line and returns that account's uid and the rest of the line.
func cronAccount(rest []byte, accounts map[string]uint32) (uint32, []byte, error) {
	field, rest := cronField(rest)
	if len(field) == 0 || len(field) > 256 {
		return 0, nil, errSyntax
	}
	uid, ok := accounts[string(field)]
	if !ok {
		return 0, nil, errUnresolved
	}
	return uid, rest, nil
}

func cronField(raw []byte) ([]byte, []byte) {
	raw = bytes.TrimLeft(raw, " \t")
	for i, b := range raw {
		if b == ' ' || b == '\t' {
			return raw[:i], bytes.TrimLeft(raw[i:], " \t")
		}
	}
	return raw, nil
}
func cronEnvironment(raw []byte) ([]byte, []byte, bool) {
	key, value, ok := bytes.Cut(raw, []byte{'='})
	key = bytes.TrimSpace(key)
	if !ok || len(key) == 0 {
		return nil, nil, false
	}
	for i, b := range key {
		if !(b == '_' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || i > 0 && b >= '0' && b <= '9') {
			return nil, nil, false
		}
	}
	return key, bytes.TrimSpace(value), true
}

// cronScheduleField says one of the five time fields (0 minute, 1 hour, 2 day of month, 3 month, 4 day of week) is
// valid: a comma list of *, a value or a range, each with an optional /step.
func cronScheduleField(raw []byte, field int) bool {
	if len(raw) == 0 || len(raw) > unitLineBytes {
		return false
	}
	low := []int{0, 0, 1, 1, 0}[field]
	high := []int{59, 23, 31, 12, 7}[field]
	for len(raw) > 0 {
		part, remaining, more := bytes.Cut(raw, []byte{','})
		if !cronListPart(part, field, low, high) {
			return false
		}
		if !more {
			return true
		}
		if len(remaining) == 0 {
			return false
		}
		raw = remaining
	}
	return false
}

// cronListPart checks one element of a field's comma list: * or a value or a range, with an optional step.
func cronListPart(part []byte, field, low, high int) bool {
	base, step, stepped := bytes.Cut(part, []byte{'/'})
	if stepped && !cronStep(step, high-low+1) {
		return false
	}
	if bytes.Equal(base, []byte{'*'}) {
		return true
	}
	first, last, ranged := bytes.Cut(base, []byte{'-'})
	a, ok := cronValue(first, field, low, high)
	if !ok {
		return false
	}
	if ranged {
		b, ok := cronValue(last, field, low, high)
		return ok && a <= b
	}
	return true
}

// cronStep says a step is one or two digits and from 1 to the field's span.
func cronStep(step []byte, span int) bool {
	if len(step) == 0 || len(step) > 2 {
		return false
	}
	for _, b := range step {
		if b < '0' || b > '9' {
			return false
		}
	}
	n, e := strconv.Atoi(string(step))
	return e == nil && n >= 1 && n <= span
}

// cronValue reads a number, or for a month or a weekday its three-letter name, within the field's range.
func cronValue(raw []byte, field, low, high int) (int, bool) {
	if v, ok := cronName(raw, field); ok {
		return v, true
	}
	if len(raw) == 0 || len(raw) > 2 {
		return 0, false
	}
	for _, b := range raw {
		if b < '0' || b > '9' {
			return 0, false
		}
	}
	v, e := strconv.Atoi(string(raw))
	return v, e == nil && v >= low && v <= high
}

// cronName reads a month (field 3) or weekday (field 4) name, ignoring case. January is 1 and Sunday is 0.
func cronName(raw []byte, field int) (int, bool) {
	if (field != 3 && field != 4) || len(raw) != 3 {
		return 0, false
	}
	names := "janfebmaraprmayjunjulaugsepoctnovdec"
	if field == 4 {
		names = "sunmontuewedthufrisat"
	}
	for i := 0; i < len(names); i += 3 {
		if bytes.EqualFold(raw, []byte(names[i:i+3])) {
			v := i / 3
			if field == 3 {
				v++
			}
			return v, true
		}
	}
	return 0, false
}

func parseCronCommand(raw []byte) (unitExec, error) {
	// Cron interprets an unescaped percent before its shell sees quoting. The
	// following bytes are stdin data, which this scan never interprets.
	escaped := false
	for _, b := range raw {
		if b == '%' && !escaped {
			return unitExec{}, errUnresolved
		}
		if b == '\\' {
			escaped = !escaped
		} else {
			escaped = false
		}
	}
	return parseConfiguredCommand(raw, true)
}

func collectCron(ctx context.Context, roots CronRoots, accounts []localAccount, budget *contentBudget) cronSnapshot {
	return collectCronOwned(ctx, roots, accounts, budget, 0)
}

// systemUID is the owner expected for fixed machine sources. Production always
// supplies root; the seam lets nonroot tests use synthetic machine folders.
func collectCronOwned(ctx context.Context, roots CronRoots, accounts []localAccount, budget *contentBudget, systemUID uint32) cronSnapshot {
	c := &cronCollector{
		ctx: ctx, budget: budget, systemUID: systemUID, entriesLeft: unitTotalEntries,
		out:   cronSnapshot{Items: []cronObservation{}, Sources: []processSource{}},
		users: make(map[string]uint32, len(accounts)),
	}
	for _, a := range accounts {
		c.users[a.Name] = a.UID
	}
	if roots.Crontab != "" {
		c.readFile(roots.Crontab, true, systemUID)
	}
	for _, directory := range []struct {
		path   string
		system bool
	}{{roots.Directory, true}, {roots.Spool, false}, {roots.Crontabs, false}} {
		if c.limited {
			break
		}
		if directory.path == "" {
			continue
		}
		c.readDirectory(directory.path, directory.system, roots.Crontabs)
	}
	return c.out
}

// cronCollector reads the machine crontab, the cron directory and the per-user spools, within the source and item budgets.
type cronCollector struct {
	ctx         context.Context
	budget      *contentBudget
	systemUID   uint32
	users       map[string]uint32 // account name to uid
	out         cronSnapshot
	sourceBytes int
	itemBytes   int
	entriesLeft int
	limited     bool
}

func (c *cronCollector) addSource(v processSource) bool {
	if c.limited {
		return false
	}
	b, _ := json.Marshal(v)
	if len(c.out.Sources) >= 1800 || c.sourceBytes+len(b) > 400<<10 {
		c.out.Sources = append(c.out.Sources, projectSource("", errLimit))
		c.limited = true
		return false
	}
	c.sourceBytes += len(b)
	c.out.Sources = append(c.out.Sources, v)
	return true
}

// readDirectory lists a cron directory and reads each file in it. A system directory holds crontabs that name their
// user; a spool holds one file per account, named for the account. spoolSubdirectory is the selected spool folder
// that is read as a directory of its own and so skipped when it shows up as an entry.
func (c *cronCollector) readDirectory(path string, system bool, spoolSubdirectory string) {
	names, e := c.listDirectory(path, system)
	if e != nil {
		c.addSource(projectSource(path, e))
		return
	}
	c.addSource(processSource{Path: path, State: "read", Reason: "none"})
	for _, name := range names {
		if c.limited {
			break
		}
		file := filepath.Join(path, name)
		if !plainPath(file) {
			c.addSource(projectSource(path, errUnsupported))
			continue
		}
		if !system && file == spoolSubdirectory {
			continue
		}
		owner := c.systemUID
		if !system {
			var ok bool
			if owner, ok = c.users[name]; !ok {
				c.addSource(projectSource(file, errUnresolved))
				continue
			}
		}
		c.readFile(file, system, owner)
	}
}

// listDirectory returns the entry names of a machine-owned cron directory.
func (c *cronCollector) listDirectory(path string, system bool) ([]string, error) {
	root, _, e := metadataPath(c.ctx, path, false)
	if e != nil {
		return nil, e
	}
	defer func() { _ = root.Close() }()
	var st unix.Stat_t
	if e = root.Fstat(&st); e != nil {
		return nil, e
	}
	if st.Uid != c.systemUID {
		return nil, errOwner
	}
	return cronDirectoryNames(c.ctx, root, !system, c.systemUID, &c.entriesLeft)
}

// readFile reads one crontab and keeps a source row for it and an item for each catalog program in it.
func (c *cronCollector) readFile(path string, system bool, owner uint32) {
	if c.limited {
		return
	}
	rows, e := c.readCrontab(path, system, owner)
	if !c.addSource(projectSource(path, e)) || e != nil {
		return
	}
	for _, row := range rows {
		uid := row.UID
		v := cronObservation{path, &uid, row.Program}
		b, _ := json.Marshal(v)
		if len(c.out.Items) >= 512 || c.itemBytes+len(b) > 450<<10 {
			c.addSource(projectSource("", errLimit))
			c.limited = true
			return
		}
		c.itemBytes += len(b)
		c.out.Items = append(c.out.Items, v)
	}
}

// readCrontab parses the file inside its pinned parent folder. The parent's identity and mode are checked on both
// sides of the read. The root-owned sticky spool is a selected machine source, not a user-writable project parent, so
// it keeps its own directory policy.
func (c *cronCollector) readCrontab(path string, system bool, owner uint32) ([]cronEntry, error) {
	root, _, e := metadataPath(c.ctx, filepath.Dir(path), false)
	if e != nil {
		return nil, e
	}
	defer func() { _ = root.Close() }()
	var rootBefore unix.Stat_t
	if e = root.Fstat(&rootBefore); e != nil {
		return nil, e
	}
	rootMode := func(st unix.Stat_t) error { return cronDirectoryMode(st, !system, c.systemUID) }
	if e = rootMode(rootBefore); e != nil {
		return nil, e
	}
	var rows []cronEntry
	e = readContentWithRootMode(c.ctx, root, filepath.Base(path), owner, c.budget, rootMode, func(r io.Reader) error {
		var x error
		rows, x = parseCron(c.ctx, r, system, owner, c.users)
		return x
	})
	if e != nil {
		return rows, e
	}
	current, _, x := metadataPath(c.ctx, filepath.Dir(path), false)
	if x != nil {
		return rows, errChanged
	}
	var after unix.Stat_t
	x = current.Fstat(&after)
	_ = current.Close()
	if x != nil || !sameInode(rootBefore, after) {
		return rows, errChanged
	}
	return rows, nil
}

// Debian's root:crontab spool is 01730. The sticky bit permits that measured
// group-write layout; content still requires a regular single-link checked owner
// with no group or other write bit. Ordinary machine folders keep the D/E rule.
func cronDirectoryMode(st unix.Stat_t, spool bool, owner uint32) error {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return errType
	}
	if st.Uid != owner {
		return errOwner
	}
	if st.Mode&0002 != 0 || st.Mode&0020 != 0 && (!spool || st.Mode&unix.S_ISVTX == 0) {
		return errProjectMode
	}
	return nil
}

func cronDirectoryNames(ctx context.Context, root *sys.FD, spool bool, owner uint32, remaining *int) ([]string, error) {
	var before unix.Stat_t
	if e := root.Fstat(&before); e != nil {
		return nil, e
	}
	if e := cronDirectoryMode(before, spool, owner); e != nil {
		return nil, e
	}
	f, e := openDirectoryFile(root, "scan-cron-directory", unix.O_NOFOLLOW)
	if e != nil {
		return nil, e
	}
	defer func() { _ = f.Close() }()
	names, e := unitDirectoryNames(ctx, openCatalogDirectory{f}, remaining)
	if e != nil {
		return nil, e
	}
	var after unix.Stat_t
	if e = root.Fstat(&after); e != nil {
		return nil, e
	}
	if !sameInode(before, after) {
		return nil, errChanged
	}
	return names, nil
}
