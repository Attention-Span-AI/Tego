// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/attention-span-ai/tego/pkg/spec/rfc3339"
)

// This file validates the reserved revisions (32 to 35), deny_read_frozen (30) and learn history (31): their
// grammars, their codes and the revision below which each is refused.

// The grammars of the reserved revisions' fields. Each is frozen with its revision: a line written at that revision holds
// exactly what these accept, whatever a later revision allows.
const (
	// StoppedByPattern is the grammar of the reserved run_end.stopped_by (minor 35).
	StoppedByPattern = `^(person:p-[0-9a-f]{16}|device:d-[0-9a-f]{16}|service:deploy-[a-z][a-z0-9-]{0,47})$`
	// DeploymentIDPattern is a deployment id: dep_ and 26 characters of the run id's base32-Crockford alphabet.
	DeploymentIDPattern = `^dep_[0-9a-hjkmnp-tv-z]{26}$`
	// DeploymentNamePattern is a deployment's name.
	DeploymentNamePattern = `^[a-z][a-z0-9-]{0,47}$`
	// SHA256HexPattern is a lowercase hex sha256.
	SHA256HexPattern = `^[0-9a-f]{64}$`
	// RunIDPattern is a run id (spec/identity/RUN-IDENTITY.md R2).
	RunIDPattern = `^r-[0-9a-f]{8}-[0-9a-z]{13}-[0-9a-z]{6}$`
	// SecretNamePattern is a secret's name.
	SecretNamePattern = `^[a-z0-9][a-z0-9_-]{0,63}$`
	// EnvNamePattern is an environment variable's name.
	EnvNamePattern = `^[A-Za-z_][A-Za-z0-9_]{0,255}$`
	// ShareNamePattern is a share's name.
	ShareNamePattern = `^[a-z0-9][a-z0-9_-]{0,63}$`
	// MaxSharePathBytes bounds a share's path (PATH_MAX).
	MaxSharePathBytes = 4096

	// MaxSecrets bounds run_start.secrets, MaxShares run_start.shares and MaxRedactions a line's redactions (two
	// versions of each of MaxSecrets secrets, a rotation's old and new). The reserved revisions' fields stay on their line whatever
	// their size (R10 never moves one to a blob, so Verify and every reader read what was checked), and at these bounds
	// a run_start holding every list at its longest still fits the ledger's line bound, 2 MiB.
	MaxSecrets    = 64
	MaxShares     = 64
	MaxRedactions = 2 * MaxSecrets
)

var (
	stoppedByRe  = regexp.MustCompile(StoppedByPattern)
	deploymentID = regexp.MustCompile(DeploymentIDPattern)
	deployName   = regexp.MustCompile(DeploymentNamePattern)
	sha256Hex    = regexp.MustCompile(SHA256HexPattern)
	runIDRe      = regexp.MustCompile(RunIDPattern)
	secretNameRe = regexp.MustCompile(SecretNamePattern)
	envNameRe    = regexp.MustCompile(EnvNamePattern)
	envEntryRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	shareNameRe  = regexp.MustCompile(ShareNamePattern)

	deployTriggers = [...]string{DeployTriggerStart, DeployTriggerRestart, DeployTriggerCrashRestart, DeployTriggerBoot,
		DeployTriggerUpdate}
	changeClasses = [...]string{ChangeTighten, ChangeWiden, ChangeNeutral}
	vaultPeers    = [...]string{VaultPeerSameUID, VaultPeerSudo}
	vaultMemories = [...]string{VaultMemoryMemfdSecret, VaultMemoryMlock}
	shareModes    = [...]string{ShareModeRO, ShareModeAsk, ShareModeRW}
)

// The reserved fields' value sets, as detached copies. Editing one does not change validation.
var (
	DeployTriggers = slices.Clone(deployTriggers[:])
	ChangeClasses  = slices.Clone(changeClasses[:])
	VaultPeers     = slices.Clone(vaultPeers[:])
	VaultMemories  = slices.Clone(vaultMemories[:])
	ShareModes     = slices.Clone(shareModes[:])
)

// fieldCodes are the codes a FieldError carries, one per rule.
var fieldCodes = [...]string{
	"below-minor", "record-minor", "field-case", "baseline", "principal", "local-approval",
	"stopped-by", "stopped-by-reason",
	"deployment", "deployment-id", "deployment-name", "deployment-revision", "deployment-revision-hash",
	"deployment-instance", "deployment-trigger", "deployment-previous-run", "deployment-change", "deployment-change-from",
	"deployment-change-class",
	"secrets", "secret-name", "secret-version", "secret-deliver", "secret-env", "secret-exposure", "secret-duplicate",
	"vault", "vault-peer", "vault-memory", "vault-secrets",
	"redactions", "redaction-secret", "redaction-version", "redaction-count", "redaction-duplicate",
	"shares", "share-name", "share-path", "share-mode", "share-duplicate",
	"live-block", "live-control",
	"credential", "mcp-tool",
	"live-mode", "live-fence",
	"model-route", "learn", "decision-lost", "lost-windows", "ask-id", "resolvers", "exec-path", "exec-bound", "link-exemptions", "derived-execs", "builtin-rows", "root-only-places", "packages", "core-tools", "standing",
	"env-filter", "start-options", "covers-create", "bound", "absent",
}

// FieldCodes lists every FieldError code. Editing it does not change validation.
var FieldCodes = slices.Clone(fieldCodes[:])

// FieldError is a refused field of a reserved revision: malformed, or in a ledger below its revision. It is
// an ErrInvalidEvent (errors.Is); Code names the rule (FieldCodes) and Field the key, as run_start.deployment.id. Why
// quotes any value it repeats, so a control byte in a line never reaches a terminal through the error.
type FieldError struct {
	Code  string
	Field string
	Why   string
	// Newer is the revision of a record written by a newer Tego than this one (a record_minor above Minor), and 0 for
	// every other refusal; By is the Tego build that wrote it when its run_start says so. Such an error is also an
	// ErrNewerRecord (errors.Is), which readers word apart from a record that is damaged.
	Newer int
	By    string
}

// ErrNewerRecord is a record whose revision (its run_start's record_minor) is above the highest this build reads: it
// was written by a newer Tego. It is not damage: the record is whole, and a Tego that is up to date reads it.
var ErrNewerRecord = errors.New("record written by a newer Tego")

func (e *FieldError) Error() string {
	return "record: invalid field " + e.Field + ": " + e.Why + " [" + e.Code + "]"
}

// Unwrap makes every FieldError an ErrInvalidEvent.
func (e *FieldError) Unwrap() error { return ErrInvalidEvent }

// Is makes a FieldError for a newer revision an ErrNewerRecord too.
func (e *FieldError) Is(target error) bool { return target == ErrNewerRecord && e.Newer > 0 }

// NewerRecord reports whether err is a refusal of a record written by a newer Tego, with the revision it carries and the
// build that wrote it ("" when the line did not say).
func NewerRecord(err error) (revision int, by string, ok bool) {
	var fe *FieldError
	if errors.As(err, &fe) && fe.Newer > 0 {
		return fe.Newer, fe.By, true
	}
	return 0, "", false
}

// unsupportedRevision is the refusal of a revision this build does not read. One above Minor is a newer Tego's (the
// revisions between are reserved or belong to other branches, and stay a plain refusal). by is the build that wrote the
// run_start when it is known.
func unsupportedRevision(field string, minor int, by string) error {
	fe := &FieldError{Code: "record-minor", Field: field, Why: fmt.Sprintf("unsupported revision %d", minor)}
	if minor > Minor {
		fe.Newer, fe.By = minor, by
	}
	return fe
}

// FieldCode returns the code of the FieldError in err's chain, or "" when there is none.
func FieldCode(err error) string {
	var fe *FieldError
	if errors.As(err, &fe) {
		return fe.Code
	}
	return ""
}

// EnvEntryName is the variable an environment entry names, for a message: the text before its first "=" (the whole
// entry when it has none), when that text is a variable name of any length. ok is false when it is not: the entry's
// name cannot be told from its value, so the message echoes nothing of it. It restates pkg/spec/identity's
// EnvEntryName, which this package does not import (doc.go lists what it does); internal/adapters'
// TestEnvEntryNameParity holds the two to the same answers.
func EnvEntryName(entry string) (name string, ok bool) {
	name, _, _ = strings.Cut(entry, "=")
	if !envEntryRe.MatchString(name) {
		return "", false
	}
	return name, true
}

func fieldErr(code, field, format string, args ...any) error {
	return &FieldError{Code: code, Field: field, Why: fmt.Sprintf(format, args...)}
}

// belowMinor refuses a field present in a ledger below the revision that added it.
func belowMinor(field string, present bool, minor, need int) error {
	if present && minor < need {
		return fieldErr("below-minor", field, "added at record_minor %d, the ledger is at %d", need, minor)
	}
	return nil
}

// ValidateFields checks run_start's reserved-revision blocks against p.RecordMinor, the ledger's revision: each block is
// refused below its revision [below-minor] and by its rule's code when malformed. The launcher runs it on its
// RunStartExtras before the run exists; Event.ValidateAt runs it on a decoded run_start. A list that is present and
// empty is refused, since a run with none has no list, and so is one longer than its bound (MaxSecrets, MaxShares).
func (p *RunStartPayload) ValidateFields() error {
	m := p.RecordMinor
	if err := p.ValidateBaseline(); err != nil {
		return err
	}
	if p.LocalApprovalAuthority != nil {
		if err := belowMinor("run_start.local_approval_authority", true, m, MinorLocalRoles); err != nil {
			return err
		}
		if err := p.LocalApprovalAuthority.Validate(); err != nil {
			return err
		}
	}
	if p.ContractSource != nil && p.ContractSource.Learn != nil {
		if err := belowMinor("run_start.contract_source.learn", true, m, MinorLearn); err != nil {
			return err
		}
		if err := p.ContractSource.Learn.Validate(); err != nil {
			return err
		}
	}
	for _, b := range []struct {
		field   string
		present bool
		need    int
	}{
		{"run_start.deployment", p.Deployment != nil, MinorDeployment},
		{"run_start.secrets", p.Secrets != nil, MinorSecrets},
		{"run_start.vault", p.Vault != nil, MinorSecrets},
		{"run_start.shares", p.Shares != nil, MinorShares},
		{"run_start.deny_read_frozen", p.DenyReadFrozen != nil, MinorDenyReadFrozen},
		{"run_start.applied_limits", p.AppliedLimits != nil, MinorAppliedLimits},
		{"run_start.home", p.Home != "", MinorEveryLaunch},
	} {
		if err := belowMinor(b.field, b.present, m, b.need); err != nil {
			return err
		}
	}
	if p.Deployment != nil {
		if err := p.Deployment.validate(); err != nil {
			return err
		}
	}
	if (p.Secrets != nil) != (p.Vault != nil) {
		return fieldErr("vault-secrets", "run_start.vault", "secrets and vault are written together (secrets %t, vault %t)",
			p.Secrets != nil, p.Vault != nil)
	}
	if p.Secrets != nil {
		if err := validateSecrets(p.Secrets); err != nil {
			return err
		}
		if err := p.Vault.validate(); err != nil {
			return err
		}
	}
	if p.Shares != nil {
		if err := validateShares(p.Shares); err != nil {
			return err
		}
	}
	if p.DenyReadFrozen != nil {
		if err := p.DenyReadFrozen.validate(); err != nil {
			return err
		}
	}
	if p.AppliedLimits != nil {
		if err := p.AppliedLimits.validate(); err != nil {
			return err
		}
		// The memory members are a launch's (GAPS C221), added at the revision every launch writes.
		if err := belowMinor("run_start.applied_limits.memory", p.AppliedLimits.MemoryMax != nil || p.AppliedLimits.MemoryHigh != nil,
			m, MinorEveryLaunch); err != nil {
			return err
		}
	}
	if p.Home != "" {
		if err := validateRunHome(p.Home); err != nil {
			return err
		}
	}
	if err := validateLinkExemptions(p.LinkExemptions); err != nil {
		return err
	}
	if err := validateDerivedExecs(p.DerivedExecs); err != nil {
		return err
	}
	if err := validateBuiltInRows(p.BuiltInRows); err != nil {
		return err
	}
	if err := p.validateEnvFilter(); err != nil {
		return err
	}
	if err := p.validateStartOptions(); err != nil {
		return err
	}
	if err := validateRootOnlyPlaces(m, p.RootOnlyPlaces); err != nil {
		return err
	}
	if err := validatePackages(p.Packages); err != nil {
		return err
	}
	if err := p.validateAskResolverPath(); err != nil {
		return err
	}
	if err := p.validateExecBound(); err != nil {
		return err
	}
	if err := p.validateExecBoundElsewhere(); err != nil {
		return err
	}
	if err := p.validateCoreTools(); err != nil {
		return err
	}
	if p.LinkExemptionsOmitted < 0 || p.DerivedExecsOmitted < 0 || p.PackagesOmitted < 0 {
		return fieldErr("link-exemptions", "run_start", "a negative count of omitted items")
	}
	return p.validateLiveMode()
}

// validateLinkExemptions holds run_start.link_exemptions to its shape: at most MaxLinkExemptions items, each of a known
// site, a clean absolute path and at least two links.
func validateLinkExemptions(items []LinkExemption) error {
	if len(items) > MaxLinkExemptions {
		return fieldErr("link-exemptions", "run_start.link_exemptions", "%d items, more than %d", len(items), MaxLinkExemptions)
	}
	for i, e := range items {
		if err := e.validate(fmt.Sprintf("run_start.link_exemptions[%d]", i)); err != nil {
			return err
		}
	}
	return nil
}

// MaxBuiltInRows bounds run_start.builtin_rows: the list has eight rows outside the home and a few under the runtime directory.
const MaxBuiltInRows = 64

// validateBuiltInRows checks run_start.builtin_rows: at most MaxBuiltInRows entries, each a clean absolute path of at
// most MaxRunHome bytes of printable UTF-8, none twice.
func validateBuiltInRows(rows []string) error {
	const f = "run_start.builtin_rows"
	if len(rows) > MaxBuiltInRows {
		return fieldErr("builtin-rows", f, "%d rows, more than %d", len(rows), MaxBuiltInRows)
	}
	seen := make(map[string]bool, len(rows))
	for _, r := range rows {
		switch {
		case len(r) > MaxRunHome || !utf8.ValidString(r) || strings.ContainsFunc(r, unicode.IsControl):
			return fieldErr("builtin-rows", f, "an entry is not printable text of at most %d bytes", MaxRunHome)
		case !path.IsAbs(r) || path.Clean(r) != r || r == "/":
			return fieldErr("builtin-rows", f, "%q is not a clean absolute path", r)
		case seen[r]:
			return fieldErr("builtin-rows", f, "%q is named twice", r)
		}
		seen[r] = true
	}
	return nil
}

func (e LinkExemption) validate(at string) error {
	switch {
	case e.Site != LinkSiteLoader && e.Site != LinkSiteHarnessHook:
		return fieldErr("link-exemptions", at+".site", "site %q is neither %s nor %s", e.Site, LinkSiteLoader, LinkSiteHarnessHook)
	case !cleanAbsPath(e.Path):
		return fieldErr("link-exemptions", at+".path", "%s is not a clean absolute path of UTF-8 with no control character", strconv.QuoteToASCII(e.Path))
	case e.Nlink < 2:
		return fieldErr("link-exemptions", at+".nlink", "%d links: an exemption is for a file with several", e.Nlink)
	}
	return nil
}

// validateDerivedExecs holds run_start.derived_execs to its shape: at most MaxDerivedExecs items, each a bare entry
// name, a known level, a clean absolute path, and a chain of two to four such paths that ends at it.
func validateDerivedExecs(items []DerivedExec) error {
	if len(items) > MaxDerivedExecs {
		return fieldErr("derived-execs", "run_start.derived_execs", "%d items, more than %d", len(items), MaxDerivedExecs)
	}
	for i, d := range items {
		if err := d.validate(fmt.Sprintf("run_start.derived_execs[%d]", i)); err != nil {
			return err
		}
	}
	return nil
}

func (d DerivedExec) validate(at string) error {
	switch {
	case d.Entry == "" || strings.ContainsAny(d.Entry, "/ \t") || !utf8.ValidString(d.Entry) || strings.ContainsFunc(d.Entry, unicode.IsControl):
		return fieldErr("derived-execs", at+".entry", "%s is not a program name", strconv.QuoteToASCII(d.Entry))
	case d.Level != DerivedInterpreter && d.Level != DerivedMakeWrapper && d.Level != DerivedMakeCWrapper:
		return fieldErr("derived-execs", at+".level", "level %q is none of %q, %q, %q", d.Level, DerivedInterpreter, DerivedMakeWrapper, DerivedMakeCWrapper)
	case !cleanAbsPath(d.Path):
		return fieldErr("derived-execs", at+".path", "%s is not a clean absolute path of UTF-8 with no control character", strconv.QuoteToASCII(d.Path))
	case len(d.Chain) < 2 || len(d.Chain) > 4 || d.Chain[len(d.Chain)-1] != d.Path:
		return fieldErr("derived-execs", at+".chain", "a chain of %d files that does not end at the path", len(d.Chain))
	}
	for _, c := range d.Chain {
		if !cleanAbsPath(c) {
			return fieldErr("derived-execs", at+".chain", "%s is not a clean absolute path", strconv.QuoteToASCII(c))
		}
	}
	return nil
}

// validateRootOnlyPlaces holds run_start.root_only_places to its shape: at most MaxRootOnlyPlaces items, each a clean
// absolute path beneath a clean absolute folder, a four-digit octal mode, a clean absolute mount when named, and, when it
// names an owner_uid (refused below MinorAskResolverPath), a uid of a real user other than root whose folder no group or
// other bit reaches and which no group member's gid accompanies.
func validateRootOnlyPlaces(minor int, items []RootOnlyPlace) error {
	const f = "run_start.root_only_places"
	if len(items) > MaxRootOnlyPlaces {
		return fieldErr("root-only-places", f, "%d items, more than %d", len(items), MaxRootOnlyPlaces)
	}
	for i, r := range items {
		at := fmt.Sprintf("%s[%d]", f, i)
		switch {
		case !cleanAbsPath(r.Path) || !cleanAbsPath(r.Dir) || r.Dir != r.Path && !strings.HasPrefix(r.Path, strings.TrimSuffix(r.Dir, "/")+"/"):
			return fieldErr("root-only-places", at, "%s is not a clean absolute path beneath the clean absolute folder %s",
				strconv.QuoteToASCII(r.Path), strconv.QuoteToASCII(r.Dir))
		case len(r.Mode) != 4 || strings.Trim(r.Mode, "01234567") != "":
			return fieldErr("root-only-places", at+".mode", "%q is not a four-digit octal mode", r.Mode)
		case r.Mount != "" && !cleanAbsPath(r.Mount):
			return fieldErr("root-only-places", at+".mount", "%s is not a clean absolute path", strconv.QuoteToASCII(r.Mount))
		}
		if err := validateOwnerUID(minor, at, r); err != nil {
			return err
		}
	}
	return nil
}

// validateOwnerUID holds root_only_places[].owner_uid to its meaning: another user's folder, so a uid that is neither
// root's nor the no-owner sentinel, a folder no group or other bit reaches (mode[2] and mode[3] are "0"), and no gid beside
// it (the group branch is a root-owned folder's), and it is the whole file system of its row: the row's point is the
// folder itself and its type tmpfs or ramfs (B1).
func validateOwnerUID(minor int, at string, r RootOnlyPlace) error {
	if err := belowMinor(at+".owner_uid", r.OwnerUID != nil, minor, MinorAskResolverPath); err != nil || r.OwnerUID == nil {
		return err
	}
	switch {
	case *r.OwnerUID == 0 || *r.OwnerUID == 0xffffffff:
		return fieldErr("root-only-places", at+".owner_uid", "%d is not another user's uid", *r.OwnerUID)
	case r.GID != nil:
		return fieldErr("root-only-places", at+".owner_uid", "an owner and a group are not written together")
	case r.Mode[2] != '0' || r.Mode[3] != '0':
		return fieldErr("root-only-places", at+".owner_uid", "mode %q lets a group or others reach another user's folder", r.Mode)
	case r.Mount != r.Dir:
		return fieldErr("root-only-places", at+".owner_uid", "the folder is not the mount point of its row (%s)", strconv.QuoteToASCII(r.Mount))
	case r.FSType != "tmpfs" && r.FSType != "ramfs":
		return fieldErr("root-only-places", at+".owner_uid", "the row's type %s is not a memory file system", strconv.QuoteToASCII(r.FSType))
	}
	return nil
}

// packageVias are the ways a package: entry reaches the store directory it reads.
var packageVias = map[string]bool{"orig-cc": true, "orig-bintools": true, "name": true, "wrapper target": true}

// validatePackages holds run_start.packages to its shape: at most MaxPackages items, each valid (PackageUse.validate).
func validatePackages(items []PackageUse) error {
	const f = "run_start.packages"
	if len(items) > MaxPackages {
		return fieldErr("packages", f, "%d items, more than %d", len(items), MaxPackages)
	}
	for i, u := range items {
		if err := u.validate(fmt.Sprintf("%s[%d]", f, i)); err != nil {
			return err
		}
	}
	return nil
}

// validate holds one run_start.packages item to its shape: a package:<name> entry whose name is a program name, a clean
// absolute resolved file, one or two store directories with a known way, counts at least 0, a SHA-256 in lowercase hex,
// and at most MaxPackageNotGranted valid left-out files.
func (u PackageUse) validate(at string) error {
	switch {
	case u.Entry != "package:"+u.Name || u.Name == "" || strings.Trim(u.Name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-") != "":
		return fieldErr("packages", at+".entry", "%s is not package:<name> with a program name", strconv.QuoteToASCII(u.Entry))
	case !cleanAbsPath(u.Resolved):
		return fieldErr("packages", at+".resolved", "%s is not a clean absolute path", strconv.QuoteToASCII(u.Resolved))
	case len(u.Packages) == 0 || len(u.Packages) > 2:
		return fieldErr("packages", at+".packages", "%d store directories, want one or two", len(u.Packages))
	case u.Files < 0 || u.NotGrantedMore < 0:
		return fieldErr("packages", at+".files", "a negative count")
	case len(u.FilesSHA256) != 64 || strings.Trim(u.FilesSHA256, "0123456789abcdef") != "":
		return fieldErr("packages", at+".files_sha256", "%q is not a SHA-256 in lowercase hex", u.FilesSHA256)
	case len(u.NotGranted) > MaxPackageNotGranted:
		return fieldErr("packages", at+".not_granted", "%d items, more than %d", len(u.NotGranted), MaxPackageNotGranted)
	}
	for _, d := range u.Packages {
		if !cleanAbsPath(d.Dir) || !packageVias[d.Via] {
			return fieldErr("packages", at+".packages", "%s by %q is not a clean absolute directory reached a known way", strconv.QuoteToASCII(d.Dir), d.Via)
		}
	}
	for _, n := range u.NotGranted {
		if !n.valid() {
			return fieldErr("packages", at+".not_granted", "%s is not a clean absolute path with a printable reason", strconv.QuoteToASCII(n.Path))
		}
	}
	return nil
}

// valid reports whether a left-out file is a clean absolute path with a printable reason of at most 512 bytes.
func (n PackageLeftOut) valid() bool {
	return cleanAbsPath(n.Path) && n.Why != "" && len(n.Why) <= 512 && utf8.ValidString(n.Why) && !strings.ContainsFunc(n.Why, unicode.IsControl)
}

// NewPackageUses is run_start.packages as a writer records it, so the field can never stop a run_start from being
// written: a left-out file that is not of its shape (a name with a control character, which a package's author may
// choose) is counted in that item's not_granted_more instead, as is any past MaxPackageNotGranted, and an item that is
// still not valid, or past MaxPackages, is counted in omitted, which the writer records in packages_omitted. Its files
// are granted all the same.
func NewPackageUses(items []PackageUse) (out []PackageUse, omitted int) {
	for _, u := range items {
		var kept []PackageLeftOut
		for _, n := range u.NotGranted {
			if n.valid() && len(kept) < MaxPackageNotGranted {
				kept = append(kept, n)
				continue
			}
			u.NotGrantedMore++
		}
		u.NotGranted = kept
		if len(out) < MaxPackages && u.validate("") == nil {
			out = append(out, u)
			continue
		}
		omitted++
	}
	return out, omitted
}

// NewDerivedExecs is run_start.derived_execs as a writer records it: the items that validate, at most MaxDerivedExecs,
// nil for none, so the field can never stop a run_start from being written; omitted counts the others, which the
// writer records in derived_execs_omitted, never dropping one silently.
func NewDerivedExecs(items []DerivedExec) (out []DerivedExec, omitted int) {
	for _, d := range items {
		if len(out) < MaxDerivedExecs && d.validate("") == nil {
			out = append(out, d)
			continue
		}
		omitted++
	}
	return out, omitted
}

// NewLinkExemptions is run_start.link_exemptions as a writer records it: the items that validate, at most
// MaxLinkExemptions, nil for none. What it returns always passes ValidateFields, so the field can never stop a
// run_start from being written; omitted counts the others (files the run still holds), which the writer records in
// link_exemptions_omitted.
func NewLinkExemptions(items []LinkExemption) (out []LinkExemption, omitted int) {
	for _, e := range items {
		if len(out) < MaxLinkExemptions && e.validate("") == nil {
			out = append(out, e)
			continue
		}
		omitted++
	}
	return out, omitted
}

// MaxRunHome bounds run_start.home in bytes.
const MaxRunHome = 4096

// validateRunHome checks run_start.home: a clean absolute path of valid UTF-8 with no control character, at most
// MaxRunHome bytes. A reader folds a path under it to ~, so one that is not clean could hide a path it does not hold.
func validateRunHome(home string) error {
	const f = "run_start.home"
	switch {
	case len(home) > MaxRunHome:
		return fieldErr("run-home", f, "%d bytes, more than %d", len(home), MaxRunHome)
	case !utf8.ValidString(home) || strings.ContainsFunc(home, unicode.IsControl):
		return fieldErr("run-home", f, "not printable text")
	case !path.IsAbs(home) || path.Clean(home) != home:
		return fieldErr("run-home", f, "%q is not a clean absolute path", home)
	}
	return nil
}

func (d *Deployment) validate() error {
	const f = "run_start.deployment."
	switch {
	case !deploymentID.MatchString(d.ID):
		return fieldErr("deployment-id", f+"id", "%q is not %s", d.ID, DeploymentIDPattern)
	case !deployName.MatchString(d.Name):
		return fieldErr("deployment-name", f+"name", "%q is not %s", d.Name, DeploymentNamePattern)
	case d.Revision < 1:
		return fieldErr("deployment-revision", f+"revision", "%d is not 1 or more", d.Revision)
	case !sha256Hex.MatchString(d.RevisionHash):
		return fieldErr("deployment-revision-hash", f+"revision_hash", "%q is not a lowercase hex sha256", d.RevisionHash)
	case d.Instance < 1:
		return fieldErr("deployment-instance", f+"instance", "%d is not 1 or more", d.Instance)
	case !slices.Contains(deployTriggers[:], d.Trigger):
		return fieldErr("deployment-trigger", f+"trigger", "%q is not one of %q", d.Trigger, deployTriggers)
	case d.PreviousRun != "" && !runIDRe.MatchString(d.PreviousRun):
		return fieldErr("deployment-previous-run", f+"previous_run", "%q is not a run id", d.PreviousRun)
	}
	c := d.Change
	switch {
	case c == nil:
		return nil
	case d.Trigger != DeployTriggerUpdate:
		return fieldErr("deployment-change", f+"change", "written only with trigger %q, not %q", DeployTriggerUpdate, d.Trigger)
	case c.FromRevision < 1 || c.FromRevision == d.Revision:
		return fieldErr("deployment-change-from", f+"change.from_revision", "%d is not 1 or more and other than revision %d",
			c.FromRevision, d.Revision)
	case !slices.Contains(changeClasses[:], c.Class):
		return fieldErr("deployment-change-class", f+"change.class", "%q is not one of %q", c.Class, changeClasses)
	}
	return nil
}

func validateSecrets(ss []SecretUse) error {
	const f = "run_start.secrets"
	if len(ss) == 0 || len(ss) > MaxSecrets {
		return fieldErr("secrets", f, "a list of %d entries, not 1 to %d", len(ss), MaxSecrets)
	}
	names, envs := map[string]bool{}, map[string]bool{}
	for i, s := range ss {
		switch {
		case !secretNameRe.MatchString(s.Name):
			return fieldErr("secret-name", f+".name", "entry %d: %q is not %s", i, s.Name, SecretNamePattern)
		case s.Version < 1:
			return fieldErr("secret-version", f+".version", "entry %d: %d is not 1 or more", i, s.Version)
		case s.Deliver != SecretDeliverEnv:
			return fieldErr("secret-deliver", f+".deliver", "entry %d: %q is not %q", i, s.Deliver, SecretDeliverEnv)
		case !envNameRe.MatchString(s.Env):
			// The name alone, and only when it is one (EnvEntryName).
			if name, ok := EnvEntryName(s.Env); ok {
				return fieldErr("secret-env", f+".env", "entry %d: variable %q must supply only a name matching %s (value hidden)", i, name, EnvNamePattern)
			}
			return fieldErr("secret-env", f+".env", "entry %d: not a variable name matching %s (the entry is not shown)", i, EnvNamePattern)
		case s.Exposure != SecretExposureAgent:
			return fieldErr("secret-exposure", f+".exposure", "entry %d: %q is not %q", i, s.Exposure, SecretExposureAgent)
		case names[s.Name] || envs[s.Env]:
			return fieldErr("secret-duplicate", f, "entry %d: secret %q or variable %q is listed twice", i, s.Name, s.Env)
		}
		names[s.Name], envs[s.Env] = true, true
	}
	return nil
}

func (v *VaultUse) validate() error {
	switch {
	case !slices.Contains(vaultPeers[:], v.Peer):
		return fieldErr("vault-peer", "run_start.vault.peer", "%q is not one of %q", v.Peer, vaultPeers)
	case !slices.Contains(vaultMemories[:], v.Memory):
		return fieldErr("vault-memory", "run_start.vault.memory", "%q is not one of %q", v.Memory, vaultMemories)
	}
	return nil
}

func validateShares(ss []ShareUse) error {
	const f = "run_start.shares"
	if len(ss) == 0 || len(ss) > MaxShares {
		return fieldErr("shares", f, "a list of %d entries, not 1 to %d", len(ss), MaxShares)
	}
	names, paths := map[string]bool{}, map[string]bool{}
	for i, s := range ss {
		switch {
		case !shareNameRe.MatchString(s.Name):
			return fieldErr("share-name", f+".name", "entry %d: %q is not %s", i, s.Name, ShareNamePattern)
		case !cleanAbsPath(s.Path):
			return fieldErr("share-path", f+".path", "entry %d: %q is not a clean absolute path of at most %d bytes "+
				"of UTF-8 without a control character", i, s.Path, MaxSharePathBytes)
		case !slices.Contains(shareModes[:], s.Mode):
			return fieldErr("share-mode", f+".mode", "entry %d: %q is not one of %q", i, s.Mode, shareModes)
		case names[s.Name] || paths[s.Path]:
			return fieldErr("share-duplicate", f, "entry %d: share %q or path %q is listed twice", i, s.Name, s.Path)
		}
		names[s.Name], paths[s.Path] = true, true
	}
	return nil
}

// validate is run_start.deny_read_frozen's rule [deny-read-frozen]: at least one directory named or omitted, at most
// MaxDenyReadFrozen named, each a frozenDir, in strictly ascending byte order (so each once), and Omitted not negative.
func (f *DenyReadFrozen) validate() error {
	const at = "run_start.deny_read_frozen"
	switch {
	case f.Dirs == nil:
		return fieldErr("deny-read-frozen", at+".dirs", "absent; the field always lists dirs, [] when every one is omitted")
	case len(f.Dirs) > MaxDenyReadFrozen:
		return fieldErr("deny-read-frozen", at+".dirs", "%d directories, more than %d", len(f.Dirs), MaxDenyReadFrozen)
	case f.Omitted < 0:
		return fieldErr("deny-read-frozen", at+".omitted", "%d is negative", f.Omitted)
	case len(f.Dirs) == 0 && f.Omitted == 0:
		return fieldErr("deny-read-frozen", at, "names no directory and omits none; a run whose ruleset listed none has no field")
	}
	for i, d := range f.Dirs {
		if !frozenDir(d) {
			return fieldErr("deny-read-frozen", at+".dirs", "entry %d: %q is not / or a clean absolute path of at most %d "+
				"bytes of UTF-8 without a control character", i, d, MaxSharePathBytes)
		}
		if i > 0 && f.Dirs[i-1] >= d {
			return fieldErr("deny-read-frozen", at+".dirs", "entry %d: %q does not follow %q in byte order", i, d, f.Dirs[i-1])
		}
	}
	return nil
}

// frozenDir is a directory run_start.deny_read_frozen can name: "/" or a cleanAbsPath.
func frozenDir(d string) bool { return d == "/" || cleanAbsPath(d) }

// cleanAbsPath reports a path that is absolute, not /, and already clean (no ., .., // or trailing /), at most
// MaxSharePathBytes of valid UTF-8 with no C0 or C1 control character and no DEL.
func cleanAbsPath(p string) bool {
	if len(p) < 2 || len(p) > MaxSharePathBytes || p[0] != '/' || path.Clean(p) != p || !utf8.ValidString(p) {
		return false
	}
	return !strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r >= 0x7f && r < 0xa0 })
}

// ValidateFields checks run_end's stopped_by in a ledger at revision minor: refused below MinorStoppedBy
// [below-minor], when it is no principal reference [stopped-by], and on a run_end whose reason is not stopped
// [stopped-by-reason]. An empty StoppedBy is a run_end without the field.
func (p *RunEndPayload) ValidateFields(minor int) error {
	if p.StoppedBy == "" {
		return nil
	}
	const f = "run_end.stopped_by"
	if err := belowMinor(f, true, minor, MinorStoppedBy); err != nil {
		return err
	}
	if !stoppedByRe.MatchString(p.StoppedBy) {
		return fieldErr("stopped-by", f, "%q is not %s", p.StoppedBy, StoppedByPattern)
	}
	if p.Reason != RunEndStopped {
		return fieldErr("stopped-by-reason", f, "on a run_end whose reason is %q, not %q", p.Reason, RunEndStopped)
	}
	return nil
}

// ValidateRedactions checks a line's redactions in a ledger at revision minor: refused below MinorSecrets
// [below-minor], as an empty list or one longer than MaxRedactions [redactions], by each entry's rule, and when one
// secret version is listed twice [redaction-duplicate]. nil is a line with none.
func ValidateRedactions(rs []Redaction, minor int) error {
	if rs == nil {
		return nil
	}
	const f = RedactionsKey
	if err := belowMinor(f, true, minor, MinorSecrets); err != nil {
		return err
	}
	if len(rs) == 0 || len(rs) > MaxRedactions {
		return fieldErr("redactions", f, "a list of %d entries, not 1 to %d", len(rs), MaxRedactions)
	}
	type version struct {
		secret string
		n      int64
	}
	seen := map[version]bool{}
	for i, r := range rs {
		switch {
		case !secretNameRe.MatchString(r.Secret):
			return fieldErr("redaction-secret", f+".secret", "entry %d: %q is not %s", i, r.Secret, SecretNamePattern)
		case r.Version < 1:
			return fieldErr("redaction-version", f+".version", "entry %d: %d is not 1 or more", i, r.Version)
		case r.Count < 1:
			return fieldErr("redaction-count", f+".count", "entry %d: %d is not 1 or more", i, r.Count)
		case seen[version{r.Secret, r.Version}]:
			return fieldErr("redaction-duplicate", f, "entry %d: secret %q version %d is listed twice", i, r.Secret, r.Version)
		}
		seen[version{r.Secret, r.Version}] = true
	}
	return nil
}

// mvpKey is one payload key of a reserved revision and the kind whose payload holds it ("" for every kind).
type mvpKey struct {
	key  string
	kind Kind
}

// revision43Keys are the members revision 43 added, and run_start's env_* and start_options members added within it:
// below 43 they are no fields of any ledger written then, so a differently spelt key is one a reader ignores, as it was
// when the ledger was written (docs/VERSIONING.md §2).
var revision43Keys = map[string]bool{"ask_id": true, "resolvers": true, "exec_path": true, "exec_path_from": true, "exec_path_omitted": true, "exec_bound": true, "exec_bound_omitted": true,
	"exec_bound_elsewhere": true, "exec_bound_elsewhere_omitted": true, "core_tools_protected_hardlinks": true,
	"ask_remember": true, "standing": true, "standing_run": true, "covers_create": true, "bound": true, "absent": true,
	"env_filter": true, "env_dropped": true, "env_dropped_more": true, "start_options": true}

var mvpKeys = [...]mvpKey{
	{"tier", KindRunStart}, {"decision_plane", KindRunStart},
	{"principal", KindAnswer},
	{"baseline", KindRunStart}, {"effective_hash", KindRunStart}, {"contract_hash", KindRunStart},
	{"deployment", KindRunStart}, {"secrets", KindRunStart}, {"vault", KindRunStart}, {"shares", KindRunStart},
	{"stopped_by", KindRunEnd}, {RedactionsKey, ""},
	{"contract_source", KindRunStart}, {"live_mode", KindRunStart}, {"live_fence", KindRunStart}, {"deny_read_frozen", KindRunStart},
	{"home", KindRunStart}, {"link_exemptions", KindRunStart}, {"derived_execs", KindRunStart}, {"builtin_rows", KindRunStart}, {"root_only_places", KindRunStart}, {"packages", KindRunStart},
	{"link_exemptions_omitted", KindRunStart}, {"derived_execs_omitted", KindRunStart}, {"packages_omitted", KindRunStart}, {"resolvers", KindRunStart}, {"exec_path", KindRunStart}, {"exec_path_from", KindRunStart}, {"exec_path_omitted", KindRunStart}, {"exec_bound", KindRunStart}, {"exec_bound_omitted", KindRunStart}, {"exec_bound_elsewhere", KindRunStart}, {"exec_bound_elsewhere_omitted", KindRunStart}, {"core_tools_protected_hardlinks", KindRunStart}, {"ask_remember", KindRunStart},
	{"env_filter", KindRunStart}, {"env_dropped", KindRunStart}, {"env_dropped_more", KindRunStart}, {"start_options", KindRunStart},
	{"ask_id", KindFS}, {"ask_id", KindNet}, {"ask_id", KindExec}, {"ask_id", KindMCP}, {"ask_id", KindRefused}, {"ask_id", KindSSLRequest}, {"decision_lost", KindExec}, {"decision_unread", KindExec}, {"lost_windows", KindGap},
	{"standing", KindRunEnd}, {"standing", KindGap}, {"standing_run", KindAnswer}, {"covers_create", KindAsk}, {"bound", KindNet}, {"absent", KindFS},
}

// IsMVPField reports whether key, a payload key of a line of kind k, is a field of a reserved revision, or a key a
// reader matching names without regard to case takes for one (foldEqual). The ledger's Writer never moves such a key
// to a blob (R10): the field stays on its line, where ValidateAt and Verify check it and every reader reads it, and its
// size is bounded here (MaxSecrets, MaxShares, MaxRedactions, MaxSharePathBytes) instead.
func IsMVPField(k Kind, key string) bool {
	for _, m := range mvpKeys {
		if (m.kind == "" || m.kind == k) && foldEqual(key, m.key) {
			return true
		}
	}
	return false
}

// ValidateAt applies Validate's rules and then those of the exactly read fields (the reserved revisions' 32 to 35, deny_read_frozen's 30 and learn's 31) to a line
// of a ledger at revision minor, the ledger's run_start record_minor; on a run_start, minor must be that line's own
// record_minor [record-minor]. Each field is read exactly, as a reader holding only the line would: a key, at the top
// level or inside a block, that a reader matching names without regard to case would take for a field but that is not
// spelt as the field is (foldEqual) [field-case], and a repeated key, a null anywhere, invalid UTF-8 or a value of the
// wrong JSON type inside a field, are refused by the code of the key they are under. Other unknown keys inside a block
// are ignored, as unknown payload keys are (docs/VERSIONING.md §2). A line with none of these fields passes exactly
// when Validate does. The ledger's Writer applies the same rules to each line it writes (MarshalLineAt) and Verify to
// each line it reads.
func (e *Event) ValidateAt(minor int) error {
	if !SupportsMinor(minor) {
		return unsupportedRevision("record_minor", minor, e.runStartBuild())
	}
	if err := e.Validate(); err != nil {
		return err
	}
	var fields []field
	if len(bytes.TrimSpace(e.Payload)) != 0 {
		var err error
		if fields, err = objectFields(e.Payload); err != nil {
			return fmt.Errorf("%w: payload: %w", ErrInvalidEvent, err)
		}
	}
	if e.Kind == KindRunStart {
		if err := ValidateRunStartBaseline(e.Payload); err != nil {
			return err
		}
	}
	return e.validateMVP(minor, fields)
}

// RunStartMinor is the record_minor of e, a run_start: the revision of the ledger the line opens, which ValidateAt
// takes for every line of that ledger, and the Writer, its resume and Verify with it. It is read exactly, as
// runStartMinor says; a payload without the key is revision 0.
func (e *Event) RunStartMinor() (int, error) {
	if e.Kind != KindRunStart {
		return 0, fmt.Errorf("%w: a %s line has no record_minor", ErrInvalidEvent, e.Kind)
	}
	if len(bytes.TrimSpace(e.Payload)) == 0 {
		return 0, nil
	}
	fields, err := objectFields(e.Payload)
	if err != nil {
		return 0, fmt.Errorf("%w: payload: %w", ErrInvalidEvent, err)
	}
	return runStartMinor(fields)
}

// runStartMinor reads record_minor from a run_start's payload members exactly: the member spelt record_minor, written
// as a non-negative JSON integer with no sign, fraction or exponent, or 0 when there is none. A member a reader
// matching names without regard to case would take for it (foldEqual) is refused [field-case], since encoding/json
// takes the last of the copies and the line's sorted keys put them in another order on the disk than in the payload
// written; null and any other value are refused [record-minor].
func runStartMinor(fields []field) (int, error) {
	const key, f = "record_minor", "run_start.record_minor"
	var raw []byte
	for _, fl := range fields {
		switch {
		case fl.key == key:
			raw = fl.val
		case foldEqual(fl.key, key):
			return 0, fieldErr("field-case", f, "the key %q is not spelt %q", fl.key, key)
		}
	}
	if raw == nil {
		return 0, nil
	}
	if len(raw) > 1 && raw[0] == '0' || strings.TrimLeft(string(raw), "0123456789") != "" {
		return 0, fieldErr("record-minor", f, "%q is not a revision, a JSON integer of 0 or more", raw)
	}
	n, err := strconv.Atoi(string(raw))
	if err != nil {
		return 0, fieldErr("record-minor", f, "%q is not a revision: %v", raw, err)
	}
	return n, nil
}

// validateMVP is ValidateAt's check of the reserved revisions' fields, on e, already valid,
// and its payload's members fields. A line
// holding none of them allocates nothing here.
func (e *Event) validateMVP(minor int, fields []field) error {
	if err := e.validateLocalRoles(minor, fields); err != nil {
		return err
	}
	if err := validateLiveRule(e.Rule, minor); err != nil {
		return err
	}
	if e.Kind == KindGap {
		if err := validateLiveGap(minor, fields); err != nil {
			return err
		}
	}
	if err := e.validateCredMCP(minor, fields); err != nil {
		return err
	}
	if err := e.validateModelRoute(minor, fields); err != nil {
		return err
	}
	var raw map[string][]byte
	for _, fl := range fields {
		for _, k := range mvpKeys {
			switch {
			case k.kind != "" && k.kind != e.Kind:
			case fl.key == k.key:
				if raw == nil {
					raw = map[string][]byte{}
				}
				raw[k.key] = fl.val
			case foldEqual(fl.key, k.key):
				if minor < MinorAskResolverPath && revision43Keys[k.key] {
					break // a ledger below 43 has no such field, so a spelling of it is an unknown member, as before
				}
				return fieldErr("field-case", string(e.Kind)+"."+k.key, "the key %q is not spelt %q", fl.key, k.key)
			}
		}
	}
	switch e.Kind {
	case KindRunStart:
		if err := validateRunStartAt(minor, fields, raw); err != nil {
			return err
		}
	case KindExec:
		if err := validateAskID(e.Kind, minor, raw); err != nil {
			return err
		}
		for _, key := range []string{"decision_lost", "decision_unread"} {
			if b, ok := raw[key]; ok {
				if err := e.validateDecisionLost(minor, key, b); err != nil {
					return err
				}
			}
		}
	case KindFS, KindNet, KindMCP, KindRefused, KindSSLRequest:
		if err := validateAskID(e.Kind, minor, raw); err != nil {
			return err
		}
		if b, ok := raw["bound"]; ok {
			if err := validateBound(minor, fields, b); err != nil {
				return err
			}
		}
		if b, ok := raw["absent"]; ok {
			if err := validateAbsent(minor, fields, b); err != nil {
				return err
			}
		}
	case KindGap:
		if b, ok := raw["lost_windows"]; ok {
			if err := e.validateLostWindows(minor, fields, b); err != nil {
				return err
			}
		}
		if err := e.validateGapStanding(minor, fields, raw["standing"]); err != nil {
			return err
		}
	case KindAsk:
		if b, ok := raw["covers_create"]; ok {
			if err := validateCoversCreate(minor, fields, b); err != nil {
				return err
			}
		}
	case KindAnswer:
		if b, ok := raw["principal"]; ok {
			if err := validateAnswerPrincipal(minor, b); err != nil {
				return err
			}
		}
		if b, ok := raw["standing_run"]; ok {
			if err := validateStandingRun(minor, b); err != nil {
				return err
			}
		}
	case KindRunEnd:
		if b, ok := raw["standing"]; ok {
			if err := validateStandingSummary(minor, b); err != nil {
				return err
			}
		}
		if b, ok := raw["stopped_by"]; ok {
			p := RunEndPayload{Reason: string(e.Reason)}
			if err := decodeField("run_end.stopped_by", b, &p.StoppedBy); err != nil {
				return err
			}
			if p.StoppedBy == "" {
				return fieldErr("stopped-by", "run_end.stopped_by", "an empty principal")
			}
			if err := p.ValidateFields(minor); err != nil {
				return err
			}
		}
	}
	b, ok := raw[RedactionsKey]
	if !ok {
		return nil
	}
	rs := []Redaction{}
	if err := decodeField(RedactionsKey, b, &rs); err != nil {
		return err
	}
	return ValidateRedactions(rs, minor)
}

func validateRunStartAt(minor int, fields []field, raw map[string][]byte) error {
	rm, err := runStartMinor(fields)
	if err != nil {
		return err
	}
	if rm != minor {
		return fieldErr("record-minor", "run_start.record_minor", "%d, read as the ledger's revision %d", rm, minor)
	}
	p := RunStartPayload{RecordMinor: minor}
	// A present list starts non-nil, so an empty one is refused rather than read as absent.
	if _, ok := raw["secrets"]; ok {
		p.Secrets = []SecretUse{}
	}
	if _, ok := raw["shares"]; ok {
		p.Shares = []ShareUse{}
	}
	for _, b := range []struct {
		key string
		v   any
	}{{"deployment", &p.Deployment}, {"secrets", &p.Secrets}, {"vault", &p.Vault}, {"shares", &p.Shares},
		{"tier", &p.Tier}, {"decision_plane", &p.DecisionPlane}, {"baseline", &p.Baseline}, {"effective_hash", &p.EffectiveHash}, {"contract_hash", &p.ContractHash}, {"contract_source", &p.ContractSource}, {"live_mode", &p.LiveMode}, {"live_fence", &p.LiveFence}, {"deny_read_frozen", &p.DenyReadFrozen}, {"home", &p.Home},
		{"link_exemptions", &p.LinkExemptions}, {"derived_execs", &p.DerivedExecs}, {"root_only_places", &p.RootOnlyPlaces}, {"packages", &p.Packages}, {"builtin_rows", &p.BuiltInRows},
		{"link_exemptions_omitted", &p.LinkExemptionsOmitted}, {"derived_execs_omitted", &p.DerivedExecsOmitted}, {"packages_omitted", &p.PackagesOmitted},
		{"resolvers", &p.Resolvers}, {"exec_path", &p.ExecPath}, {"exec_path_from", &p.ExecPathFrom}, {"exec_path_omitted", &p.ExecPathOmitted},
		{"exec_bound", &p.ExecBound}, {"exec_bound_omitted", &p.ExecBoundOmitted},
		{"exec_bound_elsewhere", &p.ExecBoundElsewhere}, {"exec_bound_elsewhere_omitted", &p.ExecBoundElsewhereOmitted},
		{"core_tools_protected_hardlinks", &p.CoreToolsProtectedHardlinks},
		{"env_filter", &p.EnvFilter}, {"env_dropped", &p.EnvDropped}, {"env_dropped_more", &p.EnvDroppedMore},
		{"start_options", &p.StartOptions}} {
		if v, ok := raw[b.key]; ok {
			if b.key == "baseline" {
				if err := baselineRequiredShape(v); err != nil {
					return err
				}
			}
			if err := decodeField("run_start."+b.key, v, b.v); err != nil {
				return err
			}
		}
	}
	if err := validateAskResolverPathKeys(minor, raw, &p); err != nil {
		return err
	}
	if b, ok := raw["ask_remember"]; ok {
		if err := validateAskRemember(minor, b); err != nil {
			return err
		}
	}
	return p.ValidateFields()
}

// fieldKeyCodes maps a field's key path, array indices dropped, to the code a malformed value there is refused with.
var fieldKeyCodes = map[string]string{
	"approved":                                  "local-approval",
	"by":                                        "local-approval",
	"answer_reason":                             "local-approval",
	"alternate":                                 "local-approval",
	"run_start.baseline.fact_sha256":            "baseline",
	"answer.principal":                          "principal",
	"run_start.baseline.rules.limits":           "baseline",
	"run_start.baseline.rules.conditions":       "baseline",
	"run_start.baseline.rules.operations":       "baseline",
	"run_start.baseline.rules.image_mode":       "baseline",
	"run_start.baseline.rules.held":             "baseline",
	"run_start.baseline.rules.plane":            "baseline",
	"run_start.baseline.rules.tier":             "baseline",
	"run_start.baseline.rules.sources":          "baseline",
	"run_start.baseline.rules.empty_reason":     "baseline",
	"run_start.baseline.rules.rule":             "baseline",
	"run_start.baseline.rules.state":            "baseline",
	"run_start.baseline.rules.expanded":         "baseline",
	"run_start.baseline.rules.value":            "baseline",
	"run_start.baseline.rules.key":              "baseline",
	"run_start.baseline.rules.id":               "baseline",
	"run_start.baseline.rules.sources.line":     "baseline",
	"run_start.baseline.rules.sources.file":     "baseline",
	"run_start.baseline.rules.sources.layer":    "baseline",
	"run_start.baseline.sources.bytes":          "baseline",
	"run_start.baseline.sources.sha256":         "baseline",
	"run_start.baseline.sources.state":          "baseline",
	"run_start.baseline.sources.file":           "baseline",
	"run_start.baseline.sources.layer":          "baseline",
	"run_start.baseline.evidence_sha256":        "baseline",
	"run_start.baseline.replay":                 "baseline",
	"run_start.baseline.effective_contract":     "baseline",
	"run_start.baseline.source_contract":        "baseline",
	"run_start.baseline.rules":                  "baseline",
	"run_start.baseline.protected_owner_layer":  "baseline",
	"run_start.baseline.sources":                "baseline",
	"run_start.baseline.owner_known":            "baseline",
	"run_start.baseline.home":                   "baseline",
	"run_start.baseline.owner_uid":              "baseline",
	"run_start.baseline.sha256":                 "baseline",
	"run_start.baseline.mode":                   "baseline",
	"run_start.baseline.v":                      "baseline",
	"run_start.baseline":                        "baseline",
	"run_start.effective_hash":                  "baseline",
	"local_approval_authority":                  "local-approval",
	"local_approval_authority.mode":             "local-approval",
	"local_approval_authority.sha256":           "local-approval",
	"local_approval_authority.agent_uid":        "local-approval",
	"actor":                                     "local-approval",
	"actor.uid":                                 "local-approval",
	"actor.pid":                                 "local-approval",
	"actor.start_boot_ns":                       "local-approval",
	"actor.user_namespace":                      "local-approval",
	"actor.source":                              "local-approval",
	"actor.role":                                "local-approval",
	"system_cause":                              "local-approval",
	"run_start.contract_source":                 "learn",
	"run_start.contract_source.learn":           "learn",
	"run_start.contract_source.learn.run":       "learn",
	"run_start.contract_source.learn.withheld":  "learn",
	"run_end.stopped_by":                        "stopped-by",
	"run_start.deployment":                      "deployment",
	"run_start.deployment.id":                   "deployment-id",
	"run_start.deployment.name":                 "deployment-name",
	"run_start.deployment.revision":             "deployment-revision",
	"run_start.deployment.revision_hash":        "deployment-revision-hash",
	"run_start.deployment.instance":             "deployment-instance",
	"run_start.deployment.trigger":              "deployment-trigger",
	"run_start.deployment.previous_run":         "deployment-previous-run",
	"run_start.deployment.change":               "deployment-change",
	"run_start.deployment.change.from_revision": "deployment-change-from",
	"run_start.deployment.change.class":         "deployment-change-class",
	"run_start.secrets":                         "secrets",
	"run_start.secrets.name":                    "secret-name",
	"run_start.secrets.version":                 "secret-version",
	"run_start.secrets.deliver":                 "secret-deliver",
	"run_start.secrets.env":                     "secret-env",
	"run_start.secrets.exposure":                "secret-exposure",
	"run_start.vault":                           "vault",
	"run_start.vault.peer":                      "vault-peer",
	"run_start.vault.memory":                    "vault-memory",
	RedactionsKey:                               "redactions",
	RedactionsKey + ".secret":                   "redaction-secret",
	RedactionsKey + ".version":                  "redaction-version",
	RedactionsKey + ".count":                    "redaction-count",
	"run_start.shares":                          "shares",
	"run_start.shares.name":                     "share-name",
	"run_start.shares.path":                     "share-path",
	"run_start.shares.mode":                     "share-mode",
	"gap.live_block":                            "live-block",
	"gap.live_block.op":                         "live-block",
	"gap.live_block.kind":                       "live-block",
	"gap.live_block.value":                      "live-block",
	"gap.live_block.rule":                       "live-block",
	"gap.live_block.by":                         "live-block",
	"gap.live_block.serial":                     "live-block",
	"gap.live_block.at":                         "live-block",
	"gap.live_block.until":                      "live-block",
	"gap.live_block.refused":                    "live-block",
	"run_start.deny_read_frozen":                "deny-read-frozen",
	"run_start.builtin_rows":                    "builtin-rows",
	"run_start.env_filter":                      "env-filter",
	"run_start.env_dropped":                     "env-filter",
	"run_start.env_dropped_more":                "env-filter",
	"run_start.start_options":                   "start-options",
	"run_start.root_only_places":                "root-only-places",
	"run_start.packages":                        "packages",
	"run_start.link_exemptions_omitted":         "link-exemptions",
	"run_start.derived_execs_omitted":           "link-exemptions",
	"run_start.packages_omitted":                "link-exemptions",
	"run_start.resolvers":                       "resolvers",
	"run_start.exec_path":                       "exec-path",
	"run_start.exec_path_from":                  "exec-path",
	"run_start.exec_path_omitted":               "exec-path",
	"run_start.exec_bound":                      "exec-bound",
	"run_start.exec_bound_omitted":              "exec-bound",
	"run_start.exec_bound_elsewhere":            "exec-bound",
	"run_start.exec_bound_elsewhere_omitted":    "exec-bound",
	"run_start.core_tools_protected_hardlinks":  "core-tools",
	"run_start.ask_remember":                    "standing",
	"answer.standing_run":                       "standing",
	"run_end.standing":                          "standing",
	"run_end.standing.key_v":                    "standing",
	"run_end.standing.identity":                 "standing",
	"run_end.standing.contract":                 "standing",
	"run_end.standing.effective":                "standing",
	"run_end.standing.commit":                   "standing",
	"run_end.standing.tier":                     "standing",
	"run_end.standing.uid":                      "standing",
	"run_end.standing.host":                     "standing",
	"run_end.standing.command_sha256":           "standing",
	"run_end.standing.run_command_grant":        "standing",
	"run_end.standing.cwd":                      "standing",
	"run_end.standing.after_run":                "standing",
	"run_end.standing.after_head":               "standing",
	"run_end.standing.after_first":              "standing",
	"run_end.standing.entries":                  "standing",
	"run_end.standing.entries.ask_id":           "standing",
	"run_end.standing.entries.run":              "standing",
	"run_end.standing.entries.at":               "standing",
	"run_end.standing.entries.approved":         "standing",
	"run_end.standing.entries.op":               "standing",
	"run_end.standing.entries.rule":             "standing",
	"run_end.standing.entries.target":           "standing",
	"run_end.standing.entries.target2":          "standing",
	"run_end.standing.entries.covers_create":    "standing",
	"run_end.standing.left_out":                 "standing",
	"run_end.standing.left_out.expired":         "standing",
	"run_end.standing.left_out.blocked":         "standing",
	"run_end.standing.left_out.credential":      "standing",
	"run_end.standing.left_out.too_large":       "standing",
	"gap.standing":                              "standing",
	"gap.standing.run":                          "standing",
	"gap.standing.head":                         "standing",
	"gap.standing.detail":                       "standing",
	"gap.standing.by":                           "standing",
	"gap.standing.entry":                        "standing",
	"gap.standing.entry.ask_id":                 "standing",
	"gap.standing.entry.run":                    "standing",
	"gap.standing.entry.at":                     "standing",
	"gap.standing.entry.approved":               "standing",
	"gap.standing.entry.op":                     "standing",
	"gap.standing.entry.rule":                   "standing",
	"gap.standing.entry.target":                 "standing",
	"gap.standing.entry.target2":                "standing",
	"gap.standing.entry.covers_create":          "standing",
	"ask.covers_create":                         "covers-create",
	"net.bound":                                 "bound",
	"fs.absent":                                 "absent",
	"fs.ask_id":                                 "ask-id",
	"net.ask_id":                                "ask-id",
	"exec.ask_id":                               "ask-id",
	"mcp.ask_id":                                "ask-id",
	"refused.ask_id":                            "ask-id",
	"run_start.deny_read_frozen.dirs":           "deny-read-frozen",
	"run_start.deny_read_frozen.omitted":        "deny-read-frozen",
	"run_start.live_mode":                       "live-mode",
	"exec.decision_lost":                        "decision-lost",
	"exec.decision_unread":                      "decision-lost",
	"gap.lost_windows":                          "lost-windows",
	"gap.lost_windows.from_mono_ns":             "lost-windows",
	"gap.lost_windows.to_mono_ns":               "lost-windows",
	"gap.lost_windows.count":                    "lost-windows",
	"gap.lost_windows.pid":                      "lost-windows",
	"gap.lost_windows.start_ns":                 "lost-windows",
	"run_start.live_fence":                      "live-fence",
	"run_start.live_fence.sha256":               "live-fence",
	"run_start.live_fence.entries":              "live-fence",
	"run_start.live_fence.entries.kind":         "live-fence",
	"run_start.live_fence.entries.value":        "live-fence",
	"run_start.live_fence.entries.source":       "live-fence",
	"run_start.live_fence.entries.rule":         "live-fence",
	"run_start.live_fence.entries.name":         "live-fence",
	"gap.live_control":                          "live-control",
	"gap.live_control.op":                       "live-control",
	"gap.live_control.by":                       "live-control",
	"gap.live_control.serial":                   "live-control",
	"gap.live_control.at":                       "live-control",
	"net.credential":                            "credential",
	"net.credential.name":                       "credential",
	"net.credential.version":                    "credential",
	"gap.mcp_tool":                              "mcp-tool",
	"gap.mcp_tool.server":                       "mcp-tool",
	"gap.mcp_tool.tool":                         "mcp-tool",
	"gap.mcp_tool.decision":                     "mcp-tool",
	"gap.mcp_tool.by":                           "mcp-tool",
	"gap.mcp_tool.serial":                       "mcp-tool",
	"gap.mcp_tool.at":                           "mcp-tool",
	"ssl_request.route":                         "model-route",
	"ssl_request.route.name":                    "model-route",
	"ssl_request.route.authority":               "model-route",
	"net.route":                                 "model-route",
	"net.route.name":                            "model-route",
	"net.route.authority":                       "model-route",
	"gap.model_route":                           "model-route",
	"gap.model_route.model":                     "model-route",
	"gap.model_route.route":                     "model-route",
	"gap.model_route.authority":                 "model-route",
	"gap.model_route.by":                        "model-route",
	"gap.model_route.serial":                    "model-route",
	"gap.model_route.at":                        "model-route",
}

// codeAt is the code of the innermost known key on the path the JSON Pointer ptr leads to inside field, and that key.
func codeAt(field, ptr string) (code, at string) {
	at = field
	for seg := range strings.SplitSeq(strings.TrimPrefix(ptr, "/"), "/") {
		if seg == "" || strings.Trim(seg, "0123456789") == "" {
			continue // an array index
		}
		if _, ok := fieldKeyCodes[at+"."+seg]; !ok {
			break
		}
		at += "." + seg
	}
	return fieldKeyCodes[at], at
}

// fieldChildren maps a block's key path in fieldKeyCodes to its members' key paths.
var fieldChildren = func() map[string][]string {
	m := map[string][]string{}
	for k := range fieldKeyCodes {
		if i := strings.LastIndexByte(k, '.'); i > 0 {
			if _, ok := fieldKeyCodes[k[:i]]; ok {
				m[k[:i]] = append(m[k[:i]], k)
			}
		}
	}
	return m
}()

// foldEqual reports whether a reader that matches member names without regard to case takes a and b for one name:
// each rune folded to the least of its Unicode simple-fold orbit, as encoding/json does (so "revision_haſh" is
// "revision_hash"), and '_' and '-' dropped, as encoding/json/v2's case-insensitive matching does. A line holding such
// a variant of a field's name is refused rather than read two ways. It allocates nothing: the Writer runs it on every
// payload key of every line.
func foldEqual(a, b string) bool {
	for {
		var ra, rb rune
		ra, a = nextFolded(a)
		rb, b = nextFolded(b)
		if ra != rb {
			return false
		}
		if ra < 0 {
			return true
		}
	}
}

// nextFolded is s's first rune other than '_' and '-', folded (leastFold), and the rest of s after it; -1 at the end.
func nextFolded(s string) (rune, string) {
	for s != "" {
		if c := s[0]; c < utf8.RuneSelf {
			s = s[1:]
			switch {
			case c == '_' || c == '-':
				continue
			case 'a' <= c && c <= 'z':
				c -= 'a' - 'A' // the least of an ASCII letter's orbit is its capital
			}
			return rune(c), s
		}
		r, n := utf8.DecodeRuneInString(s)
		return leastFold(r), s[n:]
	}
	return -1, s
}

// leastFold is the least rune of r's simple-fold orbit.
func leastFold(r rune) rune {
	least := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		least = min(least, f)
	}
	return least
}

// memberName checks name, a member of the block at key path path ("" inside a member no field names), and returns
// the member's key path when the block names it as a field ("" otherwise).
func memberName(path, name string) (string, error) {
	if path == "" {
		return "", nil
	}
	if _, ok := fieldKeyCodes[path+"."+name]; ok {
		return path + "." + name, nil
	}
	for _, k := range fieldChildren[path] {
		if member := k[len(path)+1:]; foldEqual(name, member) {
			return "", fieldErr("field-case", k, "the key %q is not spelt %q", name, member)
		}
	}
	return "", nil
}

// The default json/v2 time decoder consults time.Local even for numeric offsets. Payload
// validation shares its existing strict RFC 3339 profile but must not initialize host state.
var fieldTimeDecoder = jsonv2.UnmarshalFunc(func(raw []byte, dst *time.Time) error {
	var stamp string
	if err := jsonv2.Unmarshal(raw, &stamp); err != nil {
		return err
	}
	parsed, err := rfc3339.Parse(stamp)
	if err != nil {
		return err
	}
	*dst = parsed
	return nil
})

// decodeField reads one reserved field's JSON exactly into v: names matched with their case (encoding/json/v2), and a
// member whose name folds to a field of its block but is spelt otherwise [field-case], a repeated name, a null
// anywhere, invalid UTF-8 or a value of the wrong type refused, each by the code of the key it is under.
func decodeField(field string, raw []byte, v any) error {
	// One frame per open object or array: the key path its values are at ("" inside a member no field names), and,
	// for an object, whether the next token is a member name and the key path of the member that name opened.
	type frame struct {
		obj, name  bool
		path, next string
	}
	var stack []frame
	d := jsontext.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := d.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			var se *jsontext.SyntacticError
			ptr := ""
			if errors.As(err, &se) {
				ptr = string(se.JSONPointer)
			}
			code, at := codeAt(field, ptr)
			return fieldErr(code, at, "not well-formed I-JSON: %v", err)
		}
		if tok.Kind() == 'n' && !baselineNullAllowed(field, string(d.StackPointer())) {
			code, at := codeAt(field, string(d.StackPointer()))
			return fieldErr(code, at, "null, which no field ValidateAt checks admits")
		}
		if k := tok.Kind(); k == '}' || k == ']' {
			stack = stack[:len(stack)-1]
			continue
		}
		path := field
		if n := len(stack); n > 0 {
			top := &stack[n-1]
			switch {
			case top.obj && top.name:
				top.name = false
				if top.next, err = memberName(top.path, tok.String()); err != nil {
					return err
				}
				continue
			case top.obj:
				path, top.name = top.next, true
			default:
				path = top.path
			}
		}
		switch tok.Kind() {
		case '{':
			stack = append(stack, frame{obj: true, name: true, path: path})
		case '[':
			stack = append(stack, frame{path: path})
		}
	}
	if err := jsonv2.Unmarshal(raw, v, jsonv2.WithUnmarshalers(fieldTimeDecoder)); err != nil {
		var se *jsonv2.SemanticError
		ptr := ""
		if errors.As(err, &se) {
			ptr = string(se.JSONPointer)
		}
		code, at := codeAt(field, ptr)
		return fieldErr(code, at, "a value of the wrong type: %v", err)
	}
	return nil
}

// cpuMaxPattern is cpu.max as the kernel takes it: a quota in microseconds or max, then the period.
var cpuMaxPattern = regexp.MustCompile(`^(max|[1-9][0-9]{0,17}) [1-9][0-9]{0,17}$`)

// validate checks an adoption's applied limits: at least one member, cpu_max as the kernel spells it, cpu_weight within
// the kernel's 1 to 10000 and pids_max a positive count (a limit written as max is no member).
func (a *AppliedLimits) validate() error {
	at := "run_start.applied_limits"
	switch {
	case a.CPUMax == "" && a.CPUWeight == nil && a.PidsMax == nil && a.MemoryMax == nil && a.MemoryHigh == nil:
		return fieldErr("applied-limits", at, "present and empty: a run that wrote no limit has no block")
	case a.CPUMax != "" && !cpuMaxPattern.MatchString(a.CPUMax):
		return fieldErr("applied-limits", at+".cpu_max", "%q is not a cpu.max value", a.CPUMax)
	case a.CPUWeight != nil && (*a.CPUWeight < 1 || *a.CPUWeight > 10000):
		return fieldErr("applied-limits", at+".cpu_weight", "%d is outside 1 to 10000", *a.CPUWeight)
	case a.PidsMax != nil && *a.PidsMax < 1:
		return fieldErr("applied-limits", at+".pids_max", "%d is not a positive count", *a.PidsMax)
	case a.MemoryMax != nil && *a.MemoryMax < 0:
		return fieldErr("applied-limits", at+".memory_max", "%d is negative", *a.MemoryMax)
	case a.MemoryHigh != nil && *a.MemoryHigh < 0:
		return fieldErr("applied-limits", at+".memory_high", "%d is negative", *a.MemoryHigh)
	}
	return nil
}

// BaselineRecorded reports whether the run_start carries the machine baseline evidence a reader may use: it is at
// MinorBaseline or later and holds the block. A revision above MinorBaseline that a run reached for another field
// holds none when the run had no baseline, which a reader treats as a ledger with no baseline snapshot.
func (p *RunStartPayload) BaselineRecorded() bool {
	return p.RecordMinor >= MinorBaseline && p.Baseline != nil
}

// fieldsBuild is the tego_version member of a run_start's payload members, "" when there is none or it is not a short
// string: the build that wrote the record, for the sentence that says a newer one did. It is read for display only and
// never decides anything.
func fieldsBuild(fields []field) string {
	for _, f := range fields {
		if f.key != "tego_version" {
			continue
		}
		var s string
		if jsonv2.Unmarshal(f.val, &s) != nil || len(s) > 64 {
			return ""
		}
		return s
	}
	return ""
}

// runStartBuild is fieldsBuild of e's payload when e is a run_start, else "".
func (e *Event) runStartBuild() string {
	if e.Kind != KindRunStart || len(bytes.TrimSpace(e.Payload)) == 0 {
		return ""
	}
	fields, err := objectFields(e.Payload)
	if err != nil {
		return ""
	}
	return fieldsBuild(fields)
}
