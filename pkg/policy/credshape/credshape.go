// SPDX-License-Identifier: AGPL-3.0-only

package credshape

import (
	"regexp"
	"slices"
	"strings"
)

// exactNames are variables that hold a credential by the convention of the tool that reads them, where the name has no
// suffix of nameSuffixes: PostgreSQL's and MySQL's client password, redis-cli's, Bitwarden's session, npm's auth
// setting, Rails' secret, Docker's and Composer's JSON with registry logins, Neo4j's user/password, the request headers
// Claude Code and OpenTelemetry exporters send (they carry an Authorization header), and the bare words a script uses.
var exactNames = []string{
	"PGPASSWORD", "MYSQL_PWD", "REDISCLI_AUTH", "BW_SESSION", "NPM_CONFIG__AUTH", "SECRET_KEY_BASE",
	"DOCKER_AUTH_CONFIG", "COMPOSER_AUTH", "NEO4J_AUTH", "ANTHROPIC_CUSTOM_HEADERS", "OTEL_EXPORTER_OTLP_HEADERS",
	"OTEL_EXPORTER_OTLP_TRACES_HEADERS", "OTEL_EXPORTER_OTLP_METRICS_HEADERS", "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
	"TOKEN", "SECRET", "PASSWORD", "PASSWD", "APIKEY",
}

// namePrefixes start, before a part of their own, the names of variables that hold a credential: 1Password's session
// tokens (OP_SESSION_<account>), Claude Code's Bedrock API key (AWS_BEARER_TOKEN_BEDROCK), Terraform's per-host tokens
// (TF_TOKEN_<host>), Poetry's per-repository tokens (POETRY_PYPI_TOKEN_<repo>), and .NET's connection strings
// (ConnectionStrings__<name>).
var namePrefixes = []string{"OP_SESSION_", "AWS_BEARER_TOKEN_", "TF_TOKEN_", "POETRY_PYPI_TOKEN_", "CONNECTIONSTRINGS__"}

// nameSuffixes end, after a prefix of their own, the names of variables that hold a credential: GITHUB_TOKEN,
// AWS_SECRET_ACCESS_KEY, ANTHROPIC_API_KEY, DOCKER_PASSWORD, GITHUB_PAT, SYSTEM_ACCESSTOKEN, DB_PWD,
// AZURE_STORAGE_CONNECTION_STRING and the like. A plural (MAX_TOKENS) and a name that only starts with a word
// (TOKENIZERS_PARALLELISM, KEYBOARD_LAYOUT) are not credentials.
var nameSuffixes = []string{
	"_TOKEN", "_AUTHTOKEN", "_ACCESSTOKEN", "_SECRET", "_KEY", "_APIKEY", "_PASSWORD", "_PASSWD", "_PASS", "_PWD",
	"_PASSPHRASE", "_PAT", "_JWT", "_CREDENTIAL", "_CREDENTIALS", "_CONNECTION_STRING", "_CONNECTIONSTRING",
}

// camelSuffix ends, in the name's own case, a camelCase name that holds a credential: Gradle's project properties
// (ORG_GRADLE_PROJECT_signingPassword, ORG_GRADLE_PROJECT_ossrhToken, ORG_GRADLE_PROJECT_signingKey). A word is one
// after a lowercase letter or a digit; Key alone is too common a word (cacheKey, sortKey) and counts only after the
// words that make it a secret.
var camelSuffix = regexp.MustCompile(`(?:[a-z0-9](?:Password|Passwd|Passphrase|Secret|Token)|(?:[Ss]igning|[Pp]rivate|[Ss]ecret|[Aa]ccess|[Aa]pi)Key)$`)

// publicSuffix ends a name whose value is meant to be shown: a public key (SSH_PUBLIC_KEY, GPG_PUBLIC_KEY).
const publicSuffix = "_PUBLIC_KEY"

// Name reports whether a variable's name marks a credential, compared without regard to case: one of exactNames, a
// name that starts with one of namePrefixes, or one that ends in one of nameSuffixes after a prefix of its own that is
// not only underscores (so .NET's Database__Password is one), unless it names a public key; and, in its own case, a
// camelCase name that ends in camelSuffix.
func Name(name string) bool {
	u := strings.ToUpper(name)
	if slices.Contains(exactNames, u) {
		return true
	}
	if strings.HasSuffix(u, publicSuffix) {
		return false
	}
	for _, p := range namePrefixes {
		if len(u) > len(p) && strings.HasPrefix(u, p) {
			return true
		}
	}
	for _, s := range nameSuffixes {
		if strings.HasSuffix(u, s) && strings.Trim(u[:len(u)-len(s)], "_") != "" {
			return true
		}
	}
	return camelSuffix.MatchString(name)
}

// Tokens are well-known credential formats. Each is anchored on the vendor's prefix and its alphabet, and on a minimum
// length, so ordinary text (a commit hash, a UUID, a base64 chunk, a path) does not match; a length is a lower bound,
// capped so a pattern cannot run away, because a vendor may lengthen a token. A secret in a shape not listed here is
// not recognised. Where each comes from: github_pat_, the Stripe keys, npm_ and the private key block are the tree's
// own deny patterns (tools/oss/deny-patterns.txt); the others are the prefix as the vendor publishes it, and their
// lengths are lower bounds observed, not specified by the vendor.
//
//	sk-             OpenAI and Anthropic keys
//	gh[pousr]_      GitHub tokens
//	github_pat_     GitHub fine-grained tokens
//	glpat-          GitLab personal access tokens
//	[rs]k_live_     Stripe live secret and restricted keys
//	npm_            npm tokens
//	hf_             Hugging Face tokens
//	ya29.           Google OAuth access tokens
//	eyJ.eyJ.        JSON Web Tokens (RFC 7519: a base64url JSON object starts eyJ)
//	SG.             SendGrid keys
//	dop_v1_         DigitalOcean tokens
//	xox[abpr]-      Slack tokens; xapp- is a Slack app-level token
//	AKIA, AIza      AWS access key ids, Google API keys
var Tokens = []string{
	`sk-[A-Za-z0-9_-]{16,}`,
	`gh[pousr]_[A-Za-z0-9]{20,}`,
	`github_pat_[A-Za-z0-9_]{60,}`,
	`glpat-[A-Za-z0-9_-]{20,}`,
	`[rs]k_live_[0-9a-zA-Z]{24,}`,
	`npm_[A-Za-z0-9]{36,128}`,
	`hf_[A-Za-z0-9]{34,}`,
	`ya29\.[0-9A-Za-z_-]{30,}`,
	`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`,
	`SG\.[A-Za-z0-9_-]{22,64}\.[A-Za-z0-9_-]{43,128}`,
	`dop_v1_[a-f0-9]{64,128}`,
	`xox[abpr]-[A-Za-z0-9-]{10,}`,
	`xapp-[0-9]-[A-Za-z0-9]{8,}-[0-9]{8,}-[A-Za-z0-9]{20,}`,
	`AKIA[0-9A-Z]{16}`,
	`AIza[0-9A-Za-z_-]{30,}`,
}

// PrivateKeyHeader is a PEM private key's first line (RFC 7468) and PrivateKeyFooter its last, as regular expressions.
const (
	PrivateKeyHeader = `-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`
	PrivateKeyFooter = `-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`
)

// SlackWebhookHost and SlackWebhookPath are a Slack incoming webhook's URL: the three path parts after /services/ are
// the credential.
const (
	SlackWebhookHost = `hooks\.slack\.com/services/`
	SlackWebhookPath = `T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}`
)

// PrivateKeyLead is what may stand between a PEM private key's header and its base64 body: line breaks, as written or
// escaped as backslash n inside quotes, and the header lines of RFC 1421 or OpenPGP (Proc-Type:, DEK-Info:, Version:,
// Comment:). Base64 holds no colon, so a body is never read as a header line; a header's value is matched lazily, so
// in a text whose line breaks became spaces the body after it is not taken for part of the value.
const PrivateKeyLead = `(?:\s|\\[nr])*(?:[A-Za-z][A-Za-z0-9-]*:[^\n\\]*?(?:\s|\\[nr])+)*`

// URLUser and URLPassword are a URL's user part and the password after it (scheme://user:password@host). The user may
// be empty, as in the usual Redis URL redis://:password@host.
const (
	URLUser     = `://[^/\s:@]*:`
	URLPassword = `[^@\s/]+`
)

// valueShapes are the whole values Value recognises: one token, a private key block (its header and lead, then at
// least 16 characters of base64, so a value that only names the header is not one), a URL that carries a password,
// and a Slack webhook URL.
var valueShapes = regexp.MustCompile(`^(?:` + strings.Join([]string{
	`(?:` + strings.Join(Tokens, `|`) + `)$`,
	PrivateKeyHeader + PrivateKeyLead + `[A-Za-z0-9+/=]{16,}`,
	`[A-Za-z][A-Za-z0-9+.-]*` + URLUser + URLPassword + `@`,
	`https?://` + SlackWebhookHost + SlackWebhookPath,
}, `|`) + `)`)

// Value reports whether a variable's whole value, spaces around it ignored, has the shape of a credential: one of
// Tokens, a PEM private key, a URL with a password or a Slack webhook. A value that only contains a token among other
// text is not one (a PATH entry can be named like a token).
func Value(value string) bool {
	return valueShapes.MatchString(strings.TrimSpace(value))
}
