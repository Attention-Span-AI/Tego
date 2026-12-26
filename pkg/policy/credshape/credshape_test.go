// SPDX-License-Identifier: AGPL-3.0-only

package credshape

import (
	"strings"
	"testing"
)

// fake is n characters of one filler character, so a fixture is built here and no secret-looking literal sits in the
// source (the public cut's scanner reads source text).
func fake(c string, n int) string { return strings.Repeat(c, n) }

// begin is the start of a private key's first line, apart from the rest for the same reason.
const begin = "-----BEGIN "

// TestNameMarksCredentials: the brief's names, the suffixes after a prefix of their own, the exact tool names and the
// 1Password session prefix match, in any case.
func TestNameMarksCredentials(t *testing.T) {
	for _, name := range []string{
		"GITHUB_TOKEN", "GH_TOKEN", "NPM_TOKEN", "PYPI_TOKEN", "HF_TOKEN", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
		"DOCKER_PASSWORD", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "CODEX_API_KEY",
		"STRIPE_SECRET", "DB_PASSWD", "GOOGLE_APPLICATION_CREDENTIALS", "SERVICE_CREDENTIAL", "GOOGLE_APIKEY",
		"SMTP_PASS", "SIGNING_KEY", "PGPASSWORD", "MYSQL_PWD", "REDISCLI_AUTH", "BW_SESSION", "NPM_CONFIG__AUTH",
		"npm_config__authToken", "OP_SESSION_my", "PASSWORD", "TOKEN", "github_token", "Db_Password",
		"REGISTRY_AUTHTOKEN", "GPG_PASSPHRASE",
		// Model providers, CI, registries and app frameworks whose names end otherwise.
		"AWS_BEARER_TOKEN_BEDROCK", "SYSTEM_ACCESSTOKEN", "GITHUB_PAT", "AZURE_DEVOPS_EXT_PAT", "CI_JOB_JWT",
		"TF_TOKEN_app_terraform_io", "POETRY_PYPI_TOKEN_PYPI", "SECRET_KEY_BASE", "DOCKER_AUTH_CONFIG", "COMPOSER_AUTH",
		"NEO4J_AUTH", "APIKEY", "ANTHROPIC_CUSTOM_HEADERS", "OTEL_EXPORTER_OTLP_HEADERS", "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
		"AZURE_STORAGE_CONNECTION_STRING", "DB_PWD", "ORACLE_PWD", "NPM_CONFIG__AUTHTOKEN",
		// .NET's section separator before the suffix, and its connection strings.
		"Database__Password", "Jwt__Secret", "Smtp__Password", "ConnectionStrings__Default",
		// Gradle's camelCase project properties.
		"ORG_GRADLE_PROJECT_signingPassword", "ORG_GRADLE_PROJECT_ossrhToken", "ORG_GRADLE_PROJECT_signingKey",
		"ORG_GRADLE_PROJECT_mavenCentralPassword", "apiKey", "clientSecret",
	} {
		if !Name(name) {
			t.Errorf("Name(%q) = false, want true", name)
		}
	}
}

// TestNameLeavesOrdinaryNames lists the false-positive cases: names that hold a credential word somewhere other than
// at the end after a prefix (KEYBOARD_LAYOUT, TOKENIZERS_PARALLELISM), a plural (MAX_TOKENS), a word that ends in the
// letters without the underscore (MONKEY, HOTKEY, BYPASS, ASKPASS), a suffix alone or after an underscore only (_KEY,
// __TOKEN), a public key (SSH_PUBLIC_KEY), and the session and agent variables every desktop sets.
func TestNameLeavesOrdinaryNames(t *testing.T) {
	for _, name := range []string{
		"KEYBOARD_LAYOUT", "TOKENIZERS_PARALLELISM", "TOKENIZER_PATH", "MAX_TOKENS", "ANTHROPIC_MAX_TOKENS",
		"MONKEY", "HOTKEY", "LESSKEY", "KEYTIMEOUT", "XKB_DEFAULT_LAYOUT", "SSH_AUTH_SOCK", "GPG_AGENT_INFO",
		"GIT_ASKPASS", "SSH_ASKPASS", "SUDO_ASKPASS", "NO_BYPASS", "PASSWORD_STORE_DIR", "SECRETS_DIR",
		"PYTHON_KEYRING_BACKEND", "AWS_ACCESS_KEY_ID", "AWS_REGION", "AWS_PROFILE", "KUBECONFIG", "XDG_SESSION_TYPE",
		"SSH_PUBLIC_KEY", "gpg_public_key", "_KEY", "__TOKEN", "KEY", "OP_SESSION_", "PATH", "HOME", "OLDPWD", "PWD", "TERM", "LANG", "",
		// Beside the longer lists: a prefix alone, a name that only starts like an exact one, and the ordinary
		// neighbours of each new ending.
		"AWS_BEARER_TOKEN_", "TF_TOKEN_", "TF_LOG", "POETRY_PYPI_TOKEN_", "POETRY_VIRTUALENVS_IN_PROJECT", "ConnectionStrings__",
		"SECRET_KEY_BASE_DUMMY", "DOCKER_CONFIG", "DOCKER_HOST", "COMPOSER_HOME", "NEO4J_HOME", "APIKEY_FILE",
		"OTEL_EXPORTER_OTLP_ENDPOINT", "ANTHROPIC_MODEL", "CLAUDE_CODE_USE_BEDROCK", "DB_CONNECTION_TIMEOUT", "GOPATH",
		"MANPATH", "XDG_DATA_DIRS", "__PWD", "___PAT", "Logging__LogLevel__Default", "Database__Host",
		"ORG_GRADLE_PROJECT_version", "ORG_GRADLE_PROJECT_signingKeyId", "cacheKey", "sortKey", "publicKey",
		"npm_package_config_port", "MAX_TOKENS_PER_MINUTE",
	} {
		if Name(name) {
			t.Errorf("Name(%q) = true, want false", name)
		}
	}
}

// TestValueMarksCredentialShapes: a whole value that is one vendor token, a private key block, a URL with a password or
// a Slack webhook matches, spaces around it ignored.
func TestValueMarksCredentialShapes(t *testing.T) {
	jwtPart := "eyJ" + fake("a", 12)
	for _, v := range []string{
		"sk-ant-api03-" + fake("A", 40),
		"ghp_" + fake("a", 36),
		"github_pat_" + fake("A", 22) + "_" + fake("b", 59),
		"glpat-" + fake("x", 20),
		"npm_" + fake("q", 36),
		"hf_" + fake("k", 34),
		jwtPart + "." + jwtPart + "." + fake("s", 20),
		"AKIA" + fake("Q", 16),
		"  ghp_" + fake("a", 36) + "\n",
		begin + "OPENSSH PRIVATE KEY-----\n" + fake("b", 64) + "\n-----END OPENSSH PRIVATE KEY-----\n",
		begin + "PRIVATE KEY-----\\n" + fake("c", 32),
		"postgres://app:" + fake("p", 12) + "@db.internal:5432/app",
		"http://proxyuser:" + fake("p", 8) + "@proxy:3128",
		"redis://:" + fake("p", 12) + "@cache:6379/0",
		"rediss://:" + fake("p", 12) + "@cache:6380",
		begin + "RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123ABCD\n\n" + fake("e", 64) + "\n",
		begin + "PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\nComment: a key\n\n" + fake("f", 64) + "\n",
		begin + "PGP PRIVATE KEY BLOCK-----\\nVersion: GnuPG v2\\n\\n" + fake("g", 64),
		"https://hooks.slack.com/services/T" + fake("A", 10) + "/B" + fake("C", 10) + "/" + fake("d", 24),
	} {
		if !Value(v) {
			t.Errorf("Value(%q) = false, want true", v)
		}
	}
}

// TestValueLeavesOrdinaryValues lists the false-positive cases: a token shape inside a longer value (a PATH folder, a
// sentence), a commit hash, a UUID, base64 text, a URL with a user but no password or a port, a private key header with
// no body, a too-short token, and the ordinary values of a desktop session.
func TestValueLeavesOrdinaryValues(t *testing.T) {
	for _, v := range []string{
		"/usr/local/bin:/home/u/sk-learn-" + fake("a", 20) + "/bin:/usr/bin",
		"/home/u/ghp_" + fake("a", 36),
		"use ghp_" + fake("a", 36) + " here",
		"3f2c" + fake("a", 36),
		"123e4567-e89b-12d3-a456-426614174000",
		fake("QUJD", 16),
		"ssh://git@github.com:22/org/repo.git",
		"postgres://localhost:5432/app",
		"https://example.com/a:b",
		begin + "PRIVATE KEY-----",
		begin + "RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123ABCD\n",
		"redis://localhost:6379/0",
		"redis://:@cache:6379",
		"redis://cache",
		"sk-short",
		"ghp_" + fake("a", 8),
		"rs=0:di=01;34:ln=01;36:*.tar=01;31",
		"xterm-256color", "en_US.UTF-8", "/run/user/1000/keyring/ssh", "1", "",
	} {
		if Value(v) {
			t.Errorf("Value(%q) = true, want false", v)
		}
	}
}
