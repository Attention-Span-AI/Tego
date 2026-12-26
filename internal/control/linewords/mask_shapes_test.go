// SPDX-License-Identifier: AGPL-3.0-only

package linewords

import (
	"strings"
	"testing"
)

// fake is n characters of one filler character, so a fixture is built here and no secret-looking literal sits in
// the source (the public cut's scanner reads source text).
func fake(c string, n int) string { return strings.Repeat(c, n) }

// begin is the start of a private key's first line, apart from the rest for the same reason.
const begin = "-----BEGIN "

// TestMaskTokenShapes: each known vendor shape is hidden wherever it stands in a command line, and its prefix stays
// so a person can tell what kind of credential it was.
func TestMaskTokenShapes(t *testing.T) {
	jwtPart := "eyJ" + fake("a", 12)
	cases := []struct{ name, secret, keep string }{
		{"github fine-grained", "github_pat_" + fake("A", 22) + "_" + fake("b", 59), "gith"},
		{"gitlab", "glpat-" + fake("x", 20), "glpa"},
		{"stripe live secret", "sk_live_" + fake("Z", 24), "sk_l"},
		{"stripe live restricted", "rk_live_" + fake("Z", 24), "rk_l"},
		{"npm", "npm_" + fake("q", 36), "npm_"},
		{"hugging face", "hf_" + fake("k", 34), "hf_k"},
		{"google oauth", "ya29." + fake("w", 40), "ya29"},
		{"jwt", jwtPart + "." + jwtPart + "." + fake("s", 20), "eyJa"},
		{"sendgrid", "SG." + fake("m", 22) + "." + fake("n", 43), "SG.m"},
		{"digitalocean", "dop_v1_" + fake("a", 64), "dop_"},
		{"npm, longer", "npm_" + fake("q", 48), "npm_"},
		{"sendgrid, longer", "SG." + fake("m", 30) + "." + fake("n", 60), "SG.m"},
		{"digitalocean, longer", "dop_v1_" + fake("a", 80), "dop_"},
		{"slack app", "xapp-1-" + fake("A", 11) + "-" + fake("1", 13) + "-" + fake("f", 30), "xapp"},
	}
	for _, c := range cases {
		for _, line := range []string{"export X=" + c.secret, "curl -d '" + c.secret + "' https://example.com", c.secret} {
			got := MaskNow(line)
			if strings.Contains(got, c.secret) || strings.Contains(got, c.secret[len(c.keep):]) {
				t.Errorf("%s: secret shown: %q -> %q", c.name, line, got)
			}
			if !strings.Contains(got, c.keep+"••••") {
				t.Errorf("%s: want the prefix %q kept: %q -> %q", c.name, c.keep, line, got)
			}
		}
	}
}

// TestMaskSlackWebhook: the path of an incoming webhook is the credential; the host stays readable.
func TestMaskSlackWebhook(t *testing.T) {
	secret := "T" + fake("A", 10) + "/B" + fake("C", 10) + "/" + fake("d", 24)
	got := MaskNow("curl -X POST https://hooks.slack.com/services/" + secret + " -d @msg.json")
	if strings.Contains(got, secret) || strings.Contains(got, fake("d", 24)) {
		t.Errorf("webhook path shown: %s", got)
	}
	if !strings.Contains(got, "https://hooks.slack.com/services/••••") || !strings.Contains(got, "-d @msg.json") {
		t.Errorf("webhook host or the rest of the line lost: %s", got)
	}
}

// TestMaskAWSSecretKey: the 40-character secret after its name is hidden, in an env assignment, an ini line and the
// JSON the AWS tools print.
func TestMaskAWSSecretKey(t *testing.T) {
	secret := fake("a", 20) + "/" + fake("B", 19)
	for _, line := range []string{
		"AWS_SECRET_ACCESS_KEY=" + secret + " aws s3 ls",
		"aws_secret_access_key = " + secret,
		`{"SecretAccessKey": "` + secret + `"}`,
	} {
		got := MaskNow(line)
		if strings.Contains(got, secret) || strings.Contains(got, fake("B", 19)) {
			t.Errorf("secret key shown: %q -> %q", line, got)
		}
	}
}

// TestMaskPEMPrivateKey: the body of a private key block is hidden whether its lines are real or the two characters
// backslash n (a key passed inside a quoted command), even when the block is cut short.
func TestMaskPEMPrivateKey(t *testing.T) {
	body := fake("QUJD", 16)
	for _, kind := range []string{"", "RSA ", "OPENSSH ", "EC "} {
		head, foot := begin+kind+"PRIVATE KEY-----", "-----END "+kind+"PRIVATE KEY-----"
		for _, in := range []string{
			"echo '" + head + "\n" + body + "\n" + body + "\n" + foot + "' > k && chmod 600 k",
			"echo \"" + head + `\n` + body + `\n` + foot + `" > k`,
			"echo " + head + " " + body, // no footer: cut short
		} {
			got := MaskNow(in)
			if strings.Contains(got, "QUJD") {
				t.Errorf("%q: key body shown: %q", kind, got)
			}
			if !strings.Contains(got, head) {
				t.Errorf("%q: header lost: %q", kind, got)
			}
		}
	}
	if got := MaskNow("echo ok && echo '" + begin + "PRIVATE KEY-----" + "' | wc -c"); strings.Contains(got, "••••") {
		t.Errorf("a mention of the header with no body was masked: %q", got)
	}
}

// TestMaskEmptyURLUserAndKeyHeaderLines: the mask reads credshape's shapes, so a Redis URL with an empty user and a
// private key block with RFC 1421 or OpenPGP header lines are hidden as the run's filter leaves them out.
func TestMaskEmptyURLUserAndKeyHeaderLines(t *testing.T) {
	pw, body := fake("p", 12), fake("QUJD", 16)
	if got := MaskNow("redis-cli -u redis://:" + pw + "@cache:6379 ping"); strings.Contains(got, pw) || !strings.Contains(got, "@cache:6379 ping") {
		t.Errorf("redis URL: %q", got)
	}
	for _, in := range []string{
		"echo '" + begin + "RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123ABCD\n\n" + body + "\n-----END RSA PRIVATE KEY-----'",
		"echo \"" + begin + "PGP PRIVATE KEY BLOCK-----\\nVersion: GnuPG v2\\n\\n" + body + "\"",
	} {
		if got := MaskNow(in); strings.Contains(got, "QUJD") || !strings.Contains(got, "PRIVATE KEY") {
			t.Errorf("key body shown or header lost: %q", got)
		}
	}
}

// TestMaskKeepsLookAlikes: text that has the alphabet of a token but not its vendor prefix and length stays as written.
func TestMaskKeepsLookAlikes(t *testing.T) {
	for _, s := range []string{
		"git show 4f74d9d40a7f1d8035d1234f77b3e1c2a9b8c7d6",
		"id 550e8400-e29b-41d4-a716-446655440000",
		"sha256:" + fake("ab", 32),
		"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==",
		"/home/u/.cache/npm_" + fake("a", 12) + "/glpat-notes.txt",
		"cp eyJhbGciOiJIUzI1NiJ9 ./a.b",
		"echo chf_" + fake("k", 34),
		"sk_live_ is the prefix of a Stripe key; hf_ and ya29. likewise",
		"file github_pat_short and SG.x.y and dop_v1_abc and xapp-1-x",
		"npm_" + fake("a", 30) + "_x",
		"SG." + fake("m", 10) + "." + fake("n", 20),
		"dop_v1_" + fake("a", 40),
	} {
		if got := MaskNow(s); got != s {
			t.Errorf("changed ordinary text:\n in: %s\nout: %s", s, got)
		}
	}
}
