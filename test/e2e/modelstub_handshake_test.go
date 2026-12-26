// SPDX-License-Identifier: AGPL-3.0-only

package e2e

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/testutil"
)

// TestModelStubServesBehindAStalledHandshake: the model stub wrapped its
// listening socket in TLS, so accept() did each client's handshake in the one thread that accepts, and a client that
// stalled its handshake (a connect that sends nothing) held every other connection behind it; under load the
// forwarder's 10 s connect bound then answered 504 "upstream unreachable". With one stalled connection open, a second
// client completes its handshake and gets an HTTP answer at once.
func TestModelStubServesBehindAStalledHandshake(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	dir := t.TempDir()
	cert, key := stubCertificate(t, dir)
	ready := filepath.Join(dir, "ready")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, py, "-I", "-B", "../workloads/model-stub/server.py", "--cert", cert, "--key", key, "--ready", ready)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	var port int
	testutil.Eventually(t, func() bool {
		b, err := os.ReadFile(ready)
		if err != nil {
			return false
		}
		port, err = strconv.Atoi(strings.TrimSpace(string(b)))
		return err == nil
	}, "the stub to say it is ready")
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	stalled, err := net.Dial("tcp", addr) // opens a connection and says nothing: no ClientHello
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stalled.Close() }()
	// No wait is needed for the stub to have accepted it: connections are accepted in the order they were made, so the
	// second client below is behind the stalled one, in the stub that held the handshake in accept().

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr,
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) //nolint:gosec // a stand-in server's own throwaway certificate
	if err != nil {
		t.Fatalf("a second client could not complete its handshake behind a stalled one: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("GET /nothing HTTP/1.1\r\nHost: stub\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	status, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.HasPrefix(status, "HTTP/1.") {
		t.Fatalf("no HTTP answer behind a stalled handshake: %q, %v", status, err)
	}
}

// stubCertificate writes a throwaway self-signed certificate for 127.0.0.1 and its key into dir.
func stubCertificate(t *testing.T, dir string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "stub"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}
