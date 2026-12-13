// Copyright 2026 The arco-tls Authors. BSD-style license (same as Go).

package tls

import (
	stdtls "crypto/tls"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/multi-api/arco-tls/internal/cpu"
)

// TestPreferChaCha20 runs itself again with ARCO_TLS_PREFER_CHACHA20=1 (it is
// read when the process starts) and checks there that a standard client which
// prefers AES-GCM gets ChaCha20-Poly1305 in TLS 1.3 and 1.2, and that a client
// offering only AES-GCM still connects with it.
func TestPreferChaCha20(t *testing.T) {
	if os.Getenv("ARCO_TLS_CHACHA_CHILD") == "" {
		if cpu.PreferChaCha20 {
			t.Skip("the parent process already runs with " + cpu.PreferChaCha20Env)
		}
		cmd := exec.Command(os.Args[0], "-test.run", "^TestPreferChaCha20$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), "ARCO_TLS_CHACHA_CHILD=1", cpu.PreferChaCha20Env+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestPreferChaCha20") {
			t.Fatalf("child: %v\n%s", err, out)
		}
		return
	}
	if !cpu.PreferChaCha20 || PrefersAESGCM() {
		t.Fatalf("PreferChaCha20=%v PrefersAESGCM=%v with %s=1", cpu.PreferChaCha20, PrefersAESGCM(), cpu.PreferChaCha20Env)
	}
	base := testConfigServer.Clone()
	base.MinVersion, base.MaxVersion, base.CipherSuites, base.CurvePreferences = 0, 0, nil, nil
	dial := func(t *testing.T, cc *stdtls.Config) stdtls.ConnectionState {
		t.Helper()
		s := startNonBlockServer(t, base, 4096, nil)
		c, err := stdtls.Dial("tcp", s.ln.Addr().String(), cc)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.ConnectionState()
	}
	for _, tc := range []struct {
		name string
		max  uint16
		only []uint16
		want string // in the negotiated suite's name
	}{
		{"TLS 1.3", stdtls.VersionTLS13, nil, "CHACHA20_POLY1305"},
		{"TLS 1.2", stdtls.VersionTLS12, nil, "CHACHA20_POLY1305"},
		{"TLS 1.2 AES only", stdtls.VersionTLS12, []uint16{stdtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			stdtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}, "AES_128_GCM"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cc := stdClientConfig()
			cc.MaxVersion, cc.CipherSuites = tc.max, tc.only
			if name := stdtls.CipherSuiteName(dial(t, cc).CipherSuite); !strings.Contains(name, tc.want) {
				t.Fatalf("suite %s, want %s", name, tc.want)
			}
		})
	}
}
