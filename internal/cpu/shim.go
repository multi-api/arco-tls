// Copyright 2026 The arco-tls Authors. BSD-style license (same as Go).
//
// Shim: stands in for a Go-internal package that code outside GOROOT cannot
// import. It keeps the package name and the exported API that crypto/tls uses,
// so the import rewrite in tools/tlssync/sync.sh is the only change needed in
// Go's files. See docs/porting.md.

// Package cpu replaces internal/cpu with golang.org/x/sys/cpu. Only the
// feature bits crypto/tls reads (AES-GCM hardware support) are exposed.
//
// The bits are copies: changing them changes only what crypto/tls's cipher
// suite preference sees, never which AES implementation the toolchain's
// crypto/aes uses.
package cpu

import (
	"os"

	"golang.org/x/sys/cpu"
)

var (
	X86   = cpu.X86
	ARM64 = cpu.ARM64
	S390X = cpu.S390X
)

// PreferChaCha20Env is the environment variable that, set to "1" when the
// process starts, makes crypto/tls prefer ChaCha20-Poly1305 over AES-GCM, as
// it does on hardware without AES instructions. See docs/design.md, "Cipher
// suite preference": it trades CPU per record for memory per connection.
const PreferChaCha20Env = "ARCO_TLS_PREFER_CHACHA20"

// PreferChaCha20 reports whether PreferChaCha20Env was "1" at startup.
var PreferChaCha20 = os.Getenv(PreferChaCha20Env) == "1"

func init() {
	if PreferChaCha20 {
		// crypto/tls derives hasAESGCMHardwareSupport from these bits when its
		// package is initialised, which happens after this one.
		X86.HasAES = false
		ARM64.HasAES = false
		S390X.HasAES = false
	}
}
