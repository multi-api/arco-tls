# Design

`arco-tls` = Go's `src/crypto/tls` at the tag in `UPSTREAM` + `nonblock.go` + shims for the Go-internal packages
that `crypto/tls` imports. This document explains the non-blocking layer, the exact diff against Go, and the
limits.

## 1. Why

An event-loop WebSocket server keeps tens of thousands of mostly idle connections per small instance. With
`crypto/tls` as is, each connection needs a goroutine blocked in `Read` (8+ KiB of stack) plus TLS read buffers
that stay allocated while idle. The older non-blocking alternative, `lesismal/llib`'s `std/crypto/tls`, is a
2021 copy of Go 1.16 with the handshake rewritten into resumable checkpoints and Go's locks removed: it misses
every Go `crypto/tls` security fix since, and removing the locks created a remote data race. The approach here
keeps Go's code unmodified and adds the non-blocking behaviour from outside it, so porting a Go release is
"re-copy and re-test" (Go's handshake code changed by +6,379/−2,092 lines between 1.16 and 1.27).

| Path | What | Origin |
|---|---|---|
| `*.go` except below | Go's `crypto/tls` | **unmodified except import lines** (section 2) |
| `nonblock.go` | the non-blocking layer | ours |
| `nonblock_test.go`, `arco_*_test.go` | non-blocking tests, audit regressions, fuzzers | ours |
| `internal/fips140/tls12`, `tls13`, `internal/fips140tls`, `internal/byteorder` | key schedule, PRF, helpers | Go, copied verbatim (import lines rewritten) |
| `internal/*/shim.go` | stand-ins for Go-internal packages | ours |
| `UPSTREAM` | the Go tag the copy comes from | written by `sync.sh` |
| `tools/tlssync/` | `sync.sh`, `check.sh`, `diff-upstream.sh`, `vulncheck.sh`, `latest.sh`, `fuzz-long.sh` | ours (`docs/porting.md`) |

## 2. How the non-blocking layer works (and the diff against Go)

The goal "same non-blocking behaviour, smallest possible diff against Go" led to **not** re-applying llib's
checkpoints. The same result is reached from outside Go's code, in one new file, `nonblock.go`:

1. **Would-block reads.** A non-blocking `Conn`'s transport is wrapped in `nbConn`. The poller hands input to
   `AppendAndRead`; `nbConn.Read` serves it to Go's record layer and, when it runs out, returns `errWouldBlock`,
   a `net.Error` with `Temporary() == true`. Go 1.27's `readRecordOrCCS` does not store temporary errors
   (`conn.go:633`, `678`), so the next `AppendAndRead` resumes where Go stopped; a partial record stays in Go's
   own `c.rawInput`. No change to Go's code. (Pinned by the tests: if Go ever makes temporary errors sticky, every
   `NonBlock*` test fails.)
2. **Handshake on a coroutine.** The handshake cannot be resumed that way (Go stores the handshake error for
   good), so it runs on its own goroutine, used as a coroutine: the poller passes it the new bytes and **waits**
   until it either needs more input or finishes, so only one of the two runs at a time, like llib's inline
   handshake. Since review 3 the wait is bounded by `NonBlockingHandshakeTimeout` (10 s for the whole handshake,
   from its first byte) and by the connection's close. (Letting the poller detach from a slow step was tried and
   dropped: plaintext pipelined behind the client's Finished could then wait for the connection's next input,
   which the fuzzer hit under CPU load.) When it finishes the goroutine exits and the
   poller reads leftover input itself (in TLS 1.3 the client usually sends its first request together with its
   Finished). Cost: one parked goroutine per connection *in the middle of a handshake* (≈1 RTT), none afterwards.
3. **Go's locks untouched.** After the handshake, reads run on the poller and writes on any goroutine, both
   through Go's own `c.in` / `c.out` locked paths. KeyUpdate replies, alerts and `closeNotify` take `c.out` as in
   upstream Go. This removes the audit's race by construction.
4. **Idle buffers released.** `ReleaseBuffers` (called through `ResetOrFreeBuffer` after each read event) drops `c.rawInput`, `c.hand` and the `c.input` reference when they hold no unread bytes, under `c.in`.
   They are ordinary GC memory (no pool, no manual free), so a use-after-free like llib #23 cannot happen.
   Go already pools its write buffer (`outBufPool`) and clears `sendBuf` after each flight.
5. **Same API as llib's `std/crypto/tls`** (`NewConn(conn, cfg, isClient, isNonBlock)`, `Append`, `AppendAndRead`,
   `ResetOrFreeBuffer`, `ResetConn`, `Session`/`SetSession`), so code written for llib or nbio changes only its
   import path. `Allocator` is accepted and ignored.

### Diff against Go `src/crypto/tls`

`tools/tlssync/diff-upstream.sh` prints every difference. Expected, and checked by CI: **import lines plus 2 call sites**:

- Import paths of Go-internal packages → `github.com/multi-api/arco-tls/internal/...` (mechanical `sed` in
  `sync.sh`).
- `cipher_suites.go`: `gcm.NewGCMForTLS12(aes.(*fipsaes.Block))` → `gcm.NewGCMForTLS12(aes)` (same for TLS13),
  and the `fipsaes` import line removed. Code outside GOROOT cannot name the internal AES block type.
- Not imported: `fipsonly/` (a FIPS-only switch package) and `defaults_boring.go` (BoringCrypto builds only).

There are **no hand-made patches** (`tools/tlssync/patches/` is empty).

### The shims (`internal/`)

Each shim keeps the package name and the exported API that `crypto/tls` uses, so only import lines change.

| Go-internal package | Shim | Notes |
|---|---|---|
| `crypto/internal/fips140/tls12`, `tls13` | Go's file, verbatim | TLS 1.2 PRF/EMS and the TLS 1.3 key schedule |
| `crypto/internal/fips140/hkdf`, `hmac` | public `crypto/hkdf`, `crypto/hmac` | panics on the errors the public API adds (cannot happen with TLS sizes) |
| `crypto/internal/fips140/aes/gcm` | public `crypto/cipher` GCM + Go's TLS nonce checks | **stricter than std**: Go enforces "record nonce strictly increasing" only in FIPS mode; the shim always does, so a nonce reuse panics instead of leaking |
| `crypto/internal/fips140`, `sha256`, `sha512` | no-op service indicator, dummy `Digest` | only feed FIPS accounting |
| `crypto/internal/boring` | `Enabled = false` | no BoringCrypto |
| `internal/cpu` | `golang.org/x/sys/cpu` | AES-GCM hardware detection works (llib's never initialised, audit finding 4) |
| `internal/godebug` | reads `GODEBUG` from the environment | `go.mod` `godebug` lines are **not** applied: an unset setting means the Go 1.27 default |
| `internal/byteorder`, `internal/fips140tls` | Go's files, verbatim | |
| test-only: `internal/testenv`, `crypto/internal/cryptotest`, `crypto/internal/rand` | reduced copies | FIPS-only reruns and BoGo skip (see results) |

Consequences, stated plainly:
- **FIPS 140-3 mode is not supported.** `GODEBUG=fips140=only` makes the public GCM refuse TLS nonces, and only
  Go's own module can be validated anyway. We don't need it. (Review 3, R3-3: in that mode every AES-GCM
  connection fails; a server recovers the panic per connection. `TestReview3FIPSOnlyGCM` shows it on demand.)
- The copy must be built with a toolchain of the **same minor version** as `UPSTREAM` (it uses 1.27 APIs such as
  `crypto/mldsa`, `crypto/hpke`, `crypto/hkdf`). `go.mod` pins the matching `go 1.27.x`.
- Everything that `crypto/tls` imports publicly (x509, ecdsa, rsa, ecdh, mlkem, aes, sha*) is the toolchain's, so
  fixes there arrive with a Go upgrade, as with any Go program.

### Cipher suite preference (`ARCO_TLS_PREFER_CHACHA20`)

Go prefers AES-GCM on CPUs with AES instructions and ChaCha20-Poly1305 elsewhere. It decides once, when the package
is initialised, from the CPU feature bits it reads through `internal/cpu`, which here is our shim. Setting
`ARCO_TLS_PREFER_CHACHA20=1` in the process environment makes the shim report "no AES instructions", so the server
prefers ChaCha20-Poly1305 (TLS 1.3 and 1.2) exactly as Go does on such hardware. Clients that don't offer ChaCha20
still get AES-GCM. Only the preference changes: `crypto/aes` keeps using the hardware. `PrefersAESGCM()` reports
the mode. No Go file changes.

Why: the AEAD state is most of a connection's TLS memory. Measured on arco-ws (5,000 idle `wss://` Pusher
connections, darwin/arm64, `GOMAXPROCS=1`, 2026-12-12):

| | AES-128-GCM (default) | ChaCha20-Poly1305 |
|---|---|---|
| AEAD state per connection (2 directions, heap profile) | 1,536 B (Go's `gcm.GCM` holds both AES key schedules + a 256 B GHASH table) | 64 B |
| Live heap per connection, whole server | 5.08 KiB | 3.24 KiB (−36 %) |
| RSS per connection | 10.6 KiB | 7.8 KiB (−26 %) |
| Seal, 64 / 256 / 1,024 B record (linux/arm64, 1 CPU) | 103 / 94 / 211 ns | 295 / 596 / 1,472 ns |

So it trades about 0.5 µs of CPU per small record for about 1.8 KiB per connection. Worth it when connections are
many and mostly idle (memory-bound nodes); not when the node is CPU-bound on large or frequent writes.

## 3. Limits and sharp edges

- **A slow `GetCertificate` blocks the poller**, as in llib: the poller waits for the handshake coroutine, at
  most `NonBlockingHandshakeTimeout` (10 s) or until the connection closes (review 3; before, as long as the
  callback ran). Keep callbacks cache-only. With autocert, issue certificates outside the handshake path (cache,
  pre-issue): first-time ACME issuance inside a handshake would stall that poller.
- **Parked handshakes cost a goroutine each** (stack ~8–16 KiB) for ≈1 RTT, plus up to
  `NonBlockingHandshakeTimeout` (10 s for the whole handshake) for clients that stall or drip-feed mid-handshake
  (slowloris). A read deadline on the transport closes those sooner. `tls.HandshakesInFlight()` exposes the count for metrics.
- Calling `Handshake`, `Read` or `Write` on a non-blocking conn **before** the first `AppendAndRead` fails the
  handshake (`errHandshakeNotDriven`) instead of blocking. A `Write` during a handshake waits for it to finish.
- `ResetRawInput` never discards buffered input (llib's did).
- `AppendAndRead(in, out)` copies `in` when it overlaps `out`: one allocation per read
  event in exchange for never overwriting unread ciphertext.
- A non-blocking **client** cannot start a handshake (handshake in blocking mode, then call `ResetConn`, which is
  supported). `ResetConn` during a non-blocking handshake is unsupported.
- A stalled handshake costs ~18.4 KiB (state + goroutine stack) until its deadline (arco-nbio `docs/risks.md` §3).
- `ReleaseBuffers` frees memory to the GC; a burst of reads allocates again (≈ record size + 512 B per read event
  that ends on a record boundary). Pusher clients send little, so this is cheap.
