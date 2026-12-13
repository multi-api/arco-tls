# arco-tls

Go's `crypto/tls`, unmodified, plus a small non-blocking layer (`nonblock.go`) so that an event-loop server
(epoll/kqueue, one poller goroutine for many connections) can terminate TLS without a goroutine per connection.

- **The TLS code is Go's.** Every file except `nonblock*.go`, `arco_*_test.go` and the shims in `internal/` is
  Go's `src/crypto/tls` at the tag in [`UPSTREAM`](UPSTREAM), with only import lines changed (plus two call
  sites that name an internal AES type). `tools/tlssync/diff-upstream.sh` proves it on every CI run.
- **Go's locks and record layer are untouched.** Reads run on the poller, writes on any goroutine, both
  through Go's own locked paths. The handshake runs on a short-lived goroutine used as a coroutine and exits
  when the handshake ends.
- **Kept in step with Go.** CI turns red within a day of a Go point release; porting one is
  `tools/tlssync/sync.sh <tag>` + `tools/tlssync/check.sh` (see [docs/porting.md](docs/porting.md)).

Used by [Arco Cloud](https://arcocloud.app)'s WebSocket server (Pusher protocol). Until December 2026 this code
lived in [multi-api/arco-nbio](https://github.com/multi-api/arco-nbio) (`crypto/tls/`), a fork of
`lesismal/nbio`; it was moved here, with its history, so that users don't depend on nbio, which upstream has
deprecated. The reviews, audit regressions and benchmarks of that period are in arco-nbio's `docs/`.

## Use

```
go get github.com/multi-api/arco-tls
```

```go
import tls "github.com/multi-api/arco-tls"
```

The package is a drop-in for `crypto/tls` (same types and functions). The non-blocking API, for a server
that owns the socket and its poller:

```go
// Accepted connection, before any byte is read. Non-blocking mode.
tc := tls.NewConn(rawConn, cfg, false /* isClient */, true /* nonBlock */)

// On every readable event, hand the bytes you read to the TLS conn; out
// receives decrypted application data. 0 bytes and a nil error mean "need
// more input". Call again with in == nil until it returns 0 bytes.
_, n, err := tc.AppendAndRead(in, out)
for n > 0 && err == nil {
	use(out[:n])
	_, n, err = tc.AppendAndRead(nil, out)
}

// When the read event is done, before reusing `in`: copy any unconsumed
// input out of it and release read buffers that hold no data.
tc.ResetOrFreeBuffer()

// Writes (from any goroutine) are ordinary tc.Write calls.
```

- `tls.HandshakesInFlight()` counts handshakes that are parked waiting for input (one goroutine each).
- `tls.NonBlockingHandshakeTimeout` (10 s) bounds a handshake from its first byte.
- `Config.GetCertificate` runs while the poller waits: keep it cache-only.
- `ARCO_TLS_PREFER_CHACHA20=1` in the environment (read at startup) makes the server prefer ChaCha20-Poly1305:
  ~1.8 KiB less memory per connection, ~0.5 µs more CPU per small record. Off by default. See
  [docs/design.md](docs/design.md#cipher-suite-preference-arco_tls_prefer_chacha20).

The full contract, limits and sharp edges are in [docs/design.md](docs/design.md).

## Requirements

- A Go toolchain of the **same minor version** as `UPSTREAM` (go1.27.x today): the copy uses that release's
  public crypto APIs (`crypto/mlkem`, `crypto/hpke`, `crypto/mldsa`, …).
- FIPS 140-3 mode is not supported (only Go's own module can be validated).
- `GODEBUG` settings are read from the environment only; `godebug` lines in your `go.mod` are not applied to
  this copy.

## Maintenance

| What | Where |
|---|---|
| Port a Go release | [docs/porting.md](docs/porting.md) |
| Diff against Go, tests with `-race`, fuzzing, govulncheck of the copy | `tools/tlssync/check.sh` |
| CI | `.github/workflows/check.yml`: on push/PR (amd64 + arm64) and daily (vulndb + "newer Go patch out?") |

## License

BSD-3-Clause, the same as Go. Go's files keep "Copyright The Go Authors"; see [LICENSE](LICENSE).
