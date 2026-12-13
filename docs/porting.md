# Porting a Go security release into `crypto/tls`

The copy at the repo root is Go's `src/crypto/tls` with import lines rewritten (`docs/design.md` §3). Porting a
new Go release is therefore "re-copy and re-test", not "merge a patch by hand". Measured on 2026-10-31
(`docs/results/port-drill.txt`): re-importing go1.27.0 over go1.27.3 took 6 s and passed the test suite with no
manual step; importing go1.26.10 (previous minor) compiled unchanged and needed one more test-only shim.

## When

- Every Go point release whose notes or vulndb entries mention `crypto/tls` (about 3 a year 2022–2026, 6 in 2026).
- Every new Go minor release (each February and August), together with the toolchain upgrade.
- `tools/tlssync/vulncheck.sh` (run it in CI, daily or weekly) fails as soon as vulndb lists a `crypto/tls` fix
  newer than `UPSTREAM`. Plain `govulncheck` can't see our copy; this script can.
- Subscribe to golang-announce (security pre-announcements give a few days' notice of the release date).

## Checklist (point release, e.g. go1.27.3 → go1.27.4) — expected effort: 1–2 hours

1. `git fetch` the Go repo: `git -C .src/go fetch origin tag go1.27.4` (any clone of
   `https://go.googlesource.com/go` works; `--filter=blob:none` is enough).
2. Branch: `git checkout -b tls-go1.27.4`.
3. Re-import: `tools/tlssync/sync.sh go1.27.4`. Our files (`nonblock*.go`, `arco_*`, shims, fuzz corpus, docs,
   tools) are kept.
4. Toolchain: set `go 1.27.4` in `go.mod`, `go mod tidy`.
5. Read what changed in Go: `git -C .src/go diff go1.27.3 go1.27.4 -- src/crypto/tls src/crypto/internal/fips140/tls12 src/crypto/internal/fips140/tls13`.
   For each change, answer two questions and write the answers in the commit message:
   - Does it touch the read path (`readRecordOrCCS`, `readFromUntil`, `Read`, `handlePostHandshakeMessage`,
     `handleKeyUpdate`), the error stickiness (`setErrorLocked`, `Temporary()`), the locks (`c.in`, `c.out`,
     `handshakeMutex`, `activeCall`), or the buffers `rawInput` / `hand` / `input`? These are what `nonblock.go`
     relies on. If yes, re-read `nonblock.go` against the new code. Also check, by reading (no test pins them):
     `handshakeContext` still holds `c.in` for the whole handshake; `HandshakeContext(context.Background())`
     starts no extra goroutine; the server sets `isHandshakeComplete` only at the very end of its handshake.
   - Does it add an import of a Go-internal package? Then `sync.sh` leaves it unresolved and the build fails:
     add a shim (same package name and API, under `internal/`) and a line to `REWRITE` in `sync.sh`.
6. `tools/tlssync/check.sh` — must print "all checks passed". It runs, in order:
   - `diff-upstream.sh`: fails if anything other than import lines and the two `NewGCMForTLS1x` lines differs
     from Go. A failure means `sync.sh` missed a rewrite, or someone edited a Go file by hand.
   - build + vet;
   - Go's `crypto/tls` test suite + our non-blocking, audit-regression and fuzz-seed tests, **with `-race`**;
   - both fuzzers for 60 s each (`check.sh 10m` for a longer run);
   - `vulncheck.sh` (module + copy).
7. If Go added a regression test for the fix, it came with the copy and runs in step 6. If the fix is relevant to a
   non-blocking server and Go's test only uses a blocking `net.Pipe`, add a non-blocking variant to
   `arco_regress_test.go` (pattern: `startNonBlockServer` + this package's client).
8. Benchmark only if step 5 found changes in the record layer or buffers (in the consumer, e.g. arco-ws's `bench/`).
9. Commit (`sync to go1.27.4` + the answers from step 5), tag `vX.Y.Z` (next patch), `go get` it in consumers,
   rebuild, deploy.

## Checklist (minor release, e.g. go1.27 → go1.28) — expected effort: 1–3 days

Same steps, plus:
- Expect new Go-internal imports (shims) and new test helpers. The go1.26 → go1.27 jump would have needed one
  test-only shim (`internal/obscuretestdata`) on top of the current set.
- Expect API additions in `crypto/tls` that use new public std APIs: build with the new toolchain only.
- Re-read the design assumptions in `docs/design.md` §3 against the new `conn.go` (temporary errors not sticky,
  handshake under `c.in` and `handshakeMutex`, `outBufPool`, `rawInput` as a `bytes.Buffer`).
- Run the consumer's full benchmark.

## Running BoGo (optional, by hand)

Go's BoGo shim (`bogo_shim_test.go`) runs BoringSSL's TLS conformance suite against the client and server. It is
skipped here because it fetches BoringSSL over the network. To run it, use Go's own instructions in that file
with `-bogo-local-dir` pointing to a BoringSSL checkout, against this package.

## CI (GitHub Actions)

`.github/workflows/check.yml`:

| Job | Runs | What |
|---|---|---|
| `check` | push / PR to `main`; manual | `check.sh 5m` on linux amd64 + arm64 (Graviton): diff vs Go, build/vet, Go suite + ours with `-race`, fuzzing, govulncheck incl. the copy |
| `security` | daily; manual | `vulncheck.sh` + `latest.sh`: red when vulndb lists a `crypto/tls` fix after `UPSTREAM` or when Go ships a newer patch of the same minor |

| `auto-sync` (`.github/workflows/auto-sync.yml`) | Mondays; manual (`force_go_version` to test) | `tools/tlssync/auto/go-sync.sh`: if Go has a newer patch of the `UPSTREAM` minor, re-imports it (steps 3-4 and 6 of the checklist: `sync.sh`, the `go` line, `check.sh`) and opens a PR with the diffstat and the check result; if `crypto/tls` did not change, a PR that only records the version. A newer Go minor is logged, not acted on |

`check` must be green before tagging. The auto-sync PR leaves step 5 (read what changed) and tagging to a human.
