# Code review and upstream maintenance register

Review date: 2026-09-19. Initial review baseline: `third/ssh/commit.txt`, x/crypto
`v0.55.0`, commit `f44d03d253a1503e51b059ca880867c51d878242`. Current vendored
revision: x/crypto `v0.59.0`, commit `6c966a7517bfc4fa0f268afb1fe663013ed932a5`
(synchronized 2026-12-01; see the record below).

This register separates first-party repairs from findings retained in vendored
code. The initial review was source-based, not a claim that every reported
scenario had been reproduced. The changes below do not modify `third/ssh`, its
local patches, tests, fixtures, or version metadata.

## Vendored findings — not fixed by this repair

| ID | Status at checked revision | Location and finding | Evidence required at next synchronization |
| --- | --- | --- | --- |
| SSH-UP-001 | Open at x/crypto `v0.59.0` (checked 2026-12-01, source inspection) | `third/ssh/handshake.go`, `handshakeTransport.readLoop`; `third/ssh/server.go`, `NewServerConn`: delivery into the bounded `incoming` queue (`chanSize` 16) can remain blocked after authentication fails. Closing the socket does not unblock the Go channel send in `readLoop`; the read and key-exchange goroutines can remain alive. Unchanged in the `v0.55.0..v0.59.0` diff. | Verify that shutdown interrupts queued delivery and that failed authentication terminates the handshake goroutines, including a full incoming queue. Inspect the caller's error cleanup as well as transport shutdown. |
| SSH-UP-002 | Partially addressed at x/crypto `v0.59.0` (checked 2026-12-01); remaining path open | `third/ssh/channel.go`, `channel.handlePacket`: at `v0.59.0` messages other than open confirm/failure are dropped on unestablished channels, unexpected message types on established channels return an error that tears down the mux (`TestChannelBogusMessageTearsDownMux`, `TestChannelUndecided*`, `TestChannelRejectedInboundDropsTraffic`), and request success/failure replies are dropped unless a request is pending. Remaining: `ch.incomingRequests <- &req` and the open confirm/failure `ch.msg <- msg` sends are still blocking; a peer that floods channel requests on a channel whose application does not consume them can still stall the mux read loop. `fakessh` drains accepted channel requests with `ssh.DiscardRequests` (`ssh.go`). | Verify message-type validation before channel routing, rejection of unsupported channel-stage messages, and bounded shutdown when the peer closes, including a full `incomingRequests` queue. |

Both findings are availability/resource-lifecycle risks. The first-party TCP
deadlines and cleanup changes below **do not unblock these internal Go channel
sends** and must not be recorded as fixes for them. No upstream issue, advisory,
or fixed release is asserted without checking a corresponding source.

### Required synchronization record

For every upstream synchronization, update each row above and append a record
containing:

- previous and target upstream tag/commit, plus check date;
- each finding's status: open, fixed with evidence, not applicable with reason,
  or not verified;
- the relevant upstream change and the resulting local source behavior;
- targeted regression commands/results, runtime/platform, and untested cases;
- whether import rewrites and local feature patches remain intact, and what
  action is still needed.

Recheck previously fixed entries too: local patch merging can reintroduce a
problem. General test success alone does not close an entry. See
[`third/AGENTS.md`](../third/AGENTS.md) for synchronization rules.

### Synchronization record — 2026-12-01

- Previous and target: `v0.55.0` (`f44d03d2`) → `v0.59.0`
  (`6c966a75`), `ssh/` plus `internal/poly1305` and `internal/testenv`; the two
  internal packages have no upstream change in this range. Check date 2026-12-01.
- SSH-UP-001: open, unchanged upstream. SSH-UP-002: partially addressed
  upstream; the blocking `incomingRequests`/`ch.msg` sends remain open. No
  downstream patch was added for either finding. See the table above for the
  source evidence.
- Relevant upstream changes in the merged local tree: CBC EtM MAC handling and
  padding checks in `cipher.go` (local hooks intact: `streamPacketCipher`
  padding fields, `fillPadding`, corrupt-padlen checks, GCM/chacha short-packet
  classification); `readVersion` now ignores up to `maxPreVersionLines` 1024
  pre-version lines in the non-OpenSSH path (the local `readVersionOpenSSH`
  path is unchanged); ML-DSA key and certificate algorithms (`mldsa*.go`);
  DSA parsing and agent support removed; `Certificate.SignCert` now rejects an
  empty `ValidPrincipals` (the gitserver certificate-rejection test fixture
  was updated to carry a principal; the first-party rule that certificates never
  authenticate is unchanged); `channel.handlePacket` hardening; peer-controlled
  strings quoted in error messages.
- Import rewrites and local feature patches: intact. `cipher.go`, `server.go`,
  `transport.go`, and `transport_test.go` were merged three-way against the
  `v0.55.0` base; the only conflicts were two both-added blocks in
  `transport.go`/`transport_test.go`, both kept. `testdata` matches upstream
  `v0.59.0` byte for byte (upstream regenerated the recordings for the quoted
  error messages); no local-patch churn.
- Drift from the previous synchronization was corrected: `agent/client.go` and
  `session_test.go` had remained at a pre-`v0.55.0` state; they now match
  `v0.59.0`. `third/ssh/internal/poly1305` is already newer than both tags
  (riscv64 assembly, `_asm/go.mod` at x/crypto `v0.52.0`) and was left
  untouched.
- Verification (Windows/amd64, Go 1.27.4): `go build ./...`, `go vet ./...`,
  `go test ./third/ssh/...`, `go test ./...`, and
  `go test -tags "no_gitserver no_fakeshell" ./...` passed after the fixture
  update. Not run: race checks, Unix execution, and targeted reproductions for
  SSH-UP-001/002. The application's timeout and channel-lifecycle assumptions
  were not re-reviewed against the `channel.go` changes.

## First-party remediation

Numbers refer to the initial review findings, not an external advisory.

| Review items | Repair and regression surface |
| --- | --- |
| 2, 11 | `ssh.go`: pre-session and non-Git TCP deadlines bound blocked network I/O; Git sessions clear that deadline. Discard exits on normal EOF. `ssh_timeout_test.go` exercises real loopback SSH, including idle sessions, blocked replies, and unbounded active Git sessions; `ssh_fakeshell_test.go` covers EOF. |
| 4 | `modules/gitserver/auth.go`: authentication explicitly rejects SSH certificates. Only raw authorized public keys are supported; matching a certificate blob is not certificate validation. Certificate regressions are in `auth_test.go`. |
| 5 | Watch-mode reload and lookup share one synchronization boundary, preventing reordered file snapshots during concurrent authentication. `auth_test.go` exercises overlapping reads and revocation. |
| 6 | Repository roots are made absolute before symlink resolution, containment checks, and command construction. `request_test.go` and `backend_local_unix_test.go` cover relative roots. |
| 7 | `current_user` inherits the current identity without invoking privileged supplementary-group changes. Explicit privilege drops still clear supplementary groups. Unix command/process tests cover the distinction. |
| 8, 9, 10 | Git backend process waiting is independent of SSH input copying; closing the session request stream cancels backend work. Unix cancellation terminates the isolated process group and releases the process slot without waiting for a blocked network writer. Exit observation does not reap the leader: the original PID/PGID remains reserved until every possible group signal is finished, then the exclusive owner calls `Cmd.Wait`. Normal completion drains stdout/stderr before returning. Session, process, lifecycle-ordering, and non-reaping observer tests cover these boundaries. |
| 12 | Per-IP bucket use and cleanup take the same mutex, so cleanup cannot delete a bucket between its full-token check and a concurrent deduction. Deterministic interleaving coverage is in `rate_test.go`. |
| 13 | Authentication inputs, client versions, channel types, and global-request types are quoted in logs. `antiscan_test.go` and `ssh_timeout_test.go` check control characters do not become new log lines. |
| 14 | `-gen` creates a new private-key file exclusively with mode `0600`; an existing file or symlink is not overwritten. `key_test.go` covers existing targets and creation. |
| 15 | RootFS ZIP preflight rejects an ambiguous trailing-data EOCD candidate instead of checking an earlier directory than `archive/zip`. A small fixture in `rootfs_regression_test.go` checks both parsers; resource-limit tests remain in `rootfs_test.go`. |
| 16 | Directory import resolves relative paths beneath a pinned `os.Root` and retains object-identity checks, preventing a replaced ancestor from redirecting traversal outside that root. Replacement coverage is in `rootfs_regression_test.go`. |
| 17 | RootFS file opens use Unix nonblocking mode before type/identity checks; initial root opening retains a final `/.` component so the syscall requires a directory rather than blocking on a replacement FIFO. `rootfs_fifo_unix_test.go` tests both file and directory entry paths in timeout-bounded subprocesses. |
| 18–21 | Shell input preserves malformed-line discard state across reads, UTF-8 bytes, and escaped trailing separators/spaces. Assignment restrictions apply only to command-prefix assignments. `input_test.go` and `syntax_test.go` cover these cases. |
| 22, 23 | Redirection targets reserve metadata capacity before execution. Independent writers to the same path record the maximum final position; duplicated descriptors still share a writer. Capacity and same-path tests are in `syntax_test.go`. |

### Compatibility and ownership notes

- Certificate authentication now fails explicitly; configure a raw public key
  instead. This change does not add CA, principal, or certificate-option support.
- `-gen -key <existing-path>` now fails instead of overwriting that path. Choose
  a new path; removal or rotation of an existing host key is an operator action.
- RootFS ZIP archives with ambiguous EOCD trailing data are rejected. Ordinary
  supported archives and their existing resource caps are unchanged.
- Git's backend owns local processes and pipes. The application connection
  owner closes TCP immediately on connection-context cancellation, even if the
  connection loop or exit-status send is blocked writing a reply. Normal Git
  completion sends channel-close first and keeps the connection loop alive for
  the peer's orderly shutdown, with a one-second transport-close fallback. A
  blocked channel-close is also bounded. These timers start during teardown,
  not during an active transfer. Transport closure releases remaining SSH copy I/O;
  `ssh.Channel.Close()` by itself is not a force-close/read-cancel primitive.
- Normal Git transfers retain no fixed duration limit. This is not a new
  timeout policy for authorized, still-running Git commands.
- The local backend is the exclusive reaper of its direct child. Linux uses
  `waitid(WNOWAIT)` and BSD/macOS use `kqueue NOTE_EXIT` to observe exit while
  retaining PID identity through output draining or group cancellation. No
  other waiter or SIGCHLD auto-reaper may reap that child. A zombie may remain
  while output is draining; descendants that deliberately leave the isolated
  process group are outside this process-group cleanup guarantee.
- RootFS directory/FIFO concerns require a concurrently modified host source.
  They are not evidence of remote shell command execution or host-file-body
  exposure. The virtual shell remains metadata-only.

## Verification and outstanding evidence

Final integration verification on 2026-09-19:

- Windows/amd64, Go 1.27.1.
- Docker Linux/amd64, Debian-based `golang:1.26`, Go 1.26.8 and
  OpenSSH 10.0p2. Source and the existing Go module cache were mounted read-only;
  network access and dependency downloads were disabled during tests.

| Check | Result |
| --- | --- |
| `go test ./... -count=1 -timeout=180s` | Passed on Windows and Linux after the final corrections. |
| `go vet ./...` | Passed on Windows and Linux. |
| `go test -tags "no_gitserver no_fakeshell" ./... -count=1 -timeout=180s` | Passed on Windows and Linux. |
| `go test -race . ./modules/gitserver ./modules/fakeshell/... -count=1 -timeout=180s` | Passed on Linux; Windows affected-package race checks passed, including the final SSH and process-lifecycle corrections. |
| Non-root Linux `go test ./modules/gitserver ./modules/fakeshell -count=1 -timeout=180s` | Passed as UID/GID 65534, exercising current-user process execution, directory replacement, and FIFO regressions without root privileges. |
| Real loopback SSH regressions in `ssh_timeout_test.go` | Passed, including EOF/idle cleanup, blocked replies, quoted request/channel logs, and cancellation during a completed Git backend's blocked exit-status send. |
| `TestGitBackendSuccessfulOpenSSHCompletionPreservesOutputAndExitStatus` | Passed on Linux with the actual OpenSSH client, including 10 consecutive runs: at least 4 MiB each of stdout/stderr, output backpressure, stdin EOF, and exit status 0. |
| Local process and RootFS Unix regressions | Passed on Linux, including non-reaping exit observation, signal-before-reap ordering, descendants retaining output pipes, and both file/directory FIFO replacement paths. |
| Git and RootFS BSD/macOS test binaries | Cross-compilation passed; native BSD/macOS execution not performed. |

The independent review identified two additional lifecycle corrections before
delivery: TCP-first (and immediate TCP-after-channel-close) teardown could
truncate a normal OpenSSH session, and group signaling after reaping the leader
could target a reused PGID. The tests above cover both corrections. The OpenSSH
test itself now finishes both pipe readers before calling `Cmd.Wait`; the
existing logger permissions test now supplies a nonexistent log directory so
its unchanged `0700` assertion actually tests directory creation.

Linux runtime evidence is now available. BSD/macOS kqueue behavior still has
source-review and cross-compilation evidence only, not native runtime evidence.
Windows may skip open-directory replacement tests when its filesystem refuses
renaming an open directory; those cases were additionally exercised on Linux.

No Nix evaluation or full release-platform matrix has been performed as part
of this repair. The two vendored findings above remain open regardless of the
first-party test results.
