# Termius MCP Rust

[English](README.md) · [简体中文](README.zh-CN.md)

A native Rust, stdio MCP server for Termius Cloud inventory, SSH execution and
SFTP. This is an independent port of the supplied **Termius MCP 3.2.0** source
snapshot, originally from [MiaM1ku/termius-mcp](https://github.com/MiaM1ku/termius-mcp).
It is not affiliated with or endorsed by Termius.

The executable has no Python runtime dependency and does not shell out to
`ssh` or `sftp`. It uses `russh` and `russh-sftp` for the SSH transport.

## Status

This Rust port includes offline cryptographic compatibility tests,
MCP integration tests and disposable localhost OpenSSH tests are included.
**Live Termius account login, Google SSO, team-vault synchronization and desktop
OS-keychain integration still need validation with real accounts.** The service
endpoints and wire behavior come from the uploaded desktop-10.0.6-compatible
snapshot, not a public supported Termius API contract.

See [the porting notes](docs/PORTING.md) and [independent review](docs/REVIEW.md)
for the exact scope and limitations.

## Install

Download a compiled archive for your system from
[GitHub Releases](https://github.com/chummumm/termius-mcp-rs/releases/latest).
Each archive contains the original Python package's two executable names:
`termius` and `termius-mcp` (`.exe` on Windows). Extract the archive and put its
directory on `PATH`, or use an absolute path in your MCP client. No Rust or
Python installation is needed to run these binaries. `SHA256SUMS` accompanies
the release, and each archive includes dependency license notices.

### Build from source

Rust **1.89 or newer** and Cargo are required. Install Rust from
[rustup.rs](https://rustup.rs/), then:

```sh
git clone https://github.com/chummumm/termius-mcp-rs.git
cd termius-mcp-rs
cargo install --path . --locked
termius login
```

Both `termius` and `termius-mcp` run the same CLI and stdio server, as in the
Python package. There is no `termius-mcp-rs` executable. If the Python package is
also installed, select the Rust executable by its absolute path or `PATH` order.
The Rust data directory is **`~/.termius-rs`**, separate from Python's `~/.termius`.
Sign in again; existing Python data is not automatically migrated. Set
`TERMIUS_DATA_DIR` to use a different Rust data directory.

### MCP configuration

Start the executable **without a subcommand**. `login` is an interactive CLI
command and must not appear in the MCP client's `args`.

```json
{
  "mcpServers": {
    "termius": {
      "command": "termius",
      "args": []
    }
  }
}
```

If the client cannot find Cargo's binary directory, use the absolute executable
path. Examples are in [contrib/mcp](contrib/mcp).

For a Codex client configuration:

```toml
[mcp_servers.termius]
command = "termius"
args = []
startup_timeout_sec = 30.0
tool_timeout_sec = 240.0
```

The server supports MCP revisions `2025-11-25` and `2025-06-18`, matching the
source snapshot. It negotiates supported revisions during `initialize` and
requires `notifications/initialized` before tool calls. It does not claim the
different `2026-07-28` protocol. Output is newline-delimited JSON-RPC; legacy
`Content-Length` input frames are also accepted. Diagnostics go to stderr.

## Sign in

```sh
termius login
termius login email -u you@example.com
termius login google
termius status
termius logout
```

The command names, login arguments, interactive prompts and human-readable
status/logout messages follow the Python source. `login` without a method asks
you to choose Google or email; `login -u you@example.com` selects email. As in
Python, **`sync` is an MCP tool, not a terminal subcommand**. Starting either
executable without arguments starts the stdio MCP server.

Passwords are entered without terminal echo. Callback URLs and OTP use the
original visible input prompts; they are not saved to command history.
For email login, use the Termius account/vault password. For Google login, use
the **Termius vault encryption password**, not the Google password. The CLI
prompts for an authenticator code when required; `--otp` is also accepted.

Google login prints the desktop SSO URL. Complete sign-in, decline launching the
desktop app, then paste the `termius://app/continue-sso?...` callback. The callback
must belong to the request started by this instance and expires after one hour.
If the redirect page has no copy control, the browser-console helper in
[docs/GOOGLE_SSO.md](docs/GOOGLE_SSO.md) reconstructs the callback from that page's
authenticated state. Treat the callback as a credential.

By default the vault password is remembered inside encrypted local state.
`login --no-remember` saves the DeviceToken but removes the remembered password.
Supply `TERMIUS_VAULT_PASSWORD` to the MCP process, or call the `sync` MCP tool
with a `password` when needed. Set its `remember` argument to `false` to use
that password for the current pull without saving it.

## Tools

| Tool | Purpose |
| --- | --- |
| `status` | Safe session metadata, cache age and counts; no network request |
| `login` | Email/SRP login or start Google desktop SSO |
| `login_complete` | Finish Google SSO with callback, vault password and optional OTP |
| `logout` | Clear session, password, SSO state and inventory from local state |
| `sync` | Force a cloud pull and decrypt personal/team inventory |
| `hosts` | List safe host summaries; optional case-insensitive `query` |
| `host` | Host details and inherited SSH settings; password/key presence only |
| `exec` | Execute a remote command and return stdout, stderr, exit status |
| `files` | SFTP `list`, `stat`, `read`, `write`, `get`, `put`, `mkdir`, `rm`, `rename` |
| `inventory` | `groups`, `identities`, `keys`, or `snippets` |

Use the IDs returned by this server: they are stable **cloud IDs**, which can
differ from the Python client's local IDs. Duplicate labels are rejected as
ambiguous. Snippet inventories include their script contents by default.

`hosts` and `host` automatically refresh after 600 seconds; a failed refresh may
return cached data with `stale: true` and `sync_error`. Missing local sign-in
state or a missing vault password still fails. `exec`, `files` and `inventory`
refresh according to `TERMIUS_SYNC_TTL` (default 60 seconds).

If the network fails, synchronization times out or the cloud returns HTTP 408,
429 or 5xx, `exec` and `files` can use the signed-in account's last saved
inventory. Results include `stale: true`, `sync_error` and `last_synced`. This
includes writes. Addresses, credentials and revocations may have changed since
that snapshot. Run `sync` and check for success first when freshness is essential.
Access denials, account changes and incomplete routes still block connections.
Explicit `sync` and `inventory` still report refresh failures.

### Smaller tool responses

Routine responses omit optional cloud/keyserver warning strings, except that
`status` and `sync` report a cached team-vault-key failure for an account marked
`is_team:true`. Accounts marked false omit that team warning, including from
diagnostic output; this display rule never skips shared-key retrieval. Use the
MCP tool `status` with `{"diagnostics":true}` to include other cached warnings.
An actual incomplete vault is still reported
as a positive `unreadable_entities` count by `status`, `sync`, `hosts` and
`inventory`; zero counts are omitted. Successful single-host SSH/SFTP operations
do not repeat unrelated global diagnostics. Operation errors and stale-cache
warnings remain visible.

The following MCP arguments reduce output only when requested. The terminal
commands, original business fields and default result scope remain unchanged.

| Tool | Optional arguments | Effect |
| --- | --- | --- |
| `hosts` | `query`, `limit`, `offset` | Filter first, then return a page of hosts |
| `inventory` | `limit`, `offset`, `include_script` | Page the visible items; `include_script:false` omits snippet bodies |
| `files` with `action:list` | `limit`, `offset` | Return a page of the sorted directory listing |
| `exec` | `max_output_chars` | Retain at most this many characters per stdout/stderr stream; `0` retains no body |

Omitting pagination returns the full list, as before. `limit` accepts 1–10000;
`offset` defaults to 0 and applies to the current result set. A paginated response
adds `total`, `offset` and `next_offset` (`null` when finished), while `count`
remains the number of items returned on that page. No data is deleted.
Pages use each call's current cache or directory listing; a cloud refresh or
directory change between calls can change page membership. SFTP listing still
has its existing 10000-entry directory limit.
`include_script` defaults to `true`. `max_output_chars` accepts 0–200000 and
defaults to 200000; discarded output sets `truncated:true` and appends the short
truncation marker. SSH continues draining both streams to receive the exit
status. Large `get`/`put` transfers return metadata, not the transferred content.

The MCP response retains both serialized text and `structuredContent` for
[client compatibility](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#structured-content).
Whether a client includes both representations in model context is up to that
client. Use the output controls above to reduce either representation.

### SSH trust, timeouts and file limits

- An unspecified `strict_host_key_check` defaults to **false** for compatibility:
  a new or changed server key does not block SSH/SFTP. This mode does not verify
  server identity and cannot detect impersonation through host-key changes.
  Explicit host/group settings are inherited; `true` enables strict checking.
- The same rule applies independently to every jump and the target. Strict
  endpoints use enrolled Termius keys, or user/system OpenSSH `known_hosts` when
  no Termius key exists. Compatibility endpoints ignore saved host-key records.
  A missing/invalid chain still never falls back to direct SSH.
- `exec`/`files` omit `host_key_verification` when the target and every jump have
  checking disabled. Otherwise the full `target` and ordered `jumps` mapping is
  retained, with `strict` or `disabled` for each endpoint. Omission does not mean
  verification is enabled. These are configured modes, not proof that a
  handshake completed (for example, an execution may time out).
- Strict checking supports ordinary SSH host public keys and rejects host CA
  certificates. Compatibility mode does not validate certificate trust.
  Native MCP `exec`/`files` do not forward the local SSH agent.
- Like Python, `host.agent_forwarding` reports the saved account preference,
  overriding host/group values; the reference `ssh_command` uses that same
  preference for `ForwardAgent=yes/no`. A missing saved preference defaults to
  true. Raw cloud setting values follow Python's truthiness conversion (including
  nonempty strings), not a yes/no string parser. This metadata/reference-command
  compatibility does not enable forwarding in native MCP connections.
- SSH and SFTP first send an SSH `none` request with the username at each hop.
  If the server accepts it, the client sends no saved credentials. If declined,
  the client proceeds with the configured authentication methods.
- Local SSH agent and automatic local-key lookup are used only for direct
  connections without explicit vault credentials. Password, encrypted private
  key and key passphrase authentication are implemented.
- `timeout` accepts 1–86400 seconds, default 60. It covers the **SSH phase**,
  including connection and command/transfer. An automatic cloud refresh may
  precede it. The separate refresh limit is 10 seconds with cached hosts and
  120 seconds otherwise. Allow extra time for login or sync operations already
  queued in the same process.
- SSH timeout closes the route and returns `timed_out: true`, `exit_code: null`
  and captured output. This does not guarantee the remote process has stopped.
  MCP cancellation closes the route and suppresses the cancelled response.
- stdout and stderr each retain up to 200000 decoded characters by default,
  reduced by `max_output_chars` when supplied. Their bounded byte buffers shrink
  with that budget. They are still drained after truncation.
- SFTP inline `read`/`write` remain limited to 200000 bytes because their content
  travels inside MCP messages. File `get`/`put` have **no application-imposed
  total-size cap** and stream in 32 KiB chunks. Available disk space, filesystem
  limits and operation deadlines still apply. Increase both `files.timeout` and
  the MCP client's tool timeout for large transfers.
  `get` writes a temporary local file and replaces the destination only after a
  successful transfer. Remote writes may be partial after interruption.
- A directory listing is limited to 10000 entries; recursive removal is limited
  to 100000 entries and depth 128. Removal uses `lstat` and does not follow
  directory symlinks. Removing a remote filesystem root is rejected.

## Local state and environment

| Setting | Purpose |
| --- | --- |
| `TERMIUS_DATA_DIR` | Override the independent `~/.termius-rs` directory |
| `TERMIUS_VAULT_PASSWORD` | Supply the vault password, ahead of the remembered value |
| `TERMIUS_SYNC_TTL` | Cache TTL for `exec`/`files`/`inventory` and freshness shown by `status`; default `60`. `hosts`/`host` use 600 seconds |
| `TERMIUS_SECRETS_KEY` | Passphrase protecting local state; set before the first start |
| `TERMIUS_KEYRING` | `1` requires OS keychain, `0` selects file key; initial default detects availability |

Local storage is an encrypted state file, **not SQLite**. `state` is a JSON
envelope containing one versioned authenticated ciphertext, including session,
inventory and any remembered vault password. The key comes from an explicit
passphrase, the OS keychain, or a random `state.key` in headless environments.
Argon2id derives the encryption key; XChaCha20-Poly1305 authenticates the state,
key-backend metadata and revision. This **local** format is distinct from cloud
vault encryption.

On Unix, the directory must be owned by the current user with mode `0700` and
state files with mode `0600`. Symlinks and hard-linked state files are rejected.
Windows relies on filesystem ACLs and the OS credential store for access
control. Files are saved atomically with locking and stale-writer detection.

Multiple terminals and MCP processes can share one login and run SSH and SFTP
operations concurrently. Processes using the same data directory briefly wait
for writes at startup and reuse fresh inventory from other processes during
automatic sync. Signing out affects all terminals sharing that directory.
Use a separate `TERMIUS_DATA_DIR` per account for independent logins. If the
login changes while waiting for a refresh, check the active account before retrying.

The input or output transport closing ends the MCP session and cancels active
operations; a broken output pipe does not leave the server waiting for more input.

Possessing **both `state` and `state.key` permits decryption**. A passphrase or
OS keychain separates the key from a copied data directory. Encryption does
not protect against a process already running as the same user. For containers,
set a strong `TERMIUS_SECRETS_KEY` from the first start and retain it in the
container's secret configuration. Do not store it in a public MCP configuration.

A wrong key, damaged ciphertext or unavailable saved key backend produces an
error and preserves the original state. Backend changes are not automatic.
Do not remove the old key merely to make startup succeed. `logout` writes an
empty encrypted state; it is not a secure erase of filesystem backups.

## Development and verification

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
cargo test --test ssh_openssh --locked -- --ignored
cargo build --release --locked
```

The explicit OpenSSH test command needs `sshd` and `ssh-keygen`; it generates
temporary keys and only listens on localhost. It does not change existing SSH
configuration or any account password. `TERMIUS_TEST_SSHD` can specify the
server executable. The optional Python script under `tests/fixtures` regenerates
independent development vectors; it is not used by the Rust build or runtime.

CI checks Linux, macOS and Windows, and separately checks the stated minimum
Rust version. CI results describe the actual runs; inclusion in the matrix does
not itself claim a platform has already passed. See [SECURITY.md](SECURITY.md)
for the security boundary and vulnerability reporting.

## License

[BSD 3-Clause](LICENSE). The upstream copyright and conditions are retained.
See [NOTICE](NOTICE) for provenance.
