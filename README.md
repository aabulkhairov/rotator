# Rotator

Desktop app (Tauri 2 + Rust + React) for rotating SSH keys: generate a new key, install it on servers and GitHub, verify it logs in, remove the old key, then switch `~/.ssh/config` and ssh-agent to the new key.

## Run

```bash
pnpm install
pnpm tauri dev      # desktop app, real ~/.ssh
pnpm dev            # UI only in a browser, with sample data
cargo test -p rotator-core
```

## Layout

| Path | What |
| --- | --- |
| `crates/rotator-core` | All logic, unit-tested: key scan/generation, `authorized_keys` edits, `known_hosts` parsing, `~/.ssh/config` switch, rollout engine, SSH and GitHub targets, audit log |
| `src-tauri` | Thin Tauri commands over the core; rollout progress is emitted as `rollout` events |
| `src` | React UI ported from `prototype/rotator.html`; `src/mock.ts` backs the browser-only mode |
| `prototype/` | The original clickable mock-up |

## Files Rotator uses

- `~/.ssh` — keys it scans and generates (never overwrites an existing file; private keys are written 0600)
- `~/.config/rotator/targets.toml` — targets, editable by hand
- `~/Library/Application Support/rotator/` (platform data dir) — `audit.jsonl`, `key_history.jsonl`, `key_snapshots.json`, and the `rotator-askpass` helper

## Safety rules in the engine

- Remote hosts are reached with the system `ssh`, always with `StrictHostKeyChecking=yes`; a changed or unknown host key stops that target before any key is sent.
- The old key is removed only after the new key has logged in, and `authorized_keys::remove` refuses if the new key is missing (lockout guard).
- `authorized_keys` is backed up to `authorized_keys.rotator.bak` and replaced atomically on every write.
- Dry run connects and reads but writes nothing.

## Unlocking keys

A key with a passphrase must be in ssh-agent before Rotator can use it. **Unlock** runs `ssh-add` with `SSH_ASKPASS` pointing at a small helper (written to the data dir) that shows the native macOS password dialog, so the passphrase goes from that dialog to `ssh-add` and never through Rotator or its web view. Options: keep it loaded until logout, 1 h or 8 h, and optionally save it in the Keychain (`--apple-use-keychain`).

## Server inspector

**Inspect** on a server runs four visible steps (reach port, host key vs known_hosts, log in, read `authorized_keys`) and then lists every key on the server, labelled as the key you logged in with, a local key, or unknown. You can remove selected keys and install a local one. Each edit re-reads the file and stops if it changed, backs it up to `.rotator.bak`, never removes the key you are logged in with, and logs in again afterwards. A new or changed host key is shown side by side with the pinned one; **trust** pins only the fingerprint you confirmed.

## Key history

**Key history** shows where each key is installed (as of each server's last inspection) and a log per server: keys first seen, added or removed by Rotator, and keys that appeared or disappeared between two inspections without Rotator doing it. Stored as `key_history.jsonl` and `key_snapshots.json` in the data dir. Dry runs are not recorded.

## Tests

`cargo test -p rotator-core` includes `tests/local_sshd.rs`, which starts a throwaway `sshd` on 127.0.0.1 with its own host key, `authorized_keys` and `known_hosts` in a temp dir and runs inspect, trust, edits and a full rotation against it, and an unlock test against a private `ssh-agent`.

## Not built yet

GitLab and cloud-provider targets, the inspector for GitHub accounts, grace-period removal, retiring the old private key, unlock on Linux/Windows.
