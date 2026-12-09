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
- `~/Library/Application Support/rotator/audit.jsonl` — append-only audit log (platform data dir)

## Safety rules in the engine

- Remote hosts are reached with the system `ssh`, always with `StrictHostKeyChecking=yes`; a changed or unknown host key stops that target before any key is sent.
- The old key is removed only after the new key has logged in, and `authorized_keys::remove` refuses if the new key is missing (lockout guard).
- `authorized_keys` is backed up to `authorized_keys.rotator.bak` and replaced atomically on every write.
- Dry run connects and reads but writes nothing.

## Not built yet

GitLab and cloud-provider targets, grace-period removal, passphrase storage in the Keychain, editing `known_hosts` from the app, retiring the old private key.
