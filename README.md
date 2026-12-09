# Rotator

**Rotate your SSH keys everywhere, without locking yourself out.**

Rotator is a desktop app for routine SSH key rotation. It generates a new key, installs it on your servers and your GitHub account, checks that it actually logs in, removes the old key, and then switches `~/.ssh/config` and ssh-agent over to the new key. You watch every step happen.

Built with Rust and [Tauri 2](https://tauri.app). It uses the `ssh`, `ssh-keygen` and `ssh-add` already on your system, and private keys never leave your machine.

**Website:** [aabulkhairov.github.io/rotator](https://aabulkhairov.github.io/rotator/)

![Rotator rolling a new key out to six targets](docs/img/rollout.webp)

> **Status: early (0.1).** Developed and tested on macOS. The core is covered by tests, including end-to-end runs against a real `sshd`, but treat it as young software: keep console access to important servers while you rotate.

## Why

Most people have one SSH key that is years old and installed on dozens of machines. Rotating it by hand means editing `authorized_keys` on every host, hoping you didn't miss one, and hoping you don't lock yourself out halfway. Rotator turns that into one visible, reversible run.

## Features

- **Finds your keys.** Scans `~/.ssh`, works out which key is your default from `~/.ssh/config`, and flags keys that are past the 180-day policy or are weak (RSA under 3072 bits).
- **Generates keys.** Ed25519, ECDSA P-256 or RSA 4096, with an optional passphrase. It never overwrites an existing file, and private keys are written with mode 0600.
- **Rolls out across targets.** Servers (`authorized_keys` over SSH) and GitHub accounts (API). Each target goes through **Connect → Add new key → Verify login → Remove old → Host key**, 3 targets at a time, with live progress. There is also a dry run, which connects and reads but writes nothing.
- **Switches this machine.** Shows a diff of `~/.ssh/config` before it applies the change, backs the file up, and swaps the keys in ssh-agent.
- **Server inspector.** Connects to a server in four visible steps (reach port, check host key, log in, read keys). Then it lists every key in `authorized_keys`, labelled as yours, the one you logged in with, or unknown. You can remove stray keys or install one of yours from there.
- **Host-key safety.** A new or changed host key stops that target before any key is sent. You compare the fingerprints side by side, and only the one you confirm is pinned.
- **Unlocks keys safely (macOS).** Loads passphrase-protected keys into ssh-agent through the native macOS password dialog. The passphrase goes straight to `ssh-add`, and Rotator never sees it.
- **Key history.** A map of where each key is installed, and a log per server of keys added or removed by Rotator, plus keys that **appeared or disappeared without Rotator**, so changes made outside the app are flagged.
- **Audit log.** An append-only record of everything Rotator did.

## Safety model

Rotator edits files that control access to your servers, so it is deliberately conservative:

| Rule | How |
| --- | --- |
| Never lock you out | The old key is removed only after the new key has logged in. Removal is refused if the new key is missing, and the inspector won't let you delete the key you're logged in with. |
| Never trust silently | Always `StrictHostKeyChecking=yes`. An unknown or changed host key stops that target. |
| Never lose a file | `authorized_keys` is backed up to `authorized_keys.rotator.bak` and replaced atomically. `~/.ssh/config` is backed up to `config.rotator.bak`. |
| Never write over someone else's edit | Before an inspector edit, the file is re-read and its hash compared. If it changed since you looked, nothing is written. |
| Prove it still works | After every edit, Rotator logs in again with your key. |
| Keep secrets out of the app | Passphrases go from the OS dialog to `ssh-add`. Private keys are only read locally and never sent anywhere. |

## Install

There are no prebuilt releases yet; build from source.

**Requirements**
- macOS. Linux should build but is untested, and unlocking keys from the app is macOS-only for now.
- Rust 1.89+
- Node.js 20+ and [pnpm](https://pnpm.io) 10
- OpenSSH: `ssh`, `ssh-keygen`, `ssh-add`, `ssh-keyscan` (preinstalled on macOS)

```bash
git clone https://github.com/aabulkhairov/rotator.git
cd rotator
pnpm install
pnpm tauri dev      # run the app against your real ~/.ssh
pnpm tauri build    # build a release .app / .dmg
```

To work on the UI alone, `pnpm dev` runs it in a browser with sample data and no access to your files.

## Configure targets

Add targets in the app (**Targets** tab), or edit `~/.config/rotator/targets.toml` by hand:

```toml
[[target]]
id = "prod-web-01"
kind = "ssh"
host = "10.18.4.21"
user = "deploy"
port = 22                                   # optional, default 22
authorized_keys = "~/.ssh/authorized_keys"  # optional
group = "Servers"                           # optional, groups the sidebar

[[target]]
id = "github"
name = "GitHub · personal"
kind = "github"
# token_env = "GH_ROTATOR"   # optional; otherwise `gh auth token` is used
```

The GitHub target needs a token with the `admin:public_key` scope. With the GitHub CLI:

```bash
gh auth refresh -s admin:public_key
```

## Files

| Path | Contents |
| --- | --- |
| `~/.ssh/` | Keys Rotator scans and generates; `config` and `known_hosts` |
| `~/.config/rotator/targets.toml` | Your targets |
| `~/Library/Application Support/rotator/` (platform data dir) | `audit.jsonl`, `key_history.jsonl`, `key_snapshots.json`, and the `rotator-askpass` helper |

## Architecture

```
crates/rotator-core   All the logic, as a plain Rust library with tests:
                      key scan/generation, authorized_keys and known_hosts parsing,
                      ~/.ssh/config switching, rollout engine, SSH and GitHub targets,
                      inspector, ssh-agent unlock, key history, audit log
src-tauri             Thin Tauri commands over the core; progress is streamed as events
src                   React + TypeScript UI; src/mock.ts powers the browser-only mode
prototype/            The original clickable HTML mock-up
```

## Development

```bash
cargo test --workspace     # unit tests and end-to-end tests
cargo clippy --workspace
pnpm build                 # type-check and build the UI
```

`crates/rotator-core/tests/local_sshd.rs` starts a throwaway `sshd` on 127.0.0.1, with its own host key, `authorized_keys` and `known_hosts` in a temp dir. It runs the inspector, host-key trust, edits and a full rotation against that server. The unlock flow is tested against a private `ssh-agent`.

## Roadmap

- GitLab, Bitbucket and cloud-provider targets (AWS, Hetzner, DigitalOcean)
- Inspector for GitHub accounts
- Grace period before old keys are removed
- Retiring the old private key after a rotation
- Key unlock on Linux and Windows
- Signed release builds

## Contributing

Issues and pull requests are welcome. For anything bigger than a small fix, please open an issue first to talk through the approach. Run `cargo test --workspace`, `cargo clippy --workspace` and `pnpm build` before you send a PR.

## Security

If you find a security problem, please report it privately through [GitHub security advisories](https://github.com/aabulkhairov/rotator/security/advisories/new) rather than in a public issue.

## License

[MIT](LICENSE)
