# AGENTS.md

Instructions for AI coding agents (and the people driving them) working in
this repository. Read [CONTRIBUTING.md](CONTRIBUTING.md) too; its AI policy
applies to everything an agent produces here.

## The policy, for agents

- The human who opens the PR is the author and is responsible for every
  line. Work in small, reviewable steps they can follow and explain.
- Remind the human to fill in the AI usage section of the PR template
  honestly. Do not fill it in on their behalf as "no AI used".
- Do not open issues, pull requests or security reports on your own.
- If you are unsure whether something is correct, say so. Never claim a
  test passed that you did not run.

## Project map

| Path | What |
|---|---|
| `crates/kerosene-crypto` | Primitives and formats: header, keys, STREAM blobs, E2EE records, KDF, post-quantum device keys, drop box, backups |
| `crates/kerosene-vault` | Vault on disk: SQLCipher index, blob store, devices, backups |
| `crates/kerosene-client` | Client-side verification of everything the server serves |
| `crates/kerosene-server` | HTTP API, TLS, sandboxing; embeds `web/dist` |
| `crates/kerosene` | The `kerosene` CLI |
| `crates/kerosene-wasm` | WebAssembly core of the browser key worker |
| `crates/kerosene-probe` | Media parsers, run without keys |
| `crates/kerosene-media` | Media worker (libheif, FFmpeg, LibRaw), separate process |
| `crates/kerosene-mobile` | UniFFI library for the Android app |
| `crates/kerosene-fuse` | FUSE mount |
| `crates/kerosene-release` | Release signing (Ed25519 + ML-DSA-65) |
| `web/` | Web app (TypeScript, Vite) |
| `android/` | Android app (Kotlin) |
| `extension/` | Kerosene Verify browser extension |
| `docs/` | `FORMAT.md` (frozen on-disk/wire format), `REVIEW.md` (security review brief) and feature docs |
| `tools/` | `check.sh` and the test, fuzz, canary and build scripts |

## Commands

```sh
npm --prefix web ci                       # once
cargo fmt --all                           # before every commit
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                    # or -p <crate> while iterating
npm --prefix web run check                # TypeScript
tools/check.sh                            # the full suite CI runs
```

`tools/check.sh` is slow and heavy. While iterating, run the tests of the
crate you are changing; run the full suite before declaring work done.

## Hard rules

- **Never weaken security for convenience.** Don't lower Argon2id
  parameters, disable verification, skip signature checks, loosen the
  sandbox, or add plaintext logging, not even "temporarily" or in tests that
  ship.
- **`docs/FORMAT.md` is frozen.** Don't change bytes on disk or on the wire
  without an agreed issue; if you must, update the spec and the test vectors
  in the same change.
- **Don't invent cryptography.** Use the primitives already in use, as
  `docs/FORMAT.md` specifies them.
- **No plaintext, keys, passwords or file names** in logs, errors, panics,
  temporary files or JavaScript values outside the key worker.
- **No `unsafe`** without a `// SAFETY:` comment.
- **No new dependencies** without saying why; the human must approve them.
- **No outbound network connections** from the server or the apps.
- Don't edit `vendor/`, generated bindings, `Cargo.lock` by hand, or test
  vectors to make a failing test pass.
- Fix the cause of a failing test; never delete or weaken the test.

## Style

- Rust: `rustfmt.toml` (max width 110), clippy clean with `-D warnings`.
- Keep changes minimal and focused on the task. No drive-by refactors.
- Comments explain why, not what.
