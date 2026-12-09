# Contributing to Kerosene

Thanks for wanting to help. Kerosene holds people's most private files, so
the bar for changes is high: every line has to be understood, reviewed and
tested. This guide explains how to get a change merged.

## Before you start

- **Read the code of conduct**: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **Security bugs are not issues.** Report them privately as described in
  [SECURITY.md](SECURITY.md).
- **Open an issue first** for anything bigger than a small fix: a new
  feature, a format change, a new dependency, or a change to anything under
  `crates/kerosene-crypto`, `crates/kerosene-client`, `crates/kerosene-wasm`,
  `crates/kerosene-release`, `extension/` or the key worker. Agreeing on the
  approach first saves everyone time.
- **Read [AI usage](#ai-usage)** below if you use AI tools in any way.

## Setting up

Requirements are listed in [README.md](README.md#requirements). Then:

```sh
npm --prefix web ci
cargo build --workspace
```

## Making a change

1. Fork the repository and create a branch from `master`.
2. Keep each pull request to one logical change. Unrelated cleanups go in
   their own PR.
3. Write tests for what you change. Bug fixes come with a test that fails
   without the fix.
4. Update the documentation that your change affects (`README.md`,
   `docs/*.md`).
5. Run the full suite before you open the PR:

   ```sh
   tools/check.sh            # format, clippy, tests, wasm builds, vectors, advisories
   tools/check.sh --ui       # also the end-to-end UI suites, when you touch web/ or the server
   ```

   CI runs the same script; a PR with a red CI will not be reviewed.

## Code style

- Rust: `cargo fmt` (see `rustfmt.toml`) and `cargo clippy -- -D warnings`
  must pass. No `unsafe` without a `// SAFETY:` comment explaining why it is
  sound.
- TypeScript: `npm --prefix web run check` must pass.
- Prefer clear code over clever code. Comment the *why*, not the *what*.
- Never log, print or persist plaintext, keys, passwords or file names.
- Don't add dependencies lightly. Every new crate or npm package needs a
  reason in the PR description and is checked for advisories.

## Changes to the format and cryptography

[docs/FORMAT.md](docs/FORMAT.md) is frozen. Anything that changes bytes on
disk or on the wire needs:

- an issue discussing it before any code,
- an update to `docs/FORMAT.md`,
- new or updated test vectors in `crates/kerosene-crypto/tests/`, checked
  independently by `tools/verify_vectors.py`,
- a migration path for existing vaults, or a clear reason there is none.

Do not invent cryptography. Use the primitives Kerosene already uses, the way
`docs/FORMAT.md` describes them.

## Commits

- Write commit messages in the imperative mood with a short subject line,
  prefixed by the area when it helps: `Vault: rotate recovery phrase under lock`.
- Explain in the body why the change is needed if it isn't obvious.
- Squash fixup commits before review is finished.

## Pull requests

Opening a PR fills in the [pull request template](.github/pull_request_template.md).
Fill in every section; PRs with the template deleted or left empty are closed.

A maintainer reviews every PR. Expect questions: you are expected to be able
to explain any line of your change, why it is correct and what you tested.

## AI usage

We allow AI as a tool. We do not allow AI as the author.

- **You must understand everything you submit.** You must be able to explain
  every line of your change, why it is correct, and how it fails, without
  asking an AI to explain it for you.
- **You must review your own code** before asking anyone else to. Reviewers
  are not there to check output you have not read.
- **Vibe coding is prohibited.** Generating code you don't understand,
  pasting it in, and iterating until it seems to work is not acceptable here,
  regardless of whether the tests pass.
- **Disclose it.** If you used AI in any way for a PR (writing code, tests,
  documentation, commit messages, or the PR description), say so in the
  AI usage section of the PR template: which tool, and what you used it for.
- **You are responsible for the result.** Licence, correctness and security
  of the change are yours, not the tool's. Don't submit code an AI may have
  copied from somewhere you can't attribute.
- **No AI-generated issues, reviews or security reports** submitted without a
  human verifying every claim in them. Reports that turn out to be
  unverified AI output are closed.

Maintainers may close a PR that shows signs of undisclosed or unreviewed AI
generation, and repeated violations lead to a ban from contributing.

## Licence

Kerosene is licensed under the GNU Affero General Public License v3.0 or
later. By submitting a contribution you agree that it is licensed under the
same terms, and you confirm you have the right to submit it.
