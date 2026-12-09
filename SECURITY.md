# Security policy

Kerosene exists to keep files private, so security reports are the most
important contributions we get. Thank you for taking the time.

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a security
problem.**

Report it privately through GitHub:
[Report a vulnerability](https://github.com/kerosenehq/kerosene/security/advisories/new)
(Security tab → Advisories → Report a vulnerability).

Please include:

- the affected component (server, web app, key worker, Android app, CLI,
  Kerosene Verify extension, release signing, on-disk format) and version or
  commit,
- what an attacker needs (position in the threat model below) and what they
  gain,
- steps to reproduce, or a proof of concept,
- any fix or mitigation you have in mind.

Reports must be checked by a human. Unverified output from AI tools or
scanners is closed without action; see the AI policy in
[CONTRIBUTING.md](CONTRIBUTING.md#ai-usage).

## What happens next

- We acknowledge your report within **7 days**.
- We confirm or reject it, and tell you the expected fix timeline, within
  **30 days**.
- We fix it in a private fork, then publish a release and a GitHub security
  advisory. We aim to do this within **90 days** of the report.
- We credit you in the advisory unless you ask us not to.

Please give us that time before you disclose anything publicly. If we stop
responding, you may disclose after 90 days.

## Supported versions

Only the latest release receives security fixes. Upgrade before reporting
if you can.

| Version          | Supported |
|------------------|-----------|
| latest release   | yes       |
| anything older   | no        |

## Scope

The threat model is in [README.md](README.md#how-it-keeps-data-safe); the
format, the reasoning and the known limits are in
[docs/FORMAT.md](docs/FORMAT.md) and [docs/REVIEW.md](docs/REVIEW.md).

In scope, for example:

- anything that lets the server, a disk thief or a network attacker read
  file contents, names, the folder tree, albums or other sealed metadata,
- a server that can change, hide or roll back records without a client
  noticing (beyond the documented first-contact limit),
- a way past Kerosene Verify's release signature check,
- key or plaintext material reaching disk, swap, logs or JavaScript values
  where `docs/FORMAT.md` says it must not,
- weaknesses in the password, recovery phrase, device keys, panic lock,
  drop box or backup signing,
- sandbox escapes from the media parsers,
- memory safety bugs in any Kerosene crate.

Out of scope:

- the limits the README already lists (a compromised client device, a
  browser without the extension facing a compromised server, a rollback
  shown to a client that has never seen the vault),
- denial of service by someone already on the home network,
- missing hardening headers or best-practice findings without a concrete
  attack,
- vulnerabilities in third-party dependencies with no demonstrated impact
  on Kerosene (report those upstream; tell us if Kerosene is affected).

## Safe harbour

We will not take legal action against good-faith research that follows this
policy: test only against vaults you own, don't access other people's data,
and don't degrade anyone else's service.
