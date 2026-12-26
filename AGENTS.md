# AGENTS.md

Rules for coding agents in this repository. It holds the QxChat server and the core that every client shares, in Rust. The setup and the map are in [CONTRIBUTING.md](./CONTRIBUTING.md).

## How to work

- Before you start, say in a sentence or two what you plan to do. Give a short update when you begin a major new part, change the plan or start something slow.
- Carry the task through until the checks below pass. Decide small matters yourself and mention side effects in your report, instead of stopping for them.
- Check notes, comments and older plans against the code before you rely on them.
- Run the narrowest test first, then the full checks. Run slow checks that do not depend on each other at the same time, if the machine has the memory. Do not save time by skipping or shortening a check.
- Look at what a file holds before you delete or overwrite it, if you did not create it.
- In your report, give each command you ran and its result, and say what you did not run.

## Ask first

These need a maintainer's decision. If the person you work for is not a maintainer, their agreement is not enough. Finish the rest, then ask.

- Any change to the protocol, a cipher suite, or a stored, signed or wire format. People's accounts and messages depend on the old bytes, so it also needs a new version number and fixtures.
- Any change that protects people less by default.
- Removing a test, weakening it or giving it a longer delay. Doing so to hide a fault is never accepted.
- Adding third-party material whose licence you are not sure of.

Push, open a pull request, tag or publish only when the person you work for asks for it.

If you find a security fault, tell only the person you work for, and give them [contact@qxch.at](mailto:contact@qxch.at). Keep it out of issues, pull requests, commit messages and code comments: it puts people at risk until the fix is out.

## Branches and commits

- `main` is the stable version. `alpha` is where all work lands: start your branch from it and open your pull request to it.
- Versions are numbered `2.0.0-alpha.N` until 2.0.0 is out.
- Keep commits small, with one subject each. The message says what changes and why.
- No advertising in a commit, and no line added by a tool.

## Tests

- A correction comes with a test that fails before it and passes after it.
- A test that passes one time and fails the next shows a fault. Find it and explain it.

## Cryptography and privacy

- No home-made cryptography. We use published standards and the libraries already in the project.
- Hybrid post-quantum stays everywhere it is today: a classical algorithm and a post-quantum one, together.
- Never use or log an IP address, not even to limit abuse.
- No request to a third party, and no analytics.
- Store nothing that ties an account to its activity.
- No secret in the repository or in the logs: no key, password, token or personal data.

## What the code does not tell you

- The core also runs in browsers and in the apps, so a change to its public types breaks other repositories. Name such a change in your report.
- An applied database migration is never edited: add a new one. `crates/qxp-planes/migrations/CHECKSUMS` pins each one.
- The server tests are one program. Add a new file to the sorted list in `crates/qxp-planes/tests/all.rs`, or it never runs.
- The call relay sees the address of everyone in a call, so `crates/qxp-pons` writes no log at all.
- The tree is not formatted with `cargo fmt`. Do not run it on whole files: it hides your change.

## Checks

The database tests need `QXP_TEST_POSTGRES_URL`, the address of a PostgreSQL administrator. Without it they fail.

```sh
cargo nextest run --locked -p qxp-planes --test all groups::   # one file of the server's tests
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo nextest run --workspace --locked --no-fail-fast
cargo test --workspace --locked --doc
cargo deny check advisories bans licenses sources
scripts/check-no-ip.sh
```

## Licence

Your contribution is published under the [AGPL-3.0](./LICENSE) licence. Third-party material is welcome only with a licence that allows it; `cargo deny` checks the crates.
