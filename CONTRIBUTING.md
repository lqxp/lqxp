# Contributing to lqxp

Thank you for helping. This repository holds the QxChat server and the core that every client shares, in Rust.

## Branches and commits

- `main` is the stable version. `alpha` is where all work lands: start your branch from it and open your pull request to it.
- Versions are numbered `2.0.0-alpha.N` until 2.0.0 is out.
- Keep commits small, with one subject each. The message says what changes and why.
- No advertising in a commit, and no line added by a tool.

## Set up

You need Rust 1.94 or later, PostgreSQL, Python 3, `pkg-config` and the OpenSSL headers (`libssl-dev` on Debian). Two more tools for the checks:

```sh
cargo install --locked cargo-nextest cargo-deny
```

```sh
git clone -b alpha https://github.com/lqxp/lqxp
cd lqxp
cargo build --workspace --locked
```

The tests need the address of a PostgreSQL administrator. They create and delete their own databases on it, and fail if the address is missing.

```sh
export QXP_TEST_POSTGRES_URL=postgres://USER:PASS@127.0.0.1:5432/postgres
```

## Check before you send

```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo nextest run --workspace --locked --no-fail-fast
cargo test --workspace --locked --doc
cargo deny check advisories bans licenses sources
scripts/check-no-ip.sh
```

The whole suite is long. While you work, run one crate, or one file of the server's tests:

```sh
cargo nextest run --locked -p qxp-wire
cargo nextest run --locked -p qxp-planes --test all groups::
```

## Where things are

| Path | What it is |
|---|---|
| `crates/qxp-wire` | The message format, with its test vectors |
| `crates/qxp-core` | The core of every client: encryption, accounts, groups, calls |
| `crates/qxp-core-wasm` | The same core for the browser |
| `crates/qxp-planes` | The server and its command line, `qxp` |
| `crates/qxp-web` | Serves the signed web client |
| `crates/qxp-pons` | The call relay |
| `crates/qxp-vectors` | Known answers, the same on every platform |
| `deploy/` | Files for running a server |

## Tests

- A correction comes with a test that fails before it and passes after it.
- No test is removed, weakened or given a longer delay to hide a fault.
- A test that passes one time and fails the next shows a fault. Find it and explain it.

## Cryptography and formats

- No home-made cryptography. We use published standards and the libraries already in the project.
- Hybrid post-quantum stays everywhere it is today: a classical algorithm and a post-quantum one, together.
- A stored, signed or wire format changes only with a new version number, a decision by the maintainers, and fixtures that show the old and the new bytes. Open an issue before you write the code.

## Privacy

- Never use or log an IP address, not even to limit abuse.
- No request to a third party, and no analytics.
- Store nothing that ties an account to its activity.
- No secret in the repository or in the logs: no key, password, token or personal data.

## Security faults

Never report a security fault in an issue, a pull request or on Discord. Write to [contact@qxch.at](mailto:contact@qxch.at) with "Security" in the subject, in English or French. [What to send, and what happens next](https://getqxchat.com/security/report).

## Licence

Your contribution is published under the [AGPL-3.0](./LICENSE) licence. Third-party material is welcome only with a licence that allows it; `cargo deny` checks the crates.

## Discussions

Be kind and patient, and discuss the work, never the person. Insults and harassment have no place here.
