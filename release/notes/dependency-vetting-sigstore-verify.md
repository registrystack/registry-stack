# `sigstore-verify` dependency vetting

Reviewed: 2026-12-24

Decision: accept the exactly pinned `sigstore-verify` 0.18.0 for one use in the
`rstack` launcher, subject to the controls and the review triggers below. The
earlier review of 0.11.0 covered a program that is no longer in this
repository. It does not apply here.

## Scope and need

`rstack` installs and updates the other programs. Before it adds or updates
one, it checks that the release workflow of this repository signed the
checksum list of the release. The list covers every released file.

The check needs an X.509 chain, a certificate timestamp, a transparency log
proof and an RFC 3161 timestamp, all from the Sigstore bundle of the release.
The library also accepts a bundle in the old v0.1 format with only the signed
promise of the log, and a second log entry without a proof beside a proven one,
but it always requires a signature of a trusted log.
No existing crate of the workspace does this. Writing it here would add a large
security-sensitive implementation.

This is a runtime dependency of `registry-rstack` only. No service, image or
client package links it.

The verifier receives:

- the bytes of `SHA256SUMS`;
- the Sigstore bundle of the release;
- a trust root compiled into the program, whose source and digest are in
  `crates/registry-rstack/sigstore/README.md`;
- the exact identity of the release workflow and the GitHub Actions issuer.

It reads the clock of the computer. It opens no network connection and reads no
file. The program uses none of the options that skip a check.

## Package and source

| Crate | Version | Source | Licence | Features enabled |
|---|---|---|---|---|
| `sigstore-verify` | `=0.18.0` | crates.io, <https://github.com/sigstore/sigstore-rust> | Apache-2.0 | `aws-lc-rs`; default features off |

- Cargo checksum:
  `bec26e8b9116962a6ed8424a5c24b28c00cf1691364ad5f38f6e00a946d2cfe0`.
- `rstack` uses the other crates of the family only through the names that
  `sigstore-verify` exports again, so the one exact pin holds them together.
- `rstack` also names `jiff` directly, because the signing time that the
  verifier returns has a type of that crate. It is the same package.
- The default feature `rustls` adds an HTTP client. The feature `tuf` adds an
  update client for trust roots. Both stay off, so neither is compiled.
- The upstream repository belongs to the Sigstore project. It is not archived,
  its last push was on 2026-12-23, and it released six versions in the three
  months before this review. The API changes in most of them, which is why the
  pin is exact.

## Transitive impact

The lock file gains 16 packages and changes no other one:

- `sigstore-verify`, `sigstore-bundle`, `sigstore-crypto`, `sigstore-merkle`,
  `sigstore-rekor`, `sigstore-trust-root`, `sigstore-tsa` and `sigstore-types`,
  all 0.18.0 and Apache-2.0;
- `jiff`, `jiff-core` and `jiff-static` 1.1.1, `jiff-tzdb` and
  `jiff-tzdb-platform` 1.0.0, `Unlicense OR MIT`;
- `pem` 4.0.1 and `serde_json_canonicalizer` 0.4.1, MIT;
- `portable-atomic-util` 0.2.8, `Apache-2.0 OR MIT`.

The eight crates of the family contain no `unsafe` code of their own.

`sigstore-crypto` brings AWS-LC into the launcher. The launcher is one plain
file, so it must not need the FIPS module, which is a separate library on
macOS. It links the plain module and uses it only to check release signatures.
`ureq` keeps `ring` for HTTPS. See
[the AWS-LC review](dependency-vetting-aws-lc-fips.md).
`products/platform/scripts/check-rstack-dependencies.py` and
`crates/registry-rstack/tests/single_file_release.rs` refuse the FIPS module.

Measured with the release recipe for Linux amd64, on one host, from one source
commit: 10,742,728 bytes without the dependency and 14,283,848 bytes with a
real verifier call. That is 33% more. Linux arm64 and macOS arm64 are not
measured yet.

## Security posture

- `cargo deny check` on the locked tree: advisories, bans, licenses and sources
  accepted, with the existing warnings.
- `cargo audit` was not run. `cargo deny` reads the same advisory database.
- The public advisory list of the upstream repository was empty on the review
  date.
- No OpenSSF Scorecard claim is made here.

## Accepted risk

The crate family is young and has not reached 1.0. Accepted, because a wrong
refusal stops an installation without changing it, and because the checksum
chain behind the signature check stays in place. A wrong acceptance is the
serious case. The tests refuse a changed signature, a changed list, the good
signature of another project, another signer, another issuer, a changed log
proof, and a log, a certificate log or a certificate authority that the trust
root does not name.

## Review trigger

- A new version of `sigstore-verify`, or a new feature of it.
- An advisory against a package named above.
- A second use of the crate outside the launcher.
- A new Sigstore trust root.
