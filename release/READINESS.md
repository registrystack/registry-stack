# 1.0 Release Readiness

This document tracks the evidence that Registry Stack is ready for a stable
release. 1.0 covers six products, and the product-specific items below so far
cover only Evidence.
"Stable" means both the stability promise published at
[`api-stability.mdx`](../docs/site/src/content/docs/reference/api-stability.mdx)
and a production security posture suitable for government
deployments that self-host the stack.

This is a 1.0 milestone checklist, not the gate for an ordinary pre-1.0 Beta.
The proportional Beta release path is documented in
[`OPERATIONS.md`](OPERATIONS.md). Other open 1.0 work carries the `1.0-blocker`
label.

An item is complete when its evidence link exists and has been reviewed, not
when the underlying work merges. Evidence is a link: a doc in this repository,
a CI run, a published report, or a closed issue.

If work on any item surfaces a suspected vulnerability, report it through
[`SECURITY.md`](../SECURITY.md). Never post suspected-vulnerability details on
a public issue or PR.

## 1. First-run experience

What a domain expert does in their first hour. Broken quickstarts end
evaluations early.

- [ ] Quickstart and both tutorials verified end to end on the current
      release by a fresh reader using only published docs and release assets.
- [ ] Release binaries self-report the release version.

## 2. Threat models

Maintainer work; not delegated. One threat model per product covering assets,
trust boundaries, and the guarantees each product claims against a hostile
client, plus where those guarantees could leak (logs, error messages, audit
records, caches, timing).

- [ ] Evidence threat model written and reviewed.
- [ ] Attack checklist derived from the threat models (drives section 4).

## 3. Standards conformance

Every standard the docs claim must carry evidence: a conformance suite run,
published test vectors passing, or interop with an implementation we did not
write.

- [ ] Inventory of standards and specification claims across docs and specs.
      The [standards register](../docs/site/src/data/standards.yaml) lists
      current claims but is incomplete. For example, it has no row for the
      RFC 9457 problem details the API pages describe or for the credential
      status lists Evidence publishes. The
      [earlier inventory](notes/standards-claims-inventory.md) is a historical
      record.
- [ ] Per-claim evidence recorded (conformance run, test vectors, or interop).
- [ ] OpenID conformance evidence for supported surfaces. Retired Relay reports
      remain historical evidence only.

## 4. Adversarial verification

Tests written alongside generated code confirm the implementation; this
section is about challenging it.

- [ ] Maintainer adversarial review of the load-bearing crates:
      `registry-platform-sdjwt`, `registry-platform-crypto`,
      `registry-platform-authcommon` and Evidence assertion evaluation and signing.
- [ ] Negative-path test coverage mapped against the attack checklist;
      gaps closed with tests that assert denial and correct audit records.
      Mapping evidence: [`negative-path-coverage-map.md`](notes/negative-path-coverage-map.md).
- [x] cargo-fuzz targets for manifest and artifact parsers (#26). Evidence:
      [`products/manifest/fuzz`](../products/manifest/fuzz/), run each night by
      [`nightly-security.yml`](../.github/workflows/nightly-security.yml).
- [ ] cargo-fuzz targets for token, assertion, and script adapter parse boundaries.
      Token and assertion evidence:
      [`products/platform/fuzz`](../products/platform/fuzz/) and
      [`products/evidence/fuzz`](../products/evidence/fuzz/), run each night by
      [`nightly-security.yml`](../.github/workflows/nightly-security.yml). No
      target covers the `registry-platform-script` adapter yet.
- [ ] Data-minimization leak review across logs, error paths, audit records,
      and caches (maintainer work).

## 5. Independent security audit

Deferred until the self-review above is complete, so audit time is spent on
what we could not find ourselves.

- [ ] Audit scope defined (crypto and auth surfaces at minimum).
- [ ] Audit firm engaged; report received and findings resolved or accepted.

## 6. Supply chain and provenance

Current Beta releases verify an attested private candidate before promotion and
publish a signed checksum chain for the exact public inventory
([`VERIFY.md`](VERIFY.md)). Scheduled repeatable-build evidence and its 30-day
OpenSSF claim boundary remain asynchronous 1.0 evidence documented in
[`REPEATABLE-BUILDS.md`](REPEATABLE-BUILDS.md); open tracking issues: GH#122,
GH#129.

- [x] SBOM published per release. Evidence:
      [release workflow](../.github/workflows/release.yml) publishes one
      consolidated SPDX JSON SBOM. The checksum-covered security-evidence
      archive retains image-specific SBOMs and exact scan reports.
- [x] Unsafe-code inventory generated and reviewed. Evidence:
      [`unsafe-code-inventory.md`](notes/unsafe-code-inventory.md).
- [x] Dependency vetting policy documented. Evidence:
      [`dependency-vetting-policy.md`](notes/dependency-vetting-policy.md).
- [x] Historical Crosswalk input and its retirement from current release builds
      documented in `external/`. Evidence:
      [`external/README.md`](../external/README.md).

## 7. Operations and lifecycle

What 1.0 promises the institutions that run this.

- [x] API stability and semver policy published. Evidence:
      [`api-stability.mdx`](../docs/site/src/content/docs/reference/api-stability.mdx),
      "Versioning" and "Promised products".
- [x] Deprecation policy published. Evidence:
      [`api-stability.mdx`](../docs/site/src/content/docs/reference/api-stability.mdx),
      "Deprecation and removal".
- [x] Security support window published. Evidence:
      [`support-window.mdx`](../docs/site/src/content/docs/security/support-window.mdx),
      "Supported versions" and "Major-line end of life".
- [ ] Upgrade and rollback documented and partially exercised. Evidence:
      [exercised run v0.8.3 -> v0.8.4 -> v0.8.3](exercises/upgrade-v0.8.3-to-v0.8.4.md)
      (#203; exercises the draft operate/upgrade-and-rollback page with
      source-built release-tag images; release-artifact verification,
      credential issuance, metrics, the historical Redis replay/nonce path used
      by that release, and anti-rollback monotonic rejection remain outside this
      run).
      The [upgrade rehearsal](../.github/workflows/release-upgrade-rehearsal.yml)
      requires a new installation across the v0.64.0 boundary. Once a release
      at or above that version is public,
      changes to a release manifest, the rehearsal or a rehearsed product run
      [`rehearse-upgrade.py`](scripts/rehearse-upgrade.py). It writes state with the
      previous release's verified Evidence, Notifications, BReg, Casework and
      Booking binaries, upgrades it with binaries built from the source, and
      fails when retained state is no longer served or a row is lost. It
      exercises the forward path and reopens a stopped Notifications
      snapshot with its previous runtime. The [product name
      exercise](exercises/product-names.md) uses fresh databases.
      Install both v0.63.0 and v0.64.0 from scratch. Neither upgrades its predecessor.
      Backup and restore guidance for generated and single-node deployments is
      documented in [`backup-and-restore.mdx` as published at v0.19.0](https://github.com/registrystack/registry-stack/blob/v0.19.0/docs/site/src/content/docs/operate/backup-and-restore.mdx)
      (#226; the page was retired from the published docs with the Relay V1
      cutover, so this evidence is pinned to the last release that carried it
      and needs a Relay V2 replacement before 1.0). The
      [v0.8.4 -> v0.9.0 -> v0.8.4 procedure](exercises/upgrade-v0.8.4-to-v0.9.0.md)
      records the beta-11 migration and rollback gate; it does not claim a
      successful run until finalized-source and published-asset evidence are
      added. The
      [v0.9.0 -> v0.10.0 -> v0.9.0 procedure](exercises/upgrade-v0.9.0-to-v0.10.0.md)
      adds the stopped-writer Notary Redis-to-PostgreSQL cutover, separate Relay
      consultation state bootstrap, multi-instance semantics, and typed-state
      backup and restore gate for beta-12. The
      [v0.10.0 -> v0.11.0 -> v0.10.0 procedure](exercises/upgrade-v0.10.0-to-v0.11.0.md)
      adds beta-13 proof for issuance provenance narrowing, old-evaluation
      rejection and re-evaluation, ambiguous credential rejection, retained
      audit recovery, and version-matched rollback. It requires no database
      migration solely for issuance narrowing and does not claim a successful
      run until finalized-source and published-asset evidence are added.
- [ ] Single-node Compose deployment behind an institution-owned reverse proxy,
      IAM, and front rate limiter documented. Evidence:
      [`single-node-compose-behind-proxy.mdx` as published at v0.19.0](https://github.com/registrystack/registry-stack/blob/v0.19.0/docs/site/src/content/docs/operate/single-node-compose-behind-proxy.mdx)
      (#13; the page was retired from the published docs with the Relay V1
      cutover, so this evidence is pinned to the last release that carried it
      and needs a Relay V2 replacement before 1.0). Kubernetes and
      high-availability profiles remain outside the 1.0 deployment profile.
- [ ] Security-relevant configuration defaults inventoried and reviewed for
      secure-by-default. Inventory
      evidence: [`security-config-defaults.md`](notes/security-config-defaults.md);
      review decisions remain open.
- [ ] DoS posture decided: rate-limit backstops for the products that ship
      today triaged as 1.0-blocking or explicitly deferred with rationale.
- [ ] Vulnerability disclosure flow behind `SECURITY.md` tested end to end.

## 8. Data protection posture

Evidence's pitch is minimum disclosure; it will be held to it.

- [ ] Behavioral guarantee claims extracted from the docs site and verified
      against implementation. Extraction evidence:
      [`behavioral-guarantee-claims.md`](notes/behavioral-guarantee-claims.md);
      implementation verification remains open.
- [ ] Audit log and error path review confirms minimized data never appears
      (overlaps section 4 leak review).
- [x] Retention behavior documented. Evidence:
      [retention-and-persistent-state.mdx](../docs/site/src/content/docs/operate/retention-and-persistent-state.mdx).
- [ ] DPI safeguards mapping current; GDPR alignment notes published.
