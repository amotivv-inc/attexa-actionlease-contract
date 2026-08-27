# Attexa ActionLease Contract

Public, nonsecret protocol fixtures for independent ActionLease/Fleet verifier
interoperability.

## Canonical Artifact

`v1/actionlease-v2-golden.json` is the normative cross-implementation fixture
for `actionlease-http-v2` and `rfc8785-jcs-v1`. It defines all inputs and
expected outputs for:

- RFC 8785 canonicalization and domain-separated preimages;
- receipt-chain identity;
- deterministic test-only receipt and scoped-checkpoint signatures;
- the signed receipt-envelope digest bound by the checkpoint;
- the exact GitHub issue policy and credential descriptor;
- request source, headers, body, execution tuple, and current/legacy digests.

`v2/github-issue-close-golden.json` is the additive typed-profile fixture. It
fixes one issue target, exact PATCH and one-GET closure commitments, the complete
ActionLease profile descriptor, Fleet deployment/profile authority, zero-argument
Fleet request, and the mandatory portable-envelope limitation set.

Consumers must pin a full commit SHA and SHA-256, vendor the exact bytes, and
verify that the pinned commit is reachable from protected `main`. This repository
contains no credentials, bearer leases, production keys, production authority,
or customer data. The fixture's labeled test-only seed is public deterministic
input and must never be used outside interoperability tests.

## Change Policy

- Existing versioned fixtures are immutable after a release references them.
- A semantic contract change adds a new versioned path rather than silently
  rewriting an existing released fixture.
- Pull requests require independent review and green fixture validation.
- Implementations derive expected values from the artifact; they do not update
  implementation and inline expected constants together.

ActionLease and Agent Fleet remain separately versioned private implementations.
This repository is only their public interoperability contract.
