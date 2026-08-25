#!/usr/bin/env python3
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


FIXTURE = Path("v1/actionlease-v2-golden.json")
TYPED_FIXTURE = Path("v2/github-issue-close-golden.json")
ED25519_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def strict_pairs(items):
    keys = [key for key, _ in items]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate JSON key")
    return dict(items)


def canonical(value):
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def domain_digest(domain, value):
    return digest(domain.encode() + b"\0" + canonical(value))


def raw_url_decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def verify_signature(public_der, signature, message):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        public_path = root / "public.der"
        signature_path = root / "signature.bin"
        message_path = root / "message.bin"
        public_path.write_bytes(public_der)
        signature_path.write_bytes(signature)
        message_path.write_bytes(message)
        result = subprocess.run(
            [
                "openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(public_path),
                "-keyform", "DER", "-rawin", "-sigfile", str(signature_path),
                "-in", str(message_path),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        require(result.returncode == 0, "Ed25519 signature verification failed")


value = json.loads(FIXTURE.read_text(encoding="utf-8"), object_pairs_hook=strict_pairs)
require(
    set(value) == {
        "schema", "canonicalization", "jcs", "receipt_chain", "evidence",
        "github_issue", "legacy_execution_request_digest",
    },
    "unexpected top-level fixture shape",
)
require(value["schema"] == "attexa.actionlease.cross-repo-golden.v1", "unexpected schema")
require(value["canonicalization"] == "rfc8785-jcs-v1", "unexpected canonicalization")

jcs = value["jcs"]
require(canonical(jcs["value"]).decode() == jcs["canonical"], "JCS canonical value mismatch")
require(
    domain_digest(jcs["domain"], jcs["value"]) == jcs["preimage_sha256"],
    "JCS preimage digest mismatch",
)

chain = value["receipt_chain"]
chain_value = {
    "canonicalization": value["canonicalization"],
    "signer_fingerprint": chain["signer_fingerprint"],
}
require(
    domain_digest("actionlease/receipt-chain/v1", chain_value) == chain["digest"],
    "receipt-chain digest mismatch",
)
require(chain["digest"][:24] == chain["chain_id"], "receipt-chain ID mismatch")

evidence = value["evidence"]
require(
    set(evidence) == {
        "test_only_seed_base64url", "public_key_base64url", "signer_fingerprint",
        "receipt_canonical", "receipt_envelope", "receipt_envelope_digest",
        "checkpoint_canonical", "checkpoint_envelope",
    },
    "unexpected evidence vector shape",
)
seed = raw_url_decode(evidence["test_only_seed_base64url"])
public_key = raw_url_decode(evidence["public_key_base64url"])
require(len(seed) == 32 and len(public_key) == 32, "invalid Ed25519 key length")
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    private_path = root / "private.der"
    derived_path = root / "public.der"
    private_path.write_bytes(ED25519_PKCS8_PREFIX + seed)
    subprocess.run(
        ["openssl", "pkey", "-inform", "DER", "-in", str(private_path), "-pubout", "-outform", "DER", "-out", str(derived_path)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    public_der = derived_path.read_bytes()
require(public_der == ED25519_SPKI_PREFIX + public_key, "public key does not derive from test seed")
require(digest(public_key) == evidence["signer_fingerprint"], "signer fingerprint mismatch")

receipt_envelope = evidence["receipt_envelope"]
receipt = receipt_envelope["receipt"]
receipt_canonical = canonical(receipt)
require(receipt_canonical.decode() == evidence["receipt_canonical"], "receipt canonical form mismatch")
verify_signature(
    public_der,
    raw_url_decode(receipt_envelope["signature"]),
    b"actionlease/receipt/v1\0" + receipt_canonical,
)
require(
    domain_digest("actionlease/receipt-envelope/v1", receipt_envelope)
    == evidence["receipt_envelope_digest"],
    "receipt-envelope digest mismatch",
)

checkpoint_envelope = evidence["checkpoint_envelope"]
checkpoint = checkpoint_envelope["checkpoint"]
checkpoint_canonical = canonical(checkpoint)
require(checkpoint_canonical.decode() == evidence["checkpoint_canonical"], "checkpoint canonical form mismatch")
verify_signature(
    public_der,
    raw_url_decode(checkpoint_envelope["signature"]),
    b"actionlease/checkpoint/v1\0" + checkpoint_canonical,
)
require(checkpoint["kind"] == "receipt_anchor", "checkpoint scope mismatch")
require(checkpoint["receipt_id"] == receipt["receipt_id"], "checkpoint receipt mismatch")
require(checkpoint["chain_id"] == receipt["chain_id"], "checkpoint chain mismatch")
require(checkpoint["latest_sequence"] == receipt["sequence"], "checkpoint sequence mismatch")
require(
    checkpoint["latest_receipt_digest"] == evidence["receipt_envelope_digest"],
    "checkpoint receipt-envelope binding mismatch",
)
signed_chain_value = {
    "canonicalization": value["canonicalization"],
    "signer_fingerprint": evidence["signer_fingerprint"],
}
require(
    domain_digest("actionlease/receipt-chain/v1", signed_chain_value)[:24] == receipt["chain_id"],
    "signed receipt-chain ID mismatch",
)

github = value["github_issue"]
require(
    set(github) == {
        "owner", "repository", "policy", "credential", "request",
        "policy_digest", "credential_digest", "request_digest",
    },
    "unexpected GitHub vector shape",
)
path = f'/repos/{github["owner"]}/{github["repository"]}/issues'
url = f'https://{github["policy"]["host"]}:{github["policy"]["port"]}{path}'
require(github["policy"]["paths"] == [path], "GitHub policy path mismatch")
require(github["request"]["execution"]["url"] == url, "GitHub execution URL mismatch")
require(
    domain_digest("actionlease/policy/v1", github["policy"]) == github["policy_digest"],
    "GitHub policy digest mismatch",
)
require(
    domain_digest("actionlease/credential/v1", github["credential"])
    == github["credential_digest"],
    "GitHub credential digest mismatch",
)
body = json.dumps(
    {"title": github["request"]["title"], "body": github["request"]["body"]},
    ensure_ascii=False,
    separators=(",", ":"),
).encode()
execution = github["request"]["execution"]
require(digest(body) == execution["body_sha256"], "GitHub body digest mismatch")
require(len(body) == execution["body_size"], "GitHub body size mismatch")
header_bytes = "".join(
    f"{name}:{github['request']['headers'][name]}\n"
    for name in sorted(github["request"]["headers"])
).encode()
require(digest(header_bytes) == execution["request_headers_digest"], "GitHub header digest mismatch")
require(
    domain_digest("actionlease/execution-request/v1", execution) == github["request_digest"],
    "GitHub execution-request digest mismatch",
)
legacy = {
    "Method": execution["method"], "URL": execution["url"],
    "Body": execution["body_sha256"], "Headers": execution["request_headers_digest"],
    "Size": execution["body_size"],
}
require(
    digest(json.dumps(legacy, separators=(",", ":")).encode())
    == value["legacy_execution_request_digest"],
    "legacy execution-request digest mismatch",
)

typed = json.loads(TYPED_FIXTURE.read_text(encoding="utf-8"), object_pairs_hook=strict_pairs)
require(
    set(typed) == {
        "schema", "canonicalization", "actionlease_profile", "credential",
        "mutation", "closure", "fleet_profile", "fleet_request", "limitations",
    },
    "unexpected typed-close fixture shape",
)
require(
    typed["schema"] == "attexa.actionlease.github-issue-close-golden.v1"
    and typed["canonicalization"] == "rfc8785-jcs-v1",
    "unexpected typed-close fixture authority",
)
action_profile = typed["actionlease_profile"]
profile_descriptor = action_profile["descriptor"]
require(
    domain_digest("actionlease/action-profile/v1", profile_descriptor)
    == action_profile["digest"],
    "typed ActionLease profile digest mismatch",
)
typed_credential = typed["credential"]
require(
    domain_digest("actionlease/credential/v1", typed_credential["descriptor"])
    == typed_credential["digest"],
    "typed credential digest mismatch",
)
mutation = typed["mutation"]
typed_body = json.dumps(mutation["body"], sort_keys=True, separators=(",", ":")).encode()
typed_headers = mutation["headers"]
typed_header_bytes = "".join(f"{name}:{typed_headers[name]}\n" for name in sorted(typed_headers)).encode()
require(typed_body == b'{"state":"closed"}', "typed close body is not exact")
require(digest(typed_body) == mutation["execution"]["body_sha256"], "typed body digest mismatch")
require(len(typed_body) == mutation["execution"]["body_size"] == 18, "typed body size mismatch")
require(
    digest(typed_header_bytes) == mutation["execution"]["request_headers_digest"],
    "typed header digest mismatch",
)
require(
    domain_digest("actionlease/execution-request/v1", mutation["execution"])
    == mutation["request_digest"],
    "typed execution-request digest mismatch",
)
closure = typed["closure"]
require(
    domain_digest("actionlease/closure-request/v1", closure["request"])
    == closure["request_digest"],
    "typed closure-request digest mismatch",
)
require(
    profile_descriptor["url"] == mutation["execution"]["url"]
    == profile_descriptor["closure_url"] == closure["request"]["url"],
    "typed mutation and closure targets differ",
)
require(
    profile_descriptor["body_sha256"] == mutation["execution"]["body_sha256"]
    and profile_descriptor["body_size"] == mutation["execution"]["body_size"]
    and profile_descriptor["request_headers"] == typed_headers
    and profile_descriptor["request_headers_digest"] == mutation["execution"]["request_headers_digest"],
    "typed profile does not bind the exact mutation",
)
require(
    profile_descriptor["closure_method"] == closure["request"]["method"] == "GET"
    and profile_descriptor["closure_status"] == closure["expected_status"] == 200
    and profile_descriptor["closure_state"] == closure["top_level_state"] == "closed"
    and profile_descriptor["closure_max_attempts"] == closure["max_attempts"] == 1,
    "typed profile does not bind the exact closure",
)
fleet_profile = typed["fleet_profile"]
require(
    domain_digest("attexa/fleet/actionlease-profile/v3", fleet_profile["descriptor"])
    == fleet_profile["digest"],
    "Fleet typed-profile digest mismatch",
)
fleet_request = typed["fleet_request"]
require(
    domain_digest("attexa/fleet/actionlease-operation-request/v3", fleet_request["value"])
    == fleet_request["digest"],
    "Fleet typed-request digest mismatch",
)
require(
    fleet_request["value"]["profile_id"] == action_profile["profile_id"]
    == fleet_profile["descriptor"]["github_issue_close"]["profile_id"],
    "typed profile IDs differ",
)
expected_limitations = sorted([
    "actionlease_local_state_is_not_worm",
    "closure_observation_does_not_prove_causality",
    "closure_observation_is_point_in_time",
    "closure_response_body_not_retained",
    "embedded_actionlease_public_key_requires_external_pin",
    "embedded_fleet_public_key_requires_external_pin",
    "github_credential_scope_and_expiry_are_externally_provisioned",
    "upstream_and_guest_outside_actionlease_trust_boundary",
    "witness_publication_not_part_of_core",
])
require(typed["limitations"] == expected_limitations, "portable evidence limitations mismatch")

print("ActionLease contract fixture passed semantic and cryptographic verification")
