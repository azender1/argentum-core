"""
verify.py — SafeAgent action_ref conformance verifier
Reproduces action_ref hashes from vectors.json independently.

Usage:
    python verify.py              # verifies all vectors, exits 0 on pass
    python verify.py vectors.json # explicit path

action_ref = SHA-256(JCS({agent_id, action_type, scope, timestamp}))
JCS = RFC 8785 — lexicographic key order, no whitespace, UTF-8

Source: safeagent_exec_guard/mycelium_trail.py:compute_action_ref()
Repo:   https://github.com/azender1/SafeAgent
"""
import hashlib
import json
import sys
import os


def jcs(obj: dict) -> bytes:
    """RFC 8785 canonical JSON — sorted keys, no whitespace, UTF-8."""
    return json.dumps(
        dict(sorted(obj.items())),
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_action_ref(agent_id: str, action_type: str, scope: str, timestamp: str) -> str:
    preimage = {
        "agent_id": agent_id,
        "action_type": action_type,
        "scope": scope,
        "timestamp": timestamp,
    }
    return sha256hex(jcs(preimage))


def verify_vectors(path: str) -> bool:
    with open(path) as f:
        data = json.load(f)

    vectors = data["vectors"]
    passed = 0
    failed = 0

    for v in vectors:
        inp = v["input"]
        expected = v["action_ref"]
        expected_jcs = v.get("canonical_jcs", "")

        # Recompute JCS
        computed_jcs = jcs(inp).decode()
        computed_ref = sha256hex(jcs(inp))

        jcs_match = (computed_jcs == expected_jcs) if expected_jcs else True
        ref_match = computed_ref == expected

        if ref_match and jcs_match:
            print(f"  PASS  {v['description']}")
            print(f"        action_ref: {computed_ref}")
            passed += 1
        else:
            print(f"  FAIL  {v['description']}")
            if not jcs_match:
                print(f"        JCS expected: {expected_jcs}")
                print(f"        JCS computed: {computed_jcs}")
            if not ref_match:
                print(f"        ref expected: {expected}")
                print(f"        ref computed: {computed_ref}")
            failed += 1

    print(f"\n{passed} passed, {failed} failed — implementation: {data.get('implementation', '?')}")
    return failed == 0


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "vectors.json")
    ok = verify_vectors(path)
    sys.exit(0 if ok else 1)
