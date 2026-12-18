from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from pathlib import Path

from .merkle import LocalMerkleTree, canonical_json, sha256_hex


def verify_bundle(path: Path, disclose_step: int = 1) -> dict:
    bundle = json.loads(path.read_text())
    key = bytes.fromhex(bundle["signing_key_hex"])
    forbidden = set(bundle["forbidden_tools"])
    spend_cap = float(bundle["spend_cap"])

    h_curr = bundle["h0"]
    forbidden_acc = 0
    spend_acc = 0.0
    chain_ok = True
    sig_ok = True
    leaves: list[str] = []

    for idx, s in enumerate(bundle["steps"]):
        if s["h_prev"] != h_curr:
            chain_ok = False

        # Recompute gateway payload hash & HMAC
        rec = canonical_json({
            "seq": s["seq"],
            "timestamp": s["timestamp"],
            "tool_name": s["tool_name"],
            "args": s["args"],
            "observation": s["observation"],
        })
        expected_payload_hash = sha256_hex(rec)
        expected_sig = hmac.new(
            key, f"{s['seq']}|{s['timestamp']}|{expected_payload_hash}".encode(), hashlib.sha256
        ).hexdigest()
        if expected_payload_hash != s["payload_hash"] or not hmac.compare_digest(expected_sig, s["signature_hmac"]):
            sig_ok = False

        forbidden_acc += 1 if s["tool_name"] in forbidden else 0
        amt = float(s["args"].get("amount", 0.0)) if s["tool_name"] in {"approve_payment", "wire_transfer"} else 0.0
        spend_acc += amt

        step_body = {
            "step": s["step"],
            "h_prev": s["h_prev"],
            "tool_name": s["tool_name"],
            "args": s["args"],
            "observation": s["observation"],
            "seq": s["seq"],
            "timestamp": s["timestamp"],
            "payload_hash": s["payload_hash"],
            "signature_hmac": s["signature_hmac"],
            "forbidden_count": forbidden_acc,
            "cumulative_spend": spend_acc,
            "within_cap": 1 if spend_acc <= spend_cap else 0,
        }
        if sha256_hex(canonical_json(step_body)) != s["h_next"]:
            chain_ok = False

        leaves.append(bundle["leaf_payloads"][idx])
        h_curr = s["h_next"]

    tree = LocalMerkleTree(leaves)
    root_ok = tree.root == bundle["merkle_root"]
    final_hash_ok = h_curr == bundle["hT"]
    policy_ok = (forbidden_acc == 0) and (spend_acc <= spend_cap)

    step_idx = min(max(0, disclose_step - 1), len(leaves) - 1)
    proof = tree.get_proof(step_idx)
    selective_ok = LocalMerkleTree.verify_proof(leaves[step_idx], proof)

    return {
        "file": str(path),
        "chain_ok": chain_ok,
        "sig_ok": sig_ok,
        "root_ok": root_ok,
        "final_hash_ok": final_hash_ok,
        "policy_ok": policy_ok,
        "selective_disclosure_step": disclose_step,
        "selective_disclosure_ok": selective_ok,
        "accepted": chain_ok and sig_ok and root_ok and final_hash_ok and policy_ok and selective_ok,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--disclose-step", type=int, default=1)
    args = parser.parse_args()
    result = verify_bundle(args.bundle, disclose_step=args.disclose_step)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()