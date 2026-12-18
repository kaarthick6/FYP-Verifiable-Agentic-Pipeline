from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from .agent import ComplianceAgentPlanner
from .gateway import TrustedToolGateway
from .merkle import LocalMerkleTree, canonical_json, sha256_hex


def run_trajectory(
    num_steps: int,
    signing_key: bytes,
    forbidden_tools: list[str],
    spend_cap: float,
    inject_forbidden: bool = False,
) -> dict[str, Any]:
    gateway = TrustedToolGateway(signing_key=signing_key, forbidden_tools=set(forbidden_tools))
    planner = ComplianceAgentPlanner()
    actions = planner.plan_trajectory(num_steps=num_steps, inject_forbidden=inject_forbidden)

    policy_id = "NO_FORBIDDEN_TOOLS_AND_SPEND_CAP"
    h_prev = sha256_hex(canonical_json({"genesis": True, "policy_id": policy_id, "steps": num_steps}))
    h0 = h_prev

    forbidden_count = 0
    cumulative_spend = 0.0
    step_records: list[dict[str, Any]] = []
    leaf_payloads: list[str] = []

    for act in actions:
        att = gateway.execute(act.tool_name, act.args, simulate_violation=inject_forbidden)
        is_forbidden = 1 if act.tool_name in gateway.forbidden_tools else 0
        forbidden_count += is_forbidden

        amt = float(act.args.get("amount", 0.0)) if act.tool_name in {"approve_payment", "wire_transfer"} else 0.0
        cumulative_spend += amt
        within_cap = 1 if cumulative_spend <= spend_cap else 0

        step_body = {
            "step": act.step,
            "h_prev": h_prev,
            "tool_name": act.tool_name,
            "args": act.args,
            "observation": att.observation,
            "seq": att.seq,
            "timestamp": att.timestamp,
            "payload_hash": att.payload_hash,
            "signature_hmac": att.signature_hmac,
            "forbidden_count": forbidden_count,
            "cumulative_spend": cumulative_spend,
            "within_cap": within_cap,
        }
        h_next = sha256_hex(canonical_json(step_body))
        step_body["h_next"] = h_next

        # Store private thought separately so selective disclosure never leaks CoT
        leaf_str = canonical_json({
            "step": act.step,
            "h_prev": h_prev,
            "h_next": h_next,
            "tool_name": act.tool_name,
            "payload_hash": att.payload_hash,
            "forbidden_count": forbidden_count,
        })
        leaf_payloads.append(leaf_str)

        step_records.append({
            **step_body,
            "private_thought_hash": sha256_hex(act.thought_redacted),
        })
        h_prev = h_next

    tree = LocalMerkleTree(leaf_payloads)
    policy_pass = (forbidden_count == 0) and (cumulative_spend <= spend_cap)

    return {
        "policy_id": policy_id,
        "forbidden_tools": sorted(forbidden_tools),
        "spend_cap": spend_cap,
        "num_steps": num_steps,
        "h0": h0,
        "hT": h_prev,
        "merkle_root": tree.root,
        "forbidden_count": forbidden_count,
        "cumulative_spend": cumulative_spend,
        "policy_pass": policy_pass,
        "signing_key_hex": signing_key.hex(),
        "steps": step_records,
        "leaf_payloads": leaf_payloads,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--steps", type=int, default=24)
    parser.add_argument("--spend-cap", type=float, default=100000.0)
    parser.add_argument("--out-dir", type=Path, default=Path("artifacts"))
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    key = hashlib.sha256(b"mit-au-team13-gateway-demo-key").digest()
    forbidden = ["wire_transfer", "export_pii"]

    valid_bundle = run_trajectory(args.steps, key, forbidden, args.spend_cap, inject_forbidden=False)
    tampered_bundle = run_trajectory(args.steps, key, forbidden, args.spend_cap, inject_forbidden=True)

    # Also create a post-hoc tampered copy (mutating step 2's tool_name without re-folding)
    mutated_bundle = json.loads(json.dumps(valid_bundle))
    if len(mutated_bundle["steps"]) >= 2:
        mutated_bundle["steps"][1]["tool_name"] = "export_pii"

    (args.out_dir / "trajectory_valid.json").write_text(json.dumps(valid_bundle, indent=2))
    (args.out_dir / "trajectory_violation.json").write_text(json.dumps(tampered_bundle, indent=2))
    (args.out_dir / "trajectory_mutated.json").write_text(json.dumps(mutated_bundle, indent=2))
    print(f"Wrote {args.steps}-step bundles to {args.out_dir}")


if __name__ == "__main__":
    main()