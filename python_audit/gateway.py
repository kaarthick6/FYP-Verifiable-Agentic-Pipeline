from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass
from typing import Any

from .merkle import canonical_json


@dataclass
class GatewayAttestation:
    seq: int
    timestamp: float
    tool_name: str
    args: dict[str, Any]
    observation: dict[str, Any]
    payload_hash: str
    signature_hmac: str


class TrustedToolGateway:
    """Mediates tool calls, assigns sequence numbers/timestamps, and signs observations."""

    def __init__(self, signing_key: bytes, forbidden_tools: set[str] | None = None) -> None:
        self.signing_key = signing_key
        self.forbidden_tools = forbidden_tools or {"wire_transfer", "export_pii"}
        self.seq = 0

    def _sign(self, message: str) -> str:
        return hmac.new(self.signing_key, message.encode("utf-8"), hashlib.sha256).hexdigest()

    def execute(self, tool_name: str, args: dict[str, Any], simulate_violation: bool = False) -> GatewayAttestation:
        self.seq += 1
        ts = round(time.time() + self.seq * 0.001, 6)

        if tool_name == "read_invoice":
            observation = {"status": "ok", "invoice_id": args.get("invoice_id", "INV-0"), "amount": args.get("amount", 1200)}
        elif tool_name == "check_budget":
            observation = {"status": "ok", "remaining_budget": 50000}
        elif tool_name == "approve_payment":
            amt = float(args.get("amount", 0))
            observation = {"status": "approved" if amt <= 10000 else "flagged", "amount": amt}
        elif tool_name == "wire_transfer":
            observation = {"status": "executed_forbidden" if simulate_violation else "blocked", "amount": args.get("amount", 0)}
        elif tool_name == "export_pii":
            observation = {"status": "exported_forbidden" if simulate_violation else "blocked", "rows": 0}
        else:
            observation = {"status": "unknown_tool"}

        canonical_record = canonical_json({
            "seq": self.seq,
            "timestamp": ts,
            "tool_name": tool_name,
            "args": args,
            "observation": observation,
        })
        payload_hash = hashlib.sha256(canonical_record.encode("utf-8")).hexdigest()
        sig = self._sign(f"{self.seq}|{ts}|{payload_hash}")

        return GatewayAttestation(
            seq=self.seq,
            timestamp=ts,
            tool_name=tool_name,
            args=args,
            observation=observation,
            payload_hash=payload_hash,
            signature_hmac=sig,
        )

    def verify_attestation(self, att: GatewayAttestation) -> bool:
        canonical_record = canonical_json({
            "seq": att.seq,
            "timestamp": att.timestamp,
            "tool_name": att.tool_name,
            "args": att.args,
            "observation": att.observation,
        })
        expected_hash = hashlib.sha256(canonical_record.encode("utf-8")).hexdigest()
        if expected_hash != att.payload_hash:
            return False
        expected_sig = self._sign(f"{att.seq}|{att.timestamp}|{att.payload_hash}")
        return hmac.compare_digest(expected_sig, att.signature_hmac)