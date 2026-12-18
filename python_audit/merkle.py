from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class MerkleProof:
    leaf_index: int
    leaf_hash: str
    siblings: list[tuple[str, str]]  # (side_of_sibling: "L" | "R", hash_hex)
    root: str


class LocalMerkleTree:
    """Local SHA-256 Merkle tree with domain separation and duplicate-last-leaf padding."""

    def __init__(self, leaves: list[str]) -> None:
        if not leaves:
            raise ValueError("Merkle tree requires at least one leaf")
        self.leaves: list[str] = [sha256_hex(f"LEAF:{x}") for x in leaves]
        self.levels: list[list[str]] = self._build_levels(self.leaves)

    @staticmethod
    def _hash_pair(left: str, right: str) -> str:
        return sha256_hex(f"NODE:{left}:{right}")

    @classmethod
    def _build_levels(cls, leaves: list[str]) -> list[list[str]]:
        levels = [list(leaves)]
        current = list(leaves)
        while len(current) > 1:
            if len(current) % 2 == 1:
                current.append(current[-1])
            nxt = [
                cls._hash_pair(current[i], current[i + 1])
                for i in range(0, len(current), 2)
            ]
            levels.append(nxt)
            current = nxt
        return levels

    @property
    def root(self) -> str:
        return self.levels[-1][0]

    def get_proof(self, index: int) -> MerkleProof:
        if index < 0 or index >= len(self.leaves):
            raise IndexError("Leaf index out of range")
        siblings: list[tuple[str, str]] = []
        idx = index
        for level in self.levels[:-1]:
            if len(level) % 2 == 1 and idx == len(level) - 1:
                # Paired with itself due to padding
                siblings.append(("R", level[idx]))
            elif idx % 2 == 0:
                siblings.append(("R", level[idx + 1]))
            else:
                siblings.append(("L", level[idx - 1]))
            idx //= 2
        return MerkleProof(
            leaf_index=index,
            leaf_hash=self.leaves[index],
            siblings=siblings,
            root=self.root,
        )

    @staticmethod
    def verify_proof(raw_leaf: str, proof: MerkleProof) -> bool:
        expected_leaf = sha256_hex(f"LEAF:{raw_leaf}")
        if expected_leaf != proof.leaf_hash:
            return False
        acc = proof.leaf_hash
        for side, sib_hash in proof.siblings:
            if side == "R":
                acc = LocalMerkleTree._hash_pair(acc, sib_hash)
            elif side == "L":
                acc = LocalMerkleTree._hash_pair(sib_hash, acc)
            else:
                return False
        return acc == proof.root