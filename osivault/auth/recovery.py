"""
Single-Use Cryptographic Recovery Codes
"""
import secrets
import hashlib
from typing import List
from dataclasses import dataclass


@dataclass
class RecoveryCodesResult:
    plaintext_codes: List[str]
    hashed_codes: List[str]


class RecoveryCodes:
    """
    Generates and verifies single-use cryptographically random recovery codes.
    """
    @classmethod
    def generate(cls, count: int = 10) -> RecoveryCodesResult:
        plaintext_codes = []
        hashed_codes = []
        for _ in range(count):
            # Format: XXXX-XXXX (e.g. A3F9-8B2C)
            part1 = secrets.token_hex(2).upper()
            part2 = secrets.token_hex(2).upper()
            code = f"{part1}-{part2}"
            plaintext_codes.append(code)
            hashed = hashlib.sha256(code.encode("utf-8")).hexdigest()
            hashed_codes.append(hashed)

        return RecoveryCodesResult(
            plaintext_codes=plaintext_codes,
            hashed_codes=hashed_codes,
        )

    @classmethod
    def verify(cls, code: str, hashed_codes: List[str]) -> bool:
        """Verifies if input code matches any unconsumed hashed code."""
        code_hash = hashlib.sha256(code.strip().upper().encode("utf-8")).hexdigest()
        return code_hash in hashed_codes
