from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class PasswordPolicy:
    """Configurable password requirements for an organization."""

    minimum_length: int = 14
    maximum_length: int = 128
    require_uppercase: bool = True
    require_lowercase: bool = True
    require_number: bool = True
    require_special: bool = True
    maximum_repeated_characters: int = 2
    blocked_words: tuple[str, ...] = field(
        default_factory=lambda: (
            "password", "welcome", "letmein", "admin", "qwerty", "changeme"
        )
    )
    organization_words: tuple[str, ...] = field(default_factory=tuple)
    minimum_entropy_bits: float = 60.0

    @classmethod
    def from_json(cls, path: str | Path) -> "PasswordPolicy":
        policy_path = Path(path)
        try:
            raw: dict[str, Any] = json.loads(policy_path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ValueError(f"Policy file not found: {policy_path}") from exc
        except json.JSONDecodeError as exc:
            raise ValueError(f"Policy file contains invalid JSON: {exc}") from exc

        data = dict(raw)
        for key in ("blocked_words", "organization_words"):
            if key in data:
                if not isinstance(data[key], list):
                    raise ValueError(f"'{key}' must be a JSON array.")
                data[key] = tuple(
                    str(item).strip().lower()
                    for item in data[key]
                    if str(item).strip()
                )

        policy = cls(**data)
        policy.validate()
        return policy

    def validate(self) -> None:
        if self.minimum_length < 1:
            raise ValueError("minimum_length must be at least 1.")
        if self.maximum_length < self.minimum_length:
            raise ValueError(
                "maximum_length must be greater than or equal to minimum_length."
            )
        if self.maximum_repeated_characters < 1:
            raise ValueError("maximum_repeated_characters must be at least 1.")
        if self.minimum_entropy_bits < 0:
            raise ValueError("minimum_entropy_bits cannot be negative.")
