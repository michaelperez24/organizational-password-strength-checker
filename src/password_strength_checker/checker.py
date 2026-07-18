from __future__ import annotations

from dataclasses import asdict, dataclass
import math
import re
import string
from typing import Iterable

from .policy import PasswordPolicy


SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)


@dataclass(frozen=True)
class PasswordCheckResult:
    """Safe-to-display password evaluation result."""

    score: int
    rating: str
    entropy_bits: float
    policy_compliant: bool
    passed_checks: tuple[str, ...]
    failed_checks: tuple[str, ...]
    recommendations: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class PasswordStrengthChecker:
    """Evaluate passwords without storing or transmitting them."""

    def __init__(self, policy: PasswordPolicy) -> None:
        policy.validate()
        self.policy = policy

    def check(
        self, password: str, username: str | None = None
    ) -> PasswordCheckResult:
        if not isinstance(password, str):
            raise TypeError("password must be a string.")

        passed: list[str] = []
        failed: list[str] = []
        recommendations: list[str] = []
        score = 0
        length = len(password)

        if self.policy.minimum_length <= length <= self.policy.maximum_length:
            passed.append("Password length meets policy.")
            score += min(
                30,
                10 + max(0, length - self.policy.minimum_length) * 2,
            )
        else:
            failed.append(
                f"Password length must be between {self.policy.minimum_length} "
                f"and {self.policy.maximum_length} characters."
            )
            recommendations.append(
                f"Use at least {self.policy.minimum_length} characters."
            )

        character_checks = (
            (
                "uppercase letter",
                any(char.isupper() for char in password),
                self.policy.require_uppercase,
            ),
            (
                "lowercase letter",
                any(char.islower() for char in password),
                self.policy.require_lowercase,
            ),
            (
                "number",
                any(char.isdigit() for char in password),
                self.policy.require_number,
            ),
            (
                "special character",
                any(char in string.punctuation for char in password),
                self.policy.require_special,
            ),
        )

        for label, present, required in character_checks:
            if present:
                passed.append(f"Contains at least one {label}.")
                score += 10
            elif required:
                failed.append(f"Missing required {label}.")
                recommendations.append(f"Add at least one {label}.")
            else:
                passed.append(f"{label.title()} is optional under this policy.")

        normalized = password.casefold()

        if self._find_terms(normalized, self.policy.blocked_words):
            failed.append("Contains a common or blocked password term.")
            recommendations.append(
                "Avoid common passwords and predictable words."
            )
            score -= 20
        else:
            passed.append("Does not contain a configured blocked word.")
            score += 10

        if self._find_terms(normalized, self.policy.organization_words):
            failed.append("Contains an organization-specific term.")
            recommendations.append(
                "Avoid company, unit, product, mission, or organization names."
            )
            score -= 15
        else:
            passed.append(
                "Does not contain a configured organization-specific term."
            )
            score += 5

        username_terms = self._username_terms(username)
        if username_terms and self._find_terms(normalized, username_terms):
            failed.append(
                "Contains all or part of the username or email name."
            )
            recommendations.append(
                "Do not include the username, email name, or display name."
            )
            score -= 15
        else:
            passed.append(
                "Does not contain the supplied username or email name."
            )
            score += 5

        if self._has_excessive_repetition(password):
            failed.append("Contains too many repeated characters.")
            recommendations.append(
                "Avoid repeated characters such as aaa, 111, or !!!."
            )
            score -= 10
        else:
            passed.append(
                "Does not contain excessive repeated characters."
            )
            score += 5

        if self._contains_sequence(normalized):
            failed.append("Contains a predictable sequence.")
            recommendations.append(
                "Avoid sequences such as abc, 123, qwerty, or their reverse."
            )
            score -= 10
        else:
            passed.append(
                "Does not contain a configured predictable sequence."
            )
            score += 5

        entropy = self._estimate_entropy(password)
        if entropy >= self.policy.minimum_entropy_bits:
            passed.append("Estimated entropy meets policy.")
            score += 10
        else:
            failed.append(
                f"Estimated entropy is below the "
                f"{self.policy.minimum_entropy_bits:.0f}-bit target."
            )
            recommendations.append(
                "Increase length and use a less predictable passphrase."
            )

        score = max(0, min(100, score))

        return PasswordCheckResult(
            score=score,
            rating=self._rating(score),
            entropy_bits=round(entropy, 1),
            policy_compliant=len(failed) == 0,
            passed_checks=tuple(passed),
            failed_checks=tuple(failed),
            recommendations=tuple(dict.fromkeys(recommendations)),
        )

    @staticmethod
    def _find_terms(
        password: str, terms: Iterable[str]
    ) -> tuple[str, ...]:
        matches = []
        for term in terms:
            normalized_term = term.strip().casefold()
            if len(normalized_term) >= 3 and normalized_term in password:
                matches.append(normalized_term)
        return tuple(matches)

    @staticmethod
    def _username_terms(username: str | None) -> tuple[str, ...]:
        if not username:
            return ()
        local_part = username.split("@", maxsplit=1)[0].casefold()
        tokens = re.split(r"[^a-z0-9]+", local_part)
        terms = {local_part}
        terms.update(token for token in tokens if len(token) >= 3)
        return tuple(terms)

    def _has_excessive_repetition(self, password: str) -> bool:
        threshold = self.policy.maximum_repeated_characters + 1
        if not password:
            return False
        return re.search(
            rf"(.)\1{{{threshold - 1},}}", password
        ) is not None

    @staticmethod
    def _contains_sequence(
        password: str, minimum_sequence_length: int = 3
    ) -> bool:
        for sequence in SEQUENCES:
            reverse = sequence[::-1]
            for index in range(
                len(sequence) - minimum_sequence_length + 1
            ):
                segment = sequence[
                    index:index + minimum_sequence_length
                ]
                reverse_segment = reverse[
                    index:index + minimum_sequence_length
                ]
                if segment in password or reverse_segment in password:
                    return True
        return False

    @staticmethod
    def _estimate_entropy(password: str) -> float:
        if not password:
            return 0.0

        pool_size = 0
        if any(char.islower() for char in password):
            pool_size += 26
        if any(char.isupper() for char in password):
            pool_size += 26
        if any(char.isdigit() for char in password):
            pool_size += 10
        if any(char in string.punctuation for char in password):
            pool_size += len(string.punctuation)
        if any(
            not (char.isalnum() or char in string.punctuation)
            for char in password
        ):
            pool_size += 20

        return len(password) * math.log2(max(pool_size, 1))

    @staticmethod
    def _rating(score: int) -> str:
        if score >= 85:
            return "Very Strong"
        if score >= 70:
            return "Strong"
        if score >= 50:
            return "Moderate"
        if score >= 30:
            return "Weak"
        return "Very Weak"
