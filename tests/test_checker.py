from password_strength_checker import (
    PasswordPolicy,
    PasswordStrengthChecker,
)


def make_checker() -> PasswordStrengthChecker:
    policy = PasswordPolicy(
        minimum_length=12,
        maximum_length=128,
        organization_words=("examplecorp",),
        blocked_words=("password", "welcome", "qwerty"),
        minimum_entropy_bits=50,
    )
    return PasswordStrengthChecker(policy)


def test_strong_password_passes() -> None:
    result = make_checker().check(
        "River!Cobalt7Falcon",
        username="mike.perez",
    )
    assert result.policy_compliant is True
    assert result.score >= 70
    assert result.rating in {"Strong", "Very Strong"}


def test_common_password_fails() -> None:
    result = make_checker().check("Password123!")
    assert result.policy_compliant is False
    assert any(
        "blocked" in item.lower()
        for item in result.failed_checks
    )


def test_organization_word_fails() -> None:
    result = make_checker().check("ExampleCorp!2026Secure")
    assert result.policy_compliant is False
    assert any(
        "organization-specific" in item.lower()
        for item in result.failed_checks
    )


def test_username_component_fails() -> None:
    result = make_checker().check(
        "Mike!Secure2026Phrase",
        username="mike.perez@example.com",
    )
    assert result.policy_compliant is False
    assert any(
        "username" in item.lower()
        for item in result.failed_checks
    )


def test_password_never_appears_in_result_dict() -> None:
    password = "DoNotExpose!2026"
    result = make_checker().check(password)
    assert password not in str(result.to_dict())


def test_empty_password_fails_safely() -> None:
    result = make_checker().check("")
    assert result.policy_compliant is False
    assert result.entropy_bits == 0.0
