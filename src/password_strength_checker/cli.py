from __future__ import annotations

import argparse
from getpass import getpass
import json
import sys

from .checker import PasswordStrengthChecker
from .policy import PasswordPolicy


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate password strength and organizational policy compliance "
            "without storing or transmitting the password."
        )
    )
    parser.add_argument(
        "--policy",
        help="Path to a JSON password-policy file.",
    )
    parser.add_argument(
        "--username",
        help="Optional username or email used for similarity checks.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print JSON-safe output that excludes the password.",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()

    try:
        policy = (
            PasswordPolicy.from_json(args.policy)
            if args.policy
            else PasswordPolicy()
        )
        checker = PasswordStrengthChecker(policy)
        password = getpass("Enter the password to evaluate: ")
        result = checker.check(password, username=args.username)
    except (ValueError, TypeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nEvaluation cancelled.", file=sys.stderr)
        return 130

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
        return 0 if result.policy_compliant else 1

    print(f"\nPassword strength: {result.rating}")
    print(f"Score: {result.score}/100")
    print(f"Estimated entropy: {result.entropy_bits:.1f} bits")
    print(
        f"Policy compliant: "
        f"{'Yes' if result.policy_compliant else 'No'}"
    )

    if result.failed_checks:
        print("\nPolicy findings:")
        for finding in result.failed_checks:
            print(f"- {finding}")

    if result.recommendations:
        print("\nRecommendations:")
        for recommendation in result.recommendations:
            print(f"- {recommendation}")

    print(
        "\nSecurity notice: The password was evaluated locally "
        "and was not saved."
    )
    return 0 if result.policy_compliant else 1


if __name__ == "__main__":
    raise SystemExit(main())
