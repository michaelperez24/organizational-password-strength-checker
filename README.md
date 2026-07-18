# Organizational Password Strength Checker

A security-focused Python command-line application that evaluates password strength against a configurable organizational password policy.

## Project goals

- Evaluate passwords locally without storing or transmitting them.
- Allow an organization to define its own password requirements.
- Provide clear, actionable feedback to users.
- Demonstrate Python, secure coding, testing, documentation, and cybersecurity knowledge.

## Security design

- Passwords are entered with hidden terminal input using Python's `getpass`.
- Passwords are never written to logs, files, or reports.
- The program performs all checks locally.
- The application reports only a score, rating, and policy findings.
- The sample implementation does not transmit passwords to an external service.

> Important: This educational tool should not replace enterprise identity-management controls, MFA, rate limiting, breached-password screening, or professionally reviewed authentication systems.

## Features

- Configurable minimum and maximum length
- Uppercase, lowercase, numeric, and special-character checks
- Repeated-character detection
- Sequential-pattern detection
- Common-password detection
- Organization-specific word detection
- Username and email-name detection
- Estimated password entropy
- Human-readable strength rating
- JSON-safe result output that excludes the password
- Unit tests

## Installation

Python 3.10 or newer is recommended.

```bash
git clone https://github.com/YOUR-USERNAME/organizational-password-strength-checker.git
cd organizational-password-strength-checker
python -m venv .venv
```

Activate the environment:

**Windows PowerShell**

```powershell
.venv\Scripts\Activate.ps1
```

**macOS/Linux**

```bash
source .venv/bin/activate
```

Install:

```bash
pip install -e .
```

## Usage

```bash
password-checker --policy examples/policy.json
```

Optionally provide a username or email for similarity checking:

```bash
password-checker --policy examples/policy.json --username mike.perez
```

Request JSON output:

```bash
password-checker --policy examples/policy.json --json
```

The password is requested through a hidden prompt and is never included in the output.

## Run tests

```bash
pip install -e ".[dev]"
pytest
```

## Customize the policy

Edit `examples/policy.json`. Replace sample organization words only with information approved for a public repository.

## Potential future enhancements

- Microsoft Entra ID or Active Directory policy integration
- Flask or FastAPI web interface
- Privacy-preserving breached-password screening
- GitHub Actions CI/CD
- Docker packaging
- Anonymous policy-compliance metrics

## Skills demonstrated

Python · Cybersecurity · Secure Coding · Password Security · JSON · CLI Development · Unit Testing · Git · GitHub

## Ethical use

Use this tool only on systems and policy data you own or are authorized to assess. Never collect, save, or request another person's real password.
