"""Password strength evaluation and secure generation utilities."""

import math
import secrets
import string
from dataclasses import dataclass


@dataclass(frozen=True)
class StrengthReport:
    """Result of evaluating a password."""

    length: int
    entropy_bits: float
    rating: str
    suggestions: tuple[str, ...]


COMMON_PATTERNS = ("password", "123456", "qwerty", "admin", "letmein", "welcome")


def estimate_entropy(password: str) -> float:
    """Estimate Shannon-style pool entropy in bits for a password."""
    if not password:
        return 0.0
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)
    if any(c.isspace() for c in password):
        pool += 1
    if pool == 0:
        pool = 1
    return round(len(password) * math.log2(pool), 2)


def analyze_password(password: str) -> StrengthReport:
    """Analyze password strength and return actionable suggestions."""
    suggestions: list[str] = []
    if len(password) < 12:
        suggestions.append("Use at least 12 characters.")
    if not any(c.isupper() for c in password):
        suggestions.append("Add uppercase letters.")
    if not any(c.islower() for c in password):
        suggestions.append("Add lowercase letters.")
    if not any(c.isdigit() for c in password):
        suggestions.append("Add digits.")
    if not any(c in string.punctuation for c in password):
        suggestions.append("Add special symbols.")

    lowered = password.lower()
    if any(pat in lowered for pat in COMMON_PATTERNS):
        suggestions.append("Avoid common dictionary words or sequences.")

    entropy = estimate_entropy(password)
    if any(pat in lowered for pat in COMMON_PATTERNS):
        entropy = round(entropy * 0.5, 2)

    if entropy < 35:
        rating = "weak"
    elif entropy < 55:
        rating = "moderate"
    elif entropy < 75:
        rating = "strong"
    else:
        rating = "very-strong"

    return StrengthReport(
        length=len(password),
        entropy_bits=entropy,
        rating=rating,
        suggestions=tuple(suggestions),
    )


def generate_password(length: int = 16, include_symbols: bool = True) -> str:
    """Generate a random password guaranteed to cover selected character classes."""
    if length < 8:
        raise ValueError("Password length must be at least 8.")
    pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if include_symbols:
        pools.append("!@#$%^&*()-_=+")
    chars = [secrets.choice(p) for p in pools]
    combined = "".join(pools)
    chars.extend(secrets.choice(combined) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)
