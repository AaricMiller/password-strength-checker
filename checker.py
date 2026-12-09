"""Core password strength analysis.

The checker estimates how hard a password would be to guess by:

1. Working out the size of the character pool it draws from.
2. Discounting characters that follow predictable patterns
   (repeats, sequences, keyboard walks, years, common passwords).
3. Turning what is left into an entropy estimate (in bits) and a
   rough "time to crack" figure for an offline attacker.

It can also (optionally) check the Have I Been Pwned breach database
using k-anonymity, so the password itself never leaves your machine.
"""

from __future__ import annotations

import hashlib
import math
import re
import string
import urllib.request
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources

# Assumed attacker speed: an offline attack against a fast, unsalted hash
# on a GPU rig. Real-world speed varies enormously with the hashing algorithm.
GUESSES_PER_SECOND = 1e10

LABELS = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]

# Entropy (bits) needed to reach each score: 0 -> 1 at 28 bits, etc.
SCORE_THRESHOLDS = [28, 36, 60, 80]

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]
SEQUENCE_SOURCES = [
    s
    for base in [string.ascii_lowercase, string.digits, *KEYBOARD_ROWS]
    for s in (base, base[::-1])  # ascending and descending
]

# Common "leetspeak" substitutions, e.g. p@ssw0rd -> password.
LEET_MAP = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
     "@": "a", "$": "s", "!": "i"}
)

YEAR_PATTERN = re.compile(r"19[5-9]\d|20[0-4]\d")
TRAILING_JUNK = re.compile(r"[\d!@#$%^&*?.]+$")

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"


@dataclass
class StrengthResult:
    """The outcome of a password check. The password itself is never stored."""

    length: int
    score: int  # 0 (very weak) to 4 (very strong)
    label: str
    entropy_bits: float
    crack_time: str
    warnings: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    breach_count: int | None = None  # None means "not checked"


@lru_cache(maxsize=1)
def load_common_passwords() -> frozenset[str]:
    """Load the bundled list of commonly used passwords."""
    text = (
        resources.files("password_checker")
        .joinpath("common_passwords.txt")
        .read_text(encoding="utf-8")
    )
    return frozenset(
        line.strip().lower()
        for line in text.splitlines()
        if line.strip() and not line.startswith("#")
    )


def character_pool_size(password: str) -> int:
    """Estimate how many possible characters each position could hold."""
    pool = 0
    if any(c in string.ascii_lowercase for c in password):
        pool += 26
    if any(c in string.ascii_uppercase for c in password):
        pool += 26
    if any(c in string.digits for c in password):
        pool += 10
    if any(c in string.punctuation or c == " " for c in password):
        pool += 33
    if any(ord(c) > 127 for c in password):
        pool += 100  # rough allowance for non-ASCII characters
    return pool


def _mark_patterns(lower: str) -> tuple[list[bool], set[str]]:
    """Flag characters that are predictable given the one before them.

    Returns a mask (True = predictable) and the set of pattern types found.
    The first character of each pattern is kept as "unpredictable", since an
    attacker still has to guess where the pattern starts.
    """
    n = len(lower)
    predictable = [False] * n
    found: set[str] = set()

    # Repeated characters: "aaa", "1111"
    for m in re.finditer(r"(.)\1{2,}", lower):
        found.add("repeat")
        for i in range(m.start() + 1, m.end()):
            predictable[i] = True

    # Sequences and keyboard walks: "abc", "321", "qwerty", "asdf"
    i = 0
    while i < n:
        longest = 1
        for source in SEQUENCE_SOURCES:
            k = 1
            while i + k < n and lower[i : i + k + 1] in source:
                k += 1
            longest = max(longest, k)
        if longest >= 3:
            found.add("sequence")
            for x in range(i + 1, i + longest):
                predictable[x] = True
            i += longest
        else:
            i += 1

    # Years: "1998", "2024"
    for m in YEAR_PATTERN.finditer(lower):
        found.add("year")
        for x in range(m.start() + 1, m.end()):
            predictable[x] = True

    # Common passwords hidden inside a longer one: "MyPassword!", "dr@gon99"
    leet = lower.translate(LEET_MAP)
    for word in load_common_passwords():
        if len(word) < 5 or not word.isalpha():
            continue
        for text in (lower, leet):
            start = text.find(word)
            while start != -1:
                found.add("common_word")
                for x in range(start + 1, start + len(word)):
                    predictable[x] = True
                start = text.find(word, start + 1)

    return predictable, found


def _is_common_password(password: str) -> bool:
    """True if the password, or a lightly disguised version of it, is common."""
    common = load_common_passwords()
    lower = password.lower()
    stripped = TRAILING_JUNK.sub("", lower)
    candidates = {lower, stripped, lower.translate(LEET_MAP), stripped.translate(LEET_MAP)}
    return any(c and c in common for c in candidates)


def format_duration(seconds: float) -> str:
    """Turn a number of seconds into a friendly approximate duration."""
    if seconds < 1:
        return "less than a second"
    year = 365 * 24 * 3600
    if seconds >= year * 1_000_000:
        return "more than a million years"
    units = [("year", year), ("month", 30 * 24 * 3600), ("day", 24 * 3600),
             ("hour", 3600), ("minute", 60), ("second", 1)]
    for name, size in units:
        if seconds >= size:
            count = int(seconds // size)
            return f"{count:,} {name}{'' if count == 1 else 's'}"
    return "less than a second"  # unreachable, keeps type checkers happy


def score_from_entropy(bits: float) -> int:
    """Map an entropy estimate to a 0-4 score."""
    return sum(bits >= threshold for threshold in SCORE_THRESHOLDS)


def check_breaches(password: str, timeout: float = 5.0) -> int:
    """Return how many times a password appears in the Have I Been Pwned database.

    Uses the k-anonymity range API: only the first 5 characters of the
    password's SHA-1 hash are sent, and the match is done locally.
    Raises urllib.error.URLError (or OSError) if the service can't be reached.
    """
    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    request = urllib.request.Request(
        HIBP_RANGE_URL.format(prefix=prefix),
        headers={"User-Agent": "password-strength-checker", "Add-Padding": "true"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read().decode("utf-8")
    for line in body.splitlines():
        hash_suffix, _, count = line.strip().partition(":")
        if hash_suffix == suffix:
            return int(count)
    return 0


def check_password(password: str, check_breach: bool = False) -> StrengthResult:
    """Analyse a password and return its estimated strength with feedback."""
    if not password:
        return StrengthResult(
            length=0, score=0, label=LABELS[0], entropy_bits=0.0,
            crack_time="instant", warnings=["Password is empty."],
            suggestions=["Choose a password of at least 12 characters."],
        )

    lower = password.lower()
    warnings: list[str] = []
    suggestions: list[str] = []

    # --- Entropy estimate -------------------------------------------------
    pool = character_pool_size(password)
    predictable, patterns = _mark_patterns(lower)
    effective_length = predictable.count(False)
    entropy = effective_length * math.log2(pool)

    is_common = _is_common_password(password)
    if is_common:
        # Attackers try lists of common passwords (and their variants) first.
        entropy = min(entropy, 10.0)

    # --- Score --------------------------------------------------------------
    score = score_from_entropy(entropy)
    if is_common:
        score = 0
    elif len(password) < 8:
        score = min(score, 1)

    # --- Feedback -----------------------------------------------------------
    if is_common:
        warnings.append("This is a very common password (or a simple variation of one).")
    if "common_word" in patterns and not is_common:
        warnings.append("Contains a commonly used password as part of it.")
    if "repeat" in patterns:
        warnings.append("Contains repeated characters like 'aaa' or '111'.")
    if "sequence" in patterns:
        warnings.append("Contains a sequence or keyboard pattern like 'abc', '123' or 'qwerty'.")
    if "year" in patterns:
        warnings.append("Contains a year, which is easy to guess (birthdays, anniversaries).")

    if len(password) < 12:
        suggestions.append("Use at least 12 characters - 16 or more is even better.")
    if len(password) < 16:
        missing = []
        if not any(c.islower() for c in password):
            missing.append("lowercase letters")
        if not any(c.isupper() for c in password):
            missing.append("uppercase letters")
        if not any(c.isdigit() for c in password):
            missing.append("numbers")
        if not any(c in string.punctuation or c == " " for c in password):
            missing.append("symbols")
        if missing:
            suggestions.append("Add " + ", ".join(missing) + ".")
    if patterns or is_common:
        suggestions.append("Avoid predictable patterns, names, dates and common words.")
    if score < 3:
        suggestions.append(
            "Try a passphrase: 4+ random, unrelated words (e.g. 'violin-cactus-orbit-meadow')."
        )
        suggestions.append("Better still, let a password manager generate and store it for you.")

    # --- Optional breach check ------------------------------------------------
    breach_count = None
    if check_breach:
        breach_count = check_breaches(password)
        if breach_count:
            score = 0
            warnings.insert(
                0,
                f"This password has appeared in {breach_count:,} data breaches. "
                "Do not use it anywhere.",
            )

    guesses = 2 ** max(entropy - 1, 0)  # on average, half the space is searched
    crack_time = format_duration(guesses / GUESSES_PER_SECOND)

    return StrengthResult(
        length=len(password),
        score=score,
        label=LABELS[score],
        entropy_bits=round(entropy, 1),
        crack_time=crack_time,
        warnings=warnings,
        suggestions=suggestions,
        breach_count=breach_count,
    )
