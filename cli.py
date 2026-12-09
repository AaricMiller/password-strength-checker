"""Command-line interface for the password strength checker."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from dataclasses import asdict

from .checker import GUESSES_PER_SECOND, StrengthResult, check_password

COLORS = ["\033[91m", "\033[91m", "\033[93m", "\033[92m", "\033[92m"]
RESET = "\033[0m"


def _color(text: str, score: int, enabled: bool) -> str:
    return f"{COLORS[score]}{text}{RESET}" if enabled else text


def _approx(duration: str) -> str:
    return duration if duration.startswith(("less", "more", "instant")) else "~" + duration


def render(result: StrengthResult, use_color: bool = True) -> str:
    """Format a result as human-readable text."""
    bar = "█" * (result.score + 1) * 2 + "░" * (4 - result.score) * 2
    lines = [
        "",
        f"  Strength:   {_color(bar, result.score, use_color)}  "
        f"{_color(result.label, result.score, use_color)} ({result.score}/4)",
        f"  Length:     {result.length} characters",
        f"  Entropy:    ~{result.entropy_bits} bits",
        f"  Crack time: {_approx(result.crack_time)} "
        f"(offline attack at {GUESSES_PER_SECOND:,.0f} guesses/sec)",
    ]
    if result.breach_count is not None:
        status = (f"found in {result.breach_count:,} breaches"
                  if result.breach_count else "not found in known breaches")
        lines.append(f"  Breaches:   {status}")
    if result.warnings:
        lines += ["", "  Warnings:"] + [f"    ! {w}" for w in result.warnings]
    if result.suggestions:
        lines += ["", "  Suggestions:"] + [f"    + {s}" for s in result.suggestions]
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pwcheck",
        description="Estimate how strong a password is and get tips to improve it.",
    )
    parser.add_argument(
        "password", nargs="?",
        help="password to check (omit it to be prompted securely - recommended, "
             "because passwords typed as arguments end up in your shell history)",
    )
    parser.add_argument(
        "-b", "--breach", action="store_true",
        help="also check the Have I Been Pwned breach database (uses k-anonymity; "
             "your password is never sent)",
    )
    parser.add_argument("--json", action="store_true", help="output the result as JSON")
    parser.add_argument("--no-color", action="store_true", help="disable colored output")
    args = parser.parse_args(argv)

    password = args.password
    if password is None:
        if sys.stdin.isatty():
            password = getpass.getpass("Enter a password to check (input is hidden): ")
        else:
            password = sys.stdin.readline().rstrip("\n")
    else:
        print("Note: passwords passed as arguments are saved in your shell history.\n"
              "      Run 'pwcheck' with no arguments to be prompted instead.",
              file=sys.stderr)

    try:
        result = check_password(password, check_breach=args.breach)
    except OSError as exc:  # network problems during the breach check
        print(f"Breach check failed: {exc}. Running offline checks only.", file=sys.stderr)
        result = check_password(password, check_breach=False)

    if args.json:
        print(json.dumps(asdict(result), indent=2))
    else:
        use_color = sys.stdout.isatty() and not args.no_color
        print(render(result, use_color=use_color))
    return 0


if __name__ == "__main__":
    sys.exit(main())
