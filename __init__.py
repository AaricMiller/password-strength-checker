"""A password strength checker with pattern detection and breach checking."""

from .checker import StrengthResult, check_breaches, check_password

__all__ = ["StrengthResult", "check_breaches", "check_password"]
__version__ = "1.0.0"
