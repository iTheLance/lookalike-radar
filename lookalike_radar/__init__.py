"""lookalike-radar: find registered, live, mail-capable lookalikes of a domain."""
__version__ = "0.1.0"

from .generate import generate
from .check import check_one, check_many, Finding

__all__ = ["generate", "check_one", "check_many", "Finding", "__version__"]
