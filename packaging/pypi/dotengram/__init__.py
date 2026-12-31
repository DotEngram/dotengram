"""DotEngram (`dotengram`) — Zero-Dependency Python SDK (`ABI v8`) for `.engram`."""

from .engram import Engram
from .engram_sdk import EngramCLI, EngramCartridge, EngramModel

__version__ = "2.4.0"
__all__ = ["Engram", "EngramCLI", "EngramCartridge", "EngramModel", "__version__"]
