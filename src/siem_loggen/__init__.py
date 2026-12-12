"""Deterministic synthetic auth/API security telemetry generator."""
from .generator import GenConfig, generate, write_outputs

__all__ = ["GenConfig", "generate", "write_outputs"]
__version__ = "0.1.0"
