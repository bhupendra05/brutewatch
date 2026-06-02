"""brutewatch — offline auth.log attack triage."""
from __future__ import annotations

from .core import Event, Incident, Report, Severity, detect, parse_lines

__version__ = "0.1.0"
__all__ = ["parse_lines", "detect", "Event", "Incident", "Report", "Severity"]
