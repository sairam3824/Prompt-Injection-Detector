"""
prompt-shield: Security scanner for detecting prompt injection attacks in LLM applications.
"""

from .scanner import Scanner, ScanResult

__all__ = ["Scanner", "ScanResult"]
__version__ = "0.1.0"
