"""MiniDump Analyzer - Parse and inspect Windows MiniDump (.dmp) files."""

from .parser import MiniDumpParser

__version__ = "0.1.0"
__all__ = ["MiniDumpParser"]
