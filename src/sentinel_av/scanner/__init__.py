"""Malware file scanning modules (SHA-256 signatures, YARA rules, and heuristics)."""

from sentinel_av.scanner.engine import FileScanner, generate_eicar_bytes
from sentinel_av.scanner.hash_db import HashDatabase
from sentinel_av.scanner.heuristics import HeuristicAnalyzer
from sentinel_av.scanner.rule_engine import RuleEngine

__all__ = [
    "FileScanner",
    "HashDatabase",
    "HeuristicAnalyzer",
    "RuleEngine",
    "generate_eicar_bytes",
]
