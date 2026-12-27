"""YARA-compatible rule engine with pure-Python fallback.

Uses `yara-python` automatically when installed; otherwise parses and evaluates
standard `.yar` rule files in pure Python so Windows users do not require
C/C++ build tools to get started.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from sentinel_av.models import ThreatFinding

try:
    import yara  # type: ignore

    HAS_YARA_PYTHON = True
except ImportError:
    yara = None
    HAS_YARA_PYTHON = False


@dataclass
class _StringPattern:
    identifier: str
    pattern_bytes: bytes
    nocase: bool = False


@dataclass
class _FallbackRule:
    name: str
    meta: dict[str, str] = field(default_factory=dict)
    strings: list[_StringPattern] = field(default_factory=list)
    condition: str = "any of them"


_RULE_BLOCK_RE = re.compile(
    r"rule\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\{(?P<body>.*?)\}",
    re.DOTALL,
)
_META_LINE_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"')
_STRING_LINE_RE = re.compile(
    r'(\$[A-Za-z0-9_]+)\s*=\s*"((?:[^"\\]|\\.)*)"(?P<mods>(?:\s+(?:nocase|ascii|wide|fullword))*)',
)
_N_OF_THEM_RE = re.compile(r"(\d+)\s+of\s+them", re.IGNORECASE)


def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def _unescape_yara_string(raw: str) -> str:
    return (
        raw.replace("\\\\", "\\")
        .replace('\\"', '"')
        .replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\t", "\t")
    )


def _parse_fallback_rules(source: str) -> list[_FallbackRule]:
    cleaned = _strip_comments(source)
    rules: list[_FallbackRule] = []
    for match in _RULE_BLOCK_RE.finditer(cleaned):
        name = match.group("name")
        body = match.group("body")

        sections: dict[str, str] = {}
        section_matches = list(re.finditer(r"\b(meta|strings|condition)\s*:", body))
        for idx, sm in enumerate(section_matches):
            sec_name = sm.group(1)
            start = sm.end()
            end = section_matches[idx + 1].start() if idx + 1 < len(section_matches) else len(body)
            sections[sec_name] = body[start:end].strip()

        meta: dict[str, str] = {}
        if "meta" in sections:
            for k, v in _META_LINE_RE.findall(sections["meta"]):
                meta[k] = v

        strings: list[_StringPattern] = []
        if "strings" in sections:
            for ident, raw_val, mods in _STRING_LINE_RE.findall(sections["strings"]):
                unescaped = _unescape_yara_string(raw_val)
                nocase = "nocase" in mods.lower().split()
                strings.append(
                    _StringPattern(
                        identifier=ident,
                        pattern_bytes=unescaped.encode("utf-8", errors="ignore"),
                        nocase=nocase,
                    )
                )

        condition = sections.get("condition", "any of them").strip()
        rules.append(_FallbackRule(name=name, meta=meta, strings=strings, condition=condition))
    return rules


class RuleEngine:
    """Evaluates YARA rules against file contents."""

    def __init__(self, rules_path: Path | None = None) -> None:
        self.rules_path = rules_path
        self._compiled_yara = None
        self._fallback_rules: list[_FallbackRule] = []
        self.backend = "pure-python"
        self.reload()

    def reload(self) -> None:
        self._compiled_yara = None
        self._fallback_rules = []
        if not self.rules_path or not self.rules_path.exists():
            return

        source = self.rules_path.read_text(encoding="utf-8")
        if HAS_YARA_PYTHON and yara is not None:
            try:
                self._compiled_yara = yara.compile(source=source)
                self.backend = "yara-python"
                return
            except Exception:
                # Fall back gracefully if yara-python fails to compile
                pass

        self._fallback_rules = _parse_fallback_rules(source)
        self.backend = "pure-python"

    @property
    def rule_count(self) -> int:
        if self._compiled_yara is not None:
            # Count rule blocks in source for reporting
            if self.rules_path and self.rules_path.exists():
                return len(_RULE_BLOCK_RE.findall(_strip_comments(self.rules_path.read_text(encoding="utf-8"))))
            return 0
        return len(self._fallback_rules)

    def scan_bytes(self, data: bytes) -> list[ThreatFinding]:
        """Run all loaded YARA rules against raw file bytes."""
        if not data:
            return []

        if self._compiled_yara is not None:
            findings: list[ThreatFinding] = []
            for match in self._compiled_yara.match(data=data):
                meta = getattr(match, "meta", {}) or {}
                findings.append(
                    ThreatFinding(
                        engine="yara",
                        rule_name=match.rule,
                        severity=str(meta.get("severity", "high")),
                        category=str(meta.get("category", "yara-match")),
                        description=str(meta.get("description", f"Matched YARA rule {match.rule}.")),
                        details={"backend": "yara-python"},
                    )
                )
            return findings

        return self._scan_fallback(data)

    def _scan_fallback(self, data: bytes) -> list[ThreatFinding]:
        findings: list[ThreatFinding] = []
        data_lower = data.lower()

        for rule in self._fallback_rules:
            matched_ids: list[str] = []
            for sp in rule.strings:
                needle = sp.pattern_bytes.lower() if sp.nocase else sp.pattern_bytes
                haystack = data_lower if sp.nocase else data
                if needle and needle in haystack:
                    matched_ids.append(sp.identifier)

            if self._eval_condition(rule.condition, matched_ids, len(rule.strings)):
                findings.append(
                    ThreatFinding(
                        engine="yara",
                        rule_name=rule.name,
                        severity=rule.meta.get("severity", "high"),
                        category=rule.meta.get("category", "yara-match"),
                        description=rule.meta.get("description", f"Matched rule {rule.name}."),
                        details={
                            "backend": "pure-python",
                            "matched_strings": matched_ids,
                        },
                    )
                )
        return findings

    @staticmethod
    def _eval_condition(condition: str, matched_ids: list[str], total_strings: int) -> bool:
        cond = condition.strip().lower()
        count = len(matched_ids)
        if not total_strings:
            return False
        if cond == "any of them":
            return count >= 1
        if cond == "all of them":
            return count == total_strings
        m = _N_OF_THEM_RE.fullmatch(cond)
        if m:
            return count >= int(m.group(1))
        # Fallback: check if any matched string identifier appears in condition
        return count >= 1
