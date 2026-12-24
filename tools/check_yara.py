#!/usr/bin/env python3
"""Compile every YARA rule and match incomplete lexical probes with libyara.

The scanner receives bytes only. Each probe checks the rule verdict and the
individual strings that matched, even when the rule's condition was false.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

import yara

ROOT = Path(__file__).resolve().parents[1]


def probe_bytes(case: dict) -> bytes:
    """Keep inputs incomplete, including the bytes handed to libyara."""
    text = case["text"]
    if case["format"] in {"php", "plain"}:
        # A request probe stops at the opening bracket, before any key or
        # closing delimiter. The plain control tests the absent file marker.
        if not re.fullmatch(r"[\w$( \t\r\n]+\[?", text, re.ASCII):
            raise ValueError(f"{case['id']}: expected a PHP token prefix")
        header = b"<?php\n" if case["format"] == "php" else b""
        return header + text.encode("ascii")
    if case["format"] == "vba":
        # Entry-point lines stop before the parameter list is closed.
        declarations = re.findall(r"\bSub[ \t]+\w+[^\r\n]*", text, re.IGNORECASE)
        if not declarations or any(not line.endswith("(") or ")" in line for line in declarations):
            raise ValueError(f"{case['id']}: expected incomplete VBA declarations")
        return text.encode("ascii")
    raise ValueError(f"{case['id']}: unknown probe format")


def _scan(rules: yara.Rules, data: bytes) -> tuple[list[str], list[str]]:
    strings = []

    def collect(result):
        strings.extend(hit.identifier for hit in result["strings"])
        return yara.CALLBACK_CONTINUE

    hits = rules.match(data=data, timeout=5, callback=collect, which_callbacks=yara.CALLBACK_ALL)
    return sorted(hit.rule for hit in hits), sorted(strings)


def check_yara(root: Path = ROOT) -> dict:
    paths = sorted(root.glob("techniques/*/yara/*.yara"))
    if not paths:
        raise ValueError("No YARA rules found")
    rules = yara.compile(filepaths={f"rule_{i}": str(path) for i, path in enumerate(paths)},
                         error_on_warning=True)
    raw = (root / "tests/fixtures/yara/cases.json").read_bytes()
    manifest = json.loads(raw)
    names = {rule.identifier for rule in rules}
    if names != set(manifest["rules"]):
        raise ValueError(f"YARA inventory differs from fixtures: {names!r}")
    ids = [case["id"] for case in manifest["cases"]]
    if not ids or len(ids) != len(set(ids)):
        raise ValueError("YARA fixtures require distinct case IDs and a nonempty corpus")
    if rules.match(data=raw, timeout=5):
        raise ValueError("The distributed YARA manifest itself matched a project rule")
    covered = set()
    cases = []
    for case in manifest["cases"]:
        matches, strings = _scan(rules, probe_bytes(case))
        expected = sorted(case["expected"])
        if matches != expected:
            raise AssertionError(f"{case['id']}: expected {expected}, got {matches}")
        if strings != sorted(case["strings"]):
            raise AssertionError(f"{case['id']}: expected strings {case['strings']}, got {strings}")
        covered.update(matches)
        cases.append({"id": case["id"], "matches": matches})
    if covered != names:
        raise ValueError(f"Rules without positive fixtures: {names - covered}")
    return {"engine": f"libyara {yara.__version__}", "rules": len(names), "cases": cases,
            "scope": "inert source fixture matching; operational accuracy unmeasured"}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    print(json.dumps(check_yara(args.root), indent=2))


if __name__ == "__main__":
    main()
