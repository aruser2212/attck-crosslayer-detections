import json
import shutil
from collections import Counter

import pytest

from tools.check_yara import ROOT, check_yara, probe_bytes

MANIFEST = "tests/fixtures/yara/cases.json"


def test_all_yara_rules_compile_and_match_inert_fixtures():
    result = check_yara()
    assert result["rules"] == 2
    counts = Counter((c["id"].split("-")[0], tuple(c["matches"])) for c in result["cases"])
    assert counts == {
        ("php", ("PHP_Webshell_Heuristic",)): 3,
        ("php", ()): 5,
        ("vba", ("VBA_AutoExec_Shell_Heuristic",)): 12,
        ("vba", ()): 18,
    }


def test_probes_are_distinct_and_keep_their_boundary_conditions():
    cases = json.loads((ROOT / MANIFEST).read_bytes())["cases"]
    data = {c["id"]: probe_bytes(c) for c in cases}
    assert len(set(data.values())) == len(cases)
    assert data["php-request-execution"] == b"<?php\n" + data["php-no-language-marker"]
    assert b"\r\n" in data["vba-shell-statement-crlf"]
    assert b"\t" in data["vba-shell-statement-tabs-case"]
    assert b"\t" in data["vba-wscript-assignment-tabs-case"]


@pytest.mark.parametrize(("format_name", "text"), [
    ("php", "field[key]"),
    ("plain", "example()"),
    ("vba", "Sub Example()\nEnd Sub"),
    ("vba", "Sub First(\nSub Second()"),
    ("unknown", "example"),
])
def test_refuse_completed_inputs_or_unknown_formats(format_name, text):
    with pytest.raises(ValueError, match="invalid-case"):
        probe_bytes({"id": "invalid-case", "format": format_name, "text": text})


def test_negative_requires_the_intended_partial_match(tmp_path):
    for path in ROOT.glob("techniques/*/yara/*.yara"):
        copy = tmp_path / path.relative_to(ROOT)
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, copy)
    manifest = json.loads((ROOT / MANIFEST).read_bytes())
    case = next(c for c in manifest["cases"] if c["id"] == "php-no-language-marker")
    assert not case["expected"]
    case["text"] = "unrelated"  # Still negative, but no longer exercises the intended string.
    path = tmp_path / MANIFEST
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(AssertionError, match="php-no-language-marker: expected strings"):
        check_yara(tmp_path)


def test_reject_match_on_manifest_before_testing_cases(tmp_path):
    directory = tmp_path / "techniques/example/yara"
    directory.mkdir(parents=True)
    (directory / "sample.yara").write_text(
        'rule Sample { strings: $word = "metadata only" condition: $word }',
        encoding="utf-8",
    )
    path = tmp_path / MANIFEST
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({
        "rules": ["Sample"], "scope": "metadata only",
        "cases": [{"id": "test", "format": "plain", "text": "example",
                   "expected": [], "strings": []}],
    }), encoding="utf-8")
    with pytest.raises(ValueError, match="manifest itself matched"):
        check_yara(tmp_path)
