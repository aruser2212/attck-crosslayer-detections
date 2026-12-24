"""Source downloads must support the same coverage check as Git checkouts."""
import json
import os
import shutil
import subprocess
import sys

import pytest

from tools import generate_coverage as coverage


def test_archive_writes_inventory_without_git(tmp_path):
    shutil.copytree(coverage.ROOT / "techniques", tmp_path / "techniques")
    (tmp_path / "docs").mkdir()
    shutil.copyfile(coverage.ROOT / "docs/coverage.md", tmp_path / "docs/coverage.md")
    (tmp_path / "tools").mkdir()
    shutil.copyfile(coverage.__file__, tmp_path / "tools/generate_coverage.py")
    subprocess.run(
        [sys.executable, "tools/generate_coverage.py", "--check", "--json-output", "report.json"],
        cwd=tmp_path, env={**os.environ, "PATH": ""}, check=True,
    )
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert report["commit"] is None
    assert report["working_tree_dirty"] is None
    assert report["inventory"] == coverage.inventory()


@pytest.mark.parametrize("dirty", [False, True])
def test_checkout_keeps_revision_and_working_tree_status(tmp_path, monkeypatch, dirty):
    (tmp_path / ".git").touch()  # A linked worktree uses a file.

    def run(args, *, cwd, capture_output, text, check):
        assert cwd == tmp_path and capture_output and text and check
        output = {
            ("git", "rev-parse", "HEAD"): "a" * 40 + "\n",
            ("git", "status", "--porcelain"): " M README.md\n" if dirty else "",
        }
        return subprocess.CompletedProcess(args, 0, stdout=output[tuple(args)])

    monkeypatch.setattr(coverage.subprocess, "run", run)
    assert coverage.git_state(tmp_path) == ("a" * 40, dirty)
