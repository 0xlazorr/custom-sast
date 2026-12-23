"""Tests for Custom Static Analysis Rules."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine import scan_folder, scan_source, to_json


def test_r001_eval_exec_and_builtins_alias():
    bad = "import builtins as b\nx = eval('1+1')\nb.exec('pass')\n"
    good = "def evaluate(x): return x\nclass M:\n    def eval(self): pass\nevaluate(1)\nM().eval()\n"
    assert [f.rule_id for f in scan_source(bad)] == ["R001", "R001"]
    assert scan_source(good) == []


def test_r002_subprocess_from_import_alias_and_accurate_noqa():
    code = (
        "import subprocess as sp\n"
        "from subprocess import check_output as co\n"
        "sp.run('ls', shell=True)\n"
        "co('whoami', shell=True)\n"
        "sp.run(['ls'], shell=False)\n"
        "sp.Popen('id', shell=True)  # noqa: R002\n"
        "R001 = sp.call('uname', shell=True)  # noqa: R001\n"
    )
    findings = scan_source(code)
    # Lines 3, 4, and 7 must be flagged (line 7 only suppressed R001, NOT R002!)
    assert [(f.rule_id, f.line) for f in findings] == [("R002", 3), ("R002", 4), ("R002", 7)]


def test_r003_assign_annassign_and_kwarg_secrets():
    bad = (
        "db_password = 'hunter2'\n"
        "api_token: str = 'tok_123456'\n"
        "connect(host='db', password='secret')\n"
    )
    good = (
        "import os\n"
        "db_password = os.environ['DB_PASS']\n"
        "empty_secret = ''\n"
    )
    assert [f.rule_id for f in scan_source(bad)] == ["R003", "R003", "R003"]
    assert scan_source(good) == []


def test_scan_folder_survives_syntax_and_encoding_errors(tmp_path: Path):
    (tmp_path / "bad_syntax.py").write_text("def broken(:\n", encoding="utf-8")
    (tmp_path / "bad_utf8.py").write_bytes(b"\xff\xfe\x00\x00invalid")
    (tmp_path / "vuln.py").write_text("eval('1')\n", encoding="utf-8")
    findings, warnings = scan_folder(tmp_path)
    assert len(warnings) == 2
    assert len(findings) == 1
    parsed = json.loads(to_json(findings))
    assert parsed[0]["rule_id"] == "R001"
