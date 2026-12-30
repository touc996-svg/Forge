import json
import runpy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
evaluate = runpy.run_path(str(ROOT / "scripts/acceptance_gate.py"))["evaluate"]


@pytest.fixture
def registry():
    return json.loads((ROOT / "portal/forge-api/app/data/registry.json").read_text())


def test_gate_does_not_count_duplicate_or_recovered_failures(tmp_path, registry):
    a = tmp_path / "first.xml"
    a.write_text(
        '<testsuite><testcase classname="suite" name="case"><failure/></testcase><testcase classname="suite" name="ok"/></testsuite>'
    )
    b = tmp_path / "second.xml"
    b.write_text(
        '<testsuite><testcase classname="suite" name="case"/><testcase classname="suite" name="ok"/></testsuite>'
    )
    result = evaluate(registry, [a, b])
    assert result["unique_tests"] == 2
    assert result["test_status"]["failure"] == 1
    assert result["test_status"]["passed"] == 1
    assert not result["engineering_gate_passed"]


@pytest.mark.parametrize("marker", ["failure", "error", "skipped"])
def test_gate_rejects_nonpassing_mandatory_tests(tmp_path, registry, marker):
    report = tmp_path / "suite.xml"
    report.write_text(
        f'<testsuite><testcase classname="suite" name="case"><{marker}/></testcase></testsuite>'
    )
    result = evaluate(registry, [report])
    assert result["test_status"][marker] == 1
    assert not result["engineering_gate_passed"]


def test_gate_rejects_registry_id_change(tmp_path, registry):
    report = tmp_path / "suite.xml"
    report.write_text("<testsuite/>")
    registry["domains"][0]["features"][0]["capabilities"][0]["id"] = "FORGE-9999"
    with pytest.raises(ValueError):
        evaluate(registry, [report])
