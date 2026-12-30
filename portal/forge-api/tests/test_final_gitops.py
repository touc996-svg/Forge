import json
import runpy
from pathlib import Path

import pytest

module = runpy.run_path(
    str(Path(__file__).resolve().parents[3] / "scripts/gitops_local.py")
)
OLD = "forge/app@sha256:" + "a" * 64
NEW = "forge/app@sha256:" + "b" * 64


def test_real_git_revision_conflict_and_restore(tmp_path):
    repo = tmp_path / "forge_gitops_test"
    baseline = module["init"](repo)
    first = module["commit"](repo, baseline, "demo", "staging", OLD, 1)
    second = module["commit"](repo, first["revision"], "demo", "staging", NEW, 2)
    assert first["revision"] != second["revision"]
    with pytest.raises(ValueError, match="Stale"):
        module["commit"](repo, first["revision"], "demo", "staging", NEW, 3)
    restored = module["restore"](
        repo, second["revision"], first["revision"], "demo", "staging"
    )
    assert restored["sha256"] == first["sha256"]
    assert restored["revision"] != first["revision"]
    actual = json.loads((repo / "staging/demo.json").read_text())
    assert actual["spec"]["replicas"] == 1
    assert actual["spec"]["template"]["spec"]["containers"][0]["image"] == OLD


@pytest.mark.parametrize(
    "service,environment,image,replicas",
    [
        ("../demo", "staging", OLD, 1),
        ("demo", "production", OLD, 1),
        ("demo", "staging", "app:latest", 1),
        ("demo", "staging", OLD, 0),
        ("demo", "staging", OLD, 21),
        ("demo", "staging", OLD, True),
        ("demo", "../staging", OLD, 1),
        ("Demo", "staging", OLD, 1),
    ],
)
def test_gitops_deny_unsafe_configuration(service, environment, image, replicas):
    with pytest.raises(ValueError):
        module["manifest"](service, environment, image, replicas)


def test_real_corrective_git_patch_preserves_base(tmp_path):
    repo = tmp_path / "forge_gitops_test"
    base = module["init"](repo)
    first = module["commit"](repo, base, "demo", "staging", OLD, 1)
    path = repo / "staging/demo.json"
    before = path.read_bytes()
    result = module["correction"](repo, first["revision"], "demo", "staging", NEW, 2)
    assert result["base_revision"] == first["revision"]
    assert OLD in result["patch"] and NEW in result["patch"]
    assert path.read_bytes() == before
    module["head"](repo, first["revision"])
    patch = tmp_path / "review.patch"
    patch.write_text(result["patch"])
    module["git"](repo, "apply", "--check", str(patch))
    module["git"](repo, "apply", str(patch))
    assert json.loads(path.read_bytes())["spec"]["replicas"] == 2
    import hashlib

    assert hashlib.sha256(path.read_bytes()).hexdigest() == result["result_sha256"]
