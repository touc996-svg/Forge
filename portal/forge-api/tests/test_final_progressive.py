import runpy
from pathlib import Path

import pytest

module = runpy.run_path(
    str(Path(__file__).resolve().parents[3] / "scripts/progressive_drill.py")
)


def test_actual_http_canary_promotion_rollback_and_failure():
    result = module["drill"]()
    old, new = result["stable_digest"], result["candidate_digest"]
    assert result["canary"]["artifacts"] == {old: 90, new: 10}
    assert result["promoted"]["artifacts"] == {new: 20}
    assert result["failure"]["failures"] == 5
    assert result["post_failure_recovery"]["artifacts"] == {old: 20}


@pytest.mark.parametrize("weight", [-1, 101, True, 1.5, None, "10"])
def test_rollout_rejects_invalid_weights(weight):
    with pytest.raises(ValueError):
        module["Router"](1, 2).set_weight(weight)


@pytest.mark.parametrize("weight", [0, 1, 5, 10, 25, 50, 75, 99, 100])
def test_exact_routing_distribution(weight):
    router = module["Router"](1, 2)
    router.set_weight(weight)
    targets = [router.target() for _ in range(100)]
    assert targets.count(2) == weight
    assert targets.count(1) == 100 - weight
