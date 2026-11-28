"""tests/test_battery_canary.py — the canary engine, as pytest (same
assertions the selftest command runs). tests_canary.py ships next to the
tool (sibling convention); conftest.py puts the tool dir on sys.path."""

import tests_canary as canary


def test_canary_law_full():
    canary.FAILURES.clear()
    assert canary.canary_assertions(verbose=True), \
        f"canary failures: {canary.FAILURES}"
