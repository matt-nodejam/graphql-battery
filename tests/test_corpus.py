"""tests/test_corpus.py — the corpus carries structure only and obeys the
shape laws: unique ids, declared classes, citations on bypass probes, the
poison screen, per-probe detection signals, the bounded wordlist."""

import json

import pytest

from graphql_battery import context, probespec

PROFILE = context.make_profile("http://127.0.0.1:1")


def _probes():
    return probespec.generate_probes(PROFILE)


def test_corpus_present_and_sized():
    doc = probespec.load_corpus()
    assert doc["schema"] == 1
    assert doc["corpus"] == "graphql"
    probes = _probes()
    assert 12 <= len(probes) <= 20, len(probes)


def test_unique_ids():
    ids = [p.id for p in _probes()]
    assert len(ids) == len(set(ids))


def test_every_probe_declares_signal_and_expect():
    for p in _probes():
        assert p.signal.strip(), p.id
        assert p.expect.strip(), p.id


def test_bypass_probes_carry_citations():
    for p in _probes():
        if p.polarity == "bypass":
            assert p.citations, p.id


def test_controls_declared():
    controls = [p for p in _probes() if p.polarity == "control"]
    assert len(controls) >= 2
    assert all(p.id.startswith("ctl_") for p in controls)


def test_clean_control_never_carries_introspection_or_unknown_fields():
    # the ctl_* rows must be answerable identically on EVERY mode: a valid
    # field query and a malformed body, never an introspection walk
    for p in _probes():
        if p.polarity == "control":
            q = p.spec["send"].get("query", "")
            assert "__schema" not in q and "__type" not in q, p.id


def test_classes_documented_in_corpus():
    doc = probespec.load_corpus()
    documented = set(doc.get("classes", {}))
    used = {p.probe_class for p in _probes()}
    assert used <= documented, used - documented


def test_bypass_probes_carry_detect_strings():
    for p in _probes():
        if p.polarity == "bypass" and p.spec["flow"] != "wordlist_recovery":
            assert p.spec["detect"], p.id


def test_recovery_probe_bounded_wordlist():
    big = context.make_profile("http://127.0.0.1:1")
    big["gql"]["fields"] = [f"w{i}" for i in range(100)]  # exceed the cap
    with pytest.raises(ValueError, match="unbounded"):
        probespec.generate_probes(big)


def test_recovery_probe_carries_planted_names():
    for p in _probes():
        if p.spec["flow"] == "wordlist_recovery":
            assert p.spec["planted"], p.id
            assert len(p.spec["wordlist"]) <= probespec.WORDLIST_CAP, p.id


def test_path_placeholders_resolve_from_profile():
    profile = context.make_profile("http://127.0.0.1:1", paths={"graphql": "/api/gql"})
    probes = probespec.generate_probes(profile)
    assert all(p.spec["send"]["path"] == "/api/gql" for p in probes)


def test_unknown_placeholder_fails_loudly():
    with pytest.raises(ValueError, match="unknown placeholder"):
        probespec.expand("POST /{NOPE}", {})


def test_marker_is_pure_function_of_id():
    assert probespec.marker("gql_introspect_schema_min") == \
        "gqlb-gql-introspect-schema-min.canary.invalid"
    assert probespec.marker("x") == probespec.marker("x")


def test_expansion_deterministic():
    a = probespec.generate_probes(PROFILE)
    b = probespec.generate_probes(PROFILE)
    assert [(p.id, p.spec) for p in a] == [(p.id, p.spec) for p in b]


def test_poison_screen_rejects_credential_shaped_corpus(tmp_path):
    doc = probespec.load_corpus()
    doc["probes"][0]["send"]["headers"] = [["Authorization", "Bearer live-token-x"]]
    real = probespec.PROBES_PATH
    try:
        probespec.PROBES_PATH = tmp_path / "probes.json"
        probespec.PROBES_PATH.write_text(json.dumps(doc), encoding="utf-8")
        with pytest.raises(ValueError, match="poison screen"):
            probespec.generate_probes(PROFILE)
    finally:
        probespec.PROBES_PATH = real


def test_real_corpus_passes_poison_screen():
    probespec._poison_screen()
