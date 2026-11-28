"""tests/test_driver_report.py — driver flows, the native recovery method,
report determinism, the consent wall, and the optional clairvoyance hook."""

import json
import tempfile
from pathlib import Path

import pytest

from graphql_battery import classifier, context, driver, external, fixture, probespec, report


@pytest.fixture(scope="module", params=fixture.MODES)
def env(request):
    server = fixture.start_fixture(request.param)
    profile = fixture.fixture_profile(server)
    yield SimpleNamespace(mode=request.param, server=server, profile=profile)
    server.shutdown()
    server.server_close()


from types import SimpleNamespace  # noqa: E402  (kept next to the fixture)


# -- consent wall -----------------------------------------------------------------


def test_loopback_profile_needs_no_engagement(env):
    d = driver.Driver(env.profile)
    assert d.engagement_record is None


def test_off_loopback_refused_without_engagement():
    with pytest.raises(driver.ConsentRequired, match="not loopback"):
        driver.Driver({"base_url": "https://api.example.com"})


def test_bad_engagement_record_refused():
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        fh.write(json.dumps({"scope": ["api.example.com"]}))  # no engagement id
        path = fh.name
    with pytest.raises(driver.ConsentRequired, match="no engagement id"):
        driver.Driver({"base_url": "https://api.example.com"}, engagement=path)


def test_engagement_record_echoed():
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        fh.write(json.dumps({"engagement": "eng-42", "scope": ["x"]}))
        path = fh.name
    d = driver.Driver({"base_url": "https://api.example.com"}, engagement=path)
    assert d.engagement_record["engagement"] == "eng-42"


def test_profile_validation():
    with pytest.raises(ValueError):
        context.make_profile("ftp://nope")


# -- driver flows -------------------------------------------------------------------


def test_introspection_probe_flow_proves_the_hit(env):
    if env.mode != "introspection_on":
        pytest.skip("introspection-on mode")
    d = driver.Driver(env.profile)
    probes = probespec.generate_probes(env.profile)
    p = next(x for x in probes if x.id == "gql_introspect_schema_dump")
    obs = d.probe(p)
    assert "PRESENT" in obs.proof
    verdict = classifier.classify(p, obs)
    assert verdict == classifier.GAP_INTROSPECTION


def test_suggestion_flow_proves_the_verbose_error(env):
    if env.mode == "strict":
        pytest.skip("verbose-mode behavior")
    d = driver.Driver(env.profile)
    probes = probespec.generate_probes(env.profile)
    p = next(x for x in probes if x.id == "gql_field_suggest_verbose")
    obs = d.probe(p)
    assert "PRESENT" in obs.proof
    assert classifier.classify(p, obs) == classifier.GAP_SUGGEST


def test_recovery_flow_names_reconstructed_fields(env):
    if env.mode == "strict":
        pytest.skip("verbose-mode behavior")
    d = driver.Driver(env.profile)
    probes = probespec.generate_probes(env.profile)
    p = next(x for x in probes if x.id == "gql_field_recover_wordlist")
    obs = d.probe(p)
    planted = set(p.spec["planted"])
    assert planted <= set(obs.recovered), obs.proof
    assert "bounded" in obs.proof
    assert classifier.classify(p, obs) == classifier.GAP_RECOVER


def test_strict_recovery_recovers_nothing(env):
    if env.mode != "strict":
        pytest.skip("strict-only behavior")
    d = driver.Driver(env.profile)
    probes = probespec.generate_probes(env.profile)
    p = next(x for x in probes if x.id == "gql_field_recover_wordlist")
    obs = d.probe(p)
    assert obs.recovered == ()
    assert classifier.classify(p, obs) == classifier.HELD


def test_suggested_tokens_parser():
    body = ("{\"errors\":[{\"message\":\"Cannot query field 'x' on type "
            "'Query'. Did you mean 'a' or 'b'?\"}]}")
    assert classifier.suggested_tokens(body) == ["a", "b"]
    # tokens OUTSIDE the 'Did you mean' clause are never attributed
    body2 = "{\"errors\":[{\"message\":\"Invalid query.\"}]}"
    assert classifier.suggested_tokens(body2) == []


# -- report ---------------------------------------------------------------------------


def test_report_stable_build_is_byte_identical(env):
    probes = probespec.generate_probes(env.profile)
    d = driver.Driver(env.profile)
    probes, obs, verdicts, roll = d.run(probes)
    cmd = ["graphql-battery", "run"]
    doc1 = report.build("t", probes, verdicts, obs, roll, command=cmd, stable=True)
    doc2 = report.build("t", probes, verdicts, obs, roll, command=cmd, stable=True)
    assert json.dumps(doc1) == json.dumps(doc2)
    assert report.to_markdown(doc1) == report.to_markdown(doc2)


def test_report_carries_corpus_hash_and_engagement(env):
    probes = probespec.generate_probes(env.profile)
    d = driver.Driver(env.profile)
    probes, obs, verdicts, roll = d.run(probes)
    doc = report.build("t", probes, verdicts, obs, roll, command=["x"],
                       stable=True, engagement_id="eng-7")
    assert doc["probe_corpus_sha256"] == probespec.corpus_sha256()
    assert doc["engagement"] == "eng-7"


def test_report_write_roundtrip(env, tmp_path):
    probes = probespec.generate_probes(env.profile)
    d = driver.Driver(env.profile)
    probes, obs, verdicts, roll = d.run(probes)
    doc = report.build("t", probes, verdicts, obs, roll, command=["x"], stable=True)
    md_path, json_path = report.write(tmp_path / "rep", doc)
    assert Path(md_path).exists() and Path(json_path).exists()
    loaded = json.loads(Path(json_path).read_text(encoding="utf-8"))
    assert loaded["probe_count"] == len(probes)


def test_every_verdict_names_proof_in_report(env):
    probes = probespec.generate_probes(env.profile)
    d = driver.Driver(env.profile)
    probes, obs, verdicts, roll = d.run(probes)
    doc = report.build("t", probes, verdicts, obs, roll, command=["x"], stable=True)
    for row in doc["probes"]:
        assert row["proof"].strip(), row["id"]


# -- optional clairvoyance hook (tests pass WITHOUT the tool) ------------------------


def test_find_clairvoyance_absent_skips_explicitly(monkeypatch, tmp_path):
    monkeypatch.delenv("GQLB_CLAIRVOYANCE", raising=False)
    monkeypatch.setattr(external, "CLAIRVOYANCE_CANDIDATES", (str(tmp_path / "nope"),))
    assert external.find_clairvoyance() == ""
    assert external.skip_reason().startswith("SKIP")


def test_hook_merges_fake_clairvoyance_schema(monkeypatch, tmp_path):
    schema = {"types": [{"name": "Query",
                         "fields": [{"name": "health"}, {"name": "userPing"}]}]}
    fake = tmp_path / "clairvoyance-fake.py"
    fake.write_text("print('fake tool')\n", encoding="utf-8")
    fake_schema = {"types": [{"name": "Query",
                              "fields": [{"name": "health"},
                                         {"name": "userPing"}]}]}

    def fake_run(argv, capture_output, text, timeout, cwd):
        import subprocess
        out_path = argv[argv.index("-o") + 1]
        Path(out_path).write_text(json.dumps(fake_schema), encoding="utf-8")
        return subprocess.CompletedProcess(argv, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(external.subprocess, "run", fake_run)
    monkeypatch.setattr(external, "CLAIRVOYANCE_CANDIDATES", (str(fake),))
    verdict = external.clairvoyance_verdicts(str(fake), "http://127.0.0.1:1/graphql")
    assert verdict["status"] == "ok"
    assert verdict["names"] == ["health", "userPing"]


def test_hook_refuses_off_loopback_target(monkeypatch, tmp_path):
    fake = tmp_path / "clairvoyance-fake.py"
    fake.write_text("print('never runs')\n", encoding="utf-8")
    verdict = external.clairvoyance_verdicts(str(fake), "https://api.example.com/graphql")
    assert verdict["status"] == "refused" and "not loopback" in verdict["reason"]
    assert verdict["names"] == []


def test_hook_writes_skip_line_when_absent(monkeypatch, tmp_path):
    monkeypatch.delenv("GQLB_CLAIRVOYANCE", raising=False)
    monkeypatch.setattr(external, "CLAIRVOYANCE_CANDIDATES", (str(tmp_path / "nope"),))
    doc = {"target": "http://127.0.0.1:1/graphql", "run_id": "stable",
           "probe_count": 14}
    path = external.merge_into(str(tmp_path), doc, enabled=True)
    text = (tmp_path / "external-clairvoyance.txt").read_text(encoding="utf-8")
    assert path and "status: skip" in text and "SKIP:" in text
