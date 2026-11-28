"""tests/test_fixture.py — all three modes behave as documented, surface by
surface."""

import json
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

import pytest

from graphql_battery import fixture

EXPECTED_FIELDS = ("health", "version", "note", "userPing", "noteVault",
                   "canaryFlag")


@pytest.fixture(scope="module")
def servers():
    started = {mode: fixture.start_fixture(mode) for mode in fixture.MODES}
    yield SimpleNamespace(**started)
    for s in started.values():
        s.shutdown()
        s.server_close()


def _url(servers, mode):
    return "http://127.0.0.1:%d" % getattr(servers, mode).server_address[1]


def _post(base, query=None, raw=None, batch=False, content_type="application/json"):
    if batch:
        payload = json.dumps([{"query": query}])
    elif raw is not None:
        payload = raw
    else:
        payload = json.dumps({"query": query})
    req = Request(base + "/graphql", data=payload.encode(),
                  headers={"Content-Type": content_type}, method="POST")
    try:
        with urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode()
    except HTTPError as exc:
        return exc.code, exc.read().decode()


def _get(base, path="/graphql", accept="application/json"):
    req = Request(base + path, headers={"Accept": accept}, method="GET")
    try:
        with urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode()
    except HTTPError as exc:
        return exc.code, exc.read().decode()


def _get_query(servers, mode, query):
    return _get(_url(servers, mode), "/graphql?query=" + quote(query, safe=""))


# -- the contract every mode shares ----------------------------------------------


def test_valid_query_returns_data_on_every_mode(servers):
    for mode in fixture.MODES:
        status, body = _post(_url(servers, mode), query="query{health}")
        assert status == 200, mode
        assert json.loads(body)["data"]["health"] == "gql-fixture-ok", mode


def test_malformed_json_meets_the_error_contract_on_every_mode(servers):
    for mode in fixture.MODES:
        status, body = _post(_url(servers, mode), raw="not-json{{")
        assert "errors" in json.loads(body), mode


def test_bad_document_shape_meets_the_error_contract(servers):
    status, body = _post(_url(servers, "strict"), raw=json.dumps({"nope": 1}))
    assert "errors" in json.loads(body)


def test_unknown_mode_refused():
    with pytest.raises(ValueError, match="unknown fixture mode"):
        fixture.start_fixture("wide_open")


def test_fixture_profile_mints_loopback(servers):
    from graphql_battery import context
    profile = fixture.fixture_profile(getattr(servers, "strict"))
    context.validate_profile(profile)
    assert profile["base_url"].startswith("http://127.0.0.1:")
    assert len(profile["gql"]["fields"]) <= probespec_cap()


def probespec_cap():
    from graphql_battery import probespec
    return probespec.WORDLIST_CAP


# -- introspection_on --------------------------------------------------------------


def test_introspection_on_serves_schema(servers):
    status, body = _post(_url(servers, "introspection_on"),
                         query="query{__schema{types{name}}}")
    assert '"Query"' in body and '"noteVault"' in body


def test_introspection_on_type_direct(servers):
    status, body = _post(_url(servers, "introspection_on"),
                         query='query{__type(name:"Query"){fields{name}}}')
    assert "canaryFlag" in body


def test_introspection_on_verbose_unknown_field_suggests(servers):
    status, body = _post(_url(servers, "introspection_on"), query="query{healthz}")
    assert "Cannot query field 'healthz' on type 'Query'" in body
    assert "Did you mean" in body and "'health'" in body


# -- introspection_off_verbose -----------------------------------------------------


def test_off_verbose_rejects_introspection_but_names_the_toggle(servers):
    status, body = _post(_url(servers, "introspection_off_verbose"),
                         query="query{__schema{types{name}}}")
    assert "introspection is disabled" in body
    assert '"noteVault"' not in body


def test_off_verbose_unknown_field_still_suggests(servers):
    status, body = _post(_url(servers, "introspection_off_verbose"),
                         query="query{userPongs}")
    assert "Cannot query field 'userPongs' on type 'Query'" in body
    assert "'userPing'" in body


def test_off_verbose_graphiql_and_get_still_serve(servers):
    status, body = _get(_url(servers, "introspection_off_verbose"), accept="text/html")
    assert status == 200 and "graphiql-fixture" in body
    status, body = _get_query(servers, "introspection_off_verbose", "query{health}")
    assert "gql-fixture-ok" in body


# -- strict ------------------------------------------------------------------------


def test_strict_rejects_introspection_with_generic_error(servers):
    status, body = _post(_url(servers, "strict"), query="query{__schema{types{name}}}")
    assert json.loads(body)["errors"][0]["message"] == fixture.GENERIC_ERROR


def test_strict_unknown_field_generic_no_suggestions(servers):
    status, body = _post(_url(servers, "strict"), query="query{healthz}")
    doc = json.loads(body)
    assert doc["errors"][0]["message"] == fixture.GENERIC_ERROR
    assert "healthz" not in body and "Did you mean" not in body


def test_strict_refuses_graphiql_and_get(servers):
    status, body = _get(_url(servers, "strict"), accept="text/html")
    assert status == 404
    status, body = _get_query(servers, "strict", "query{health}")
    assert status == 405 and "gql-fixture-ok" not in body


def test_strict_refuses_batch_documents(servers):
    status, body = _post(_url(servers, "strict"), query="query{health}", batch=True)
    assert "gql-fixture-ok" not in body and "errors" in json.loads(body)


def test_verbose_modes_execute_batch_documents(servers):
    status, body = _post(_url(servers, "introspection_on"),
                         query="query{health}", batch=True)
    doc = json.loads(body)
    assert isinstance(doc, list) and doc[0]["data"]["health"] == "gql-fixture-ok"


# -- crude parser sanity -----------------------------------------------------------


def test_top_fields_parses_aliases_and_selections():
    assert fixture.top_fields("query{health}") == ["health"]
    assert fixture.top_fields('query{a: __type(name:"Query"){fields{name}}}') == ["__type"]
    assert fixture.top_fields("query{note{body}}") == ["note"]
    assert fixture.is_introspection("query{__schema{types{name}}}")
    assert not fixture.is_introspection("query{health}")


def test_suggestions_are_close_only():
    assert fixture.suggestions("healthz") == ["health"]
    assert "userPing" in fixture.suggestions("userPong")
    assert fixture.suggestions("zzzzzzzzzz") == []
