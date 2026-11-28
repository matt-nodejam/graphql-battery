"""context: the run profile — everything target-specific in one JSON file.

The profile carries: base_url, the GraphQL route, the recovery wordlist (the
small fixed candidate list the field-suggestion recovery probe iterates) and
the planted field names the recovery must find on the verbose fixture.
`serve --write-profile` mints one against a local fixture (chmod 600); a
target profile is built the same way once a hunt earns the engagement.
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_PATHS = {
    "graphql": "/graphql",
}

# the recovery wordlist: 43 candidates — planted names, near-planted decoys
# (the clairvoyance-style guesses a suggestion list confirms), and common
# GraphQL field names. Bounded by law: fixed list, fixed probe count.
DEFAULT_FIELDS = (
    "health", "version", "note", "user", "users", "me", "status", "config",
    "ping", "pong", "userPing", "userPong", "userPongs", "noteVault",
    "noteVaul", "vault", "canaryFlag", "canaryFlags", "flag", "admin",
    "internal", "secret", "debug", "metrics", "items", "posts", "id", "name",
    "email", "token", "settings", "profile", "keys", "dump", "schema",
    "test", "backup", "notes", "messages", "cache", "queue", "jobs", "export",
)

# what the recovery probe must recover on the verbose fixtures (the fixture
# schema's planted fields — the contract the canary asserts)
PLANTED_FIELDS = ("userPing", "noteVault", "canaryFlag")

DEFAULT_GQL = {
    "path": "/graphql",
    "fields": list(DEFAULT_FIELDS),
    "planted": list(PLANTED_FIELDS),
}


def make_profile(base_url: str, paths: dict | None = None,
                 gql: dict | None = None) -> dict:
    profile = {
        "profile": "graphql-battery run profile v1",
        "base_url": base_url.rstrip("/"),
        "paths": {**DEFAULT_PATHS, **(paths or {})},
        "gql": {**DEFAULT_GQL, **(gql or {})},
    }
    validate_profile(profile)
    return profile


def validate_profile(profile: dict) -> None:
    if not profile.get("base_url"):
        raise ValueError("profile needs base_url")
    parts = urlsplit(profile["base_url"])
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"base_url not an http(s) URL: {profile['base_url']!r}")
    fields = profile.get("gql", {}).get("fields", [])
    if len(fields) > 64:
        raise ValueError(f"recovery wordlist unbounded: {len(fields)} words "
                         "(the corpus law caps it at 64)")


def load_profile(path: str | Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        profile = json.load(fh)
    validate_profile(profile)
    return profile


def save_profile(profile: dict, path: str | Path) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(profile, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    out.chmod(0o600)  # the credentials law: profiles are private even when boring
    return out
