"""The proposed Federation Hub contract test data must be self-consistent."""

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

DATA: dict[str, Any] = json.loads(
    (Path(__file__).parent.parent / "data" / "federation" / "hub_fixtures.json").read_text(encoding="utf-8")
)
OPS: dict[str, dict[str, Any]] = {k: v for k, v in DATA.items() if isinstance(v, dict) and "token_claims" in v}
PEER_OPS = {"hub_outgoing", "hub_outgoing_remove", "hub_trust"}
FINGERPRINT = re.compile(r"^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$")


@pytest.mark.parametrize("name", sorted(OPS))
def test_operation(name: str) -> None:
    op = OPS[name]
    claims, raw = op["token_claims"], op["body_raw"]
    assert claims["federation_action"] == name == op["path"].rsplit("/", 1)[1]
    assert claims["aud"] == f"rasenmaeher:tak-federation:{op['target']}"
    assert claims["body_sha256"] == hashlib.sha256(raw.encode()).hexdigest()
    assert op["request"] == (json.loads(raw) if raw else None)
    assert (op["method"] == "GET") == (raw == "")
    assert ("remote_base" in claims) == (name in PEER_OPS)
    if name in PEER_OPS:
        assert claims["remote_base"] == op["request"]["remote_base"]
    if name == "hub_policy":
        assert claims["policy_version"] == op["request"]["policy_version"]
    assert op["response"]["operation"] == name
    assert op["response"]["success"] is True
    for fingerprint in re.findall(r'"(?:hub_)?ca_fingerprint": "([^"]+)"', json.dumps(op)):
        assert FINGERPRINT.match(fingerprint), fingerprint


@pytest.mark.parametrize("name", sorted(DATA["errors"]))
def test_error_example(name: str) -> None:
    error = DATA["errors"][name]
    assert error["status"] in {403, 404, 409, 422, 502, 503, 504}
    assert set(error["detail"]) == {"code", "stage", "message", "may_have_changed"}


def test_hub_outgoing_pins_the_hub_ca() -> None:
    hub_ca = OPS["hub_state"]["response"]["hub_ca_fingerprint"]
    assert OPS["hub_outgoing"]["request"]["hub_ca_fingerprint"] == hub_ca
    assert hub_ca not in {node["ca_fingerprint"] for node in OPS["hub_policy"]["request"]["nodes"]}


def test_policy_translation() -> None:
    policy, v3 = OPS["hub_policy"]["request"], DATA["hub_v3_translation"]
    assert v3["name"] == f"orchestrator-v{policy['policy_version']}"
    assert v3["version"] == "v3"
    entities = {entity["id"]: entity for entity in v3["policy"]["entities"]}
    assert set(entities) == {node["id"] for node in policy["nodes"]}
    for node in policy["nodes"]:
        entity = entities[node["id"]]
        assert entity["type"] == "FederationGroup"
        assert entity["config"]["enabled"] is True
        assert entity["config"]["interconnected"] is False
        assert entity["name"].endswith("-" + node["ca_fingerprint"].replace(":", "").lower())
    rules = {(rule["source"], rule["destination"]): rule for rule in v3["policy"]["rules"]}
    assert set(rules) == {(edge["from"], edge["to"]) for edge in policy["edges"]}
    assert all(rule["filter"]["groupsFilterType"] == "allgroups" for rule in rules.values())
