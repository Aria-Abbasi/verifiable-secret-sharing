"""HTTP API integration tests: validation, persistence, audit and security."""

from __future__ import annotations

import base64
import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from helpers import DEMO
from vss_api.app import create_app
from vss_api.settings import Settings
from vss_core.codec import parse_split, serialize_split
from vss_core.feldman import verify_shares
from vss_core.shamir import combine_secret, encode_secret, split_secret
from vss_core.types import Share

SECRET = b"api integration secret"


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    return Settings.from_env(
        {
            "VSS_DATABASE_PATH": str(tmp_path / "ledger.db"),
            "VSS_LOG_LEVEL": "critical",
            "VSS_DEFAULT_GROUP": "demo-256",
        }
    )


@pytest.fixture()
def client(settings: Settings) -> TestClient:
    return TestClient(create_app(settings))


@pytest.fixture()
def split_response(client: TestClient) -> dict:
    response = client.post(
        "/api/split",
        json={
            "secret": base64.b64encode(SECRET).decode("ascii"),
            "threshold": 3,
            "total": 5,
            "group": "demo-256",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_health_endpoint(client: TestClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "vss-ceremony-ledger"
    assert body["database"] == "sqlite"
    assert "demo-256" in body["groups"]
    assert response.headers["x-request-id"]


def test_request_id_is_echoed_or_generated(client: TestClient) -> None:
    echoed = client.get("/healthz", headers={"X-Request-ID": "build-42"})
    assert echoed.headers["x-request-id"] == "build-42"
    generated = client.get("/healthz", headers={"X-Request-ID": "not valid id!"})
    assert generated.headers["x-request-id"] != "not valid id!"
    assert len(generated.headers["x-request-id"]) == 32


def test_groups_endpoint(client: TestClient) -> None:
    response = client.get("/api/groups")
    assert response.status_code == 200
    groups = response.json()["groups"]
    names = [group["name"] for group in groups]
    assert names == ["rfc3526-2048", "demo-256"]
    assert groups[0]["production"] is True
    assert int(groups[1]["p"]) == DEMO.p


def test_split_persists_public_metadata_only(client: TestClient, split_response: dict) -> None:
    ceremony = split_response["ceremony"]
    payload = split_response["payload"]
    parsed = parse_split(split_response["payloadJson"])
    assert serialize_split(parsed) == split_response["payloadJson"]
    assert payload["checksum"] == parsed.checksum
    assert len(payload["shares"]) == 5
    assert len(payload["commitments"]) == 3
    shares = [Share(index=item["index"], value=int(item["value"])) for item in payload["shares"]]
    reports = verify_shares(shares, parsed.commitments, parsed.group, threshold=3)
    assert all(report.ok for report in reports)
    assert combine_secret(shares[:3], parsed.group) == SECRET

    fetched = client.get("/api/ceremonies/" + ceremony["id"])
    assert fetched.status_code == 200
    assert fetched.json()["id"] == ceremony["id"]
    assert fetched.json()["commitments"] == payload["commitments"]

    audit = client.get("/api/audit?limit=10").json()
    assert audit["total"] == 1
    assert audit["items"][0]["action"] == "split"
    assert audit["items"][0]["ceremonyId"] == ceremony["id"]


def test_split_with_deterministic_coefficients(client: TestClient) -> None:
    coefficients = [encode_secret(SECRET, DEMO), 7, 11]
    response = client.post(
        "/api/split",
        json={
            "secret": base64.b64encode(SECRET).decode("ascii"),
            "threshold": 3,
            "total": 4,
            "group": "demo-256",
            "coefficients": [str(value) for value in coefficients],
        },
    )
    assert response.status_code == 201, response.text
    payload = response.json()["payload"]
    expected = serialize_split(split_secret(SECRET, 3, 4, DEMO, coefficients=tuple(coefficients)))
    assert response.json()["payloadJson"] == expected
    assert payload["shares"][0]["value"] != ""


def test_split_validation_errors(client: TestClient) -> None:
    invalid = client.post(
        "/api/split",
        json={"secret": "", "threshold": 6, "total": 5, "group": "demo-256"},
    )
    assert invalid.status_code == 422
    envelope = invalid.json()["error"]
    assert envelope["code"] == "validation_error"
    assert envelope["requestId"]

    bad_base64 = client.post(
        "/api/split",
        json={"secret": "not base64!", "threshold": 2, "total": 3},
    )
    assert bad_base64.status_code == 422

    too_large = client.post(
        "/api/split",
        json={
            "secret": base64.b64encode(b"x" * (DEMO.max_secret_bytes + 1)).decode("ascii"),
            "threshold": 2,
            "total": 3,
            "group": "demo-256",
        },
    )
    assert too_large.status_code == 400
    assert too_large.json()["error"]["code"] == "secret_too_large"

    unknown_group = client.post(
        "/api/split",
        json={"secret": "", "threshold": 2, "total": 3, "group": "nope"},
    )
    assert unknown_group.status_code == 400
    assert unknown_group.json()["error"]["code"] == "unknown_group"

    extra_field = client.post(
        "/api/split",
        json={"secret": "", "threshold": 2, "total": 3, "extra": True},
    )
    assert extra_field.status_code == 422


def test_combine_with_verification(client: TestClient, split_response: dict) -> None:
    payload = split_response["payload"]
    response = client.post(
        "/api/combine",
        json={
            "shares": payload["shares"][:3],
            "commitments": payload["commitments"],
            "expectedLength": len(SECRET),
            "group": "demo-256",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert base64.b64decode(body["secret"]) == SECRET
    assert body["verified"] is True
    assert body["threshold"] == 3
    assert body["sharesUsed"] == 3
    assert isinstance(body["auditSeq"], int)
    audit = client.get("/api/audit?limit=10").json()
    assert [item["action"] for item in audit["items"]] == ["split", "combine"]


def test_combine_detects_corrupted_shares(client: TestClient, split_response: dict) -> None:
    payload = split_response["payload"]
    corrupted = json.loads(json.dumps(payload["shares"][:3]))
    corrupted[1]["value"] = str(int(corrupted[1]["value"]) ^ 1)
    response = client.post(
        "/api/combine",
        json={"shares": corrupted, "commitments": payload["commitments"], "group": "demo-256"},
    )
    assert response.status_code == 400
    body = response.json()["error"]
    assert body["code"] == "verification_failed"
    assert body["details"]["faultyIndices"] == [2]


def test_combine_without_commitments_is_unverified(
    client: TestClient, split_response: dict
) -> None:
    response = client.post(
        "/api/combine",
        json={"shares": split_response["payload"]["shares"][:3], "group": "demo-256"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["verified"] is False
    assert base64.b64decode(body["secret"]) == SECRET


def test_combine_requires_the_threshold(client: TestClient, split_response: dict) -> None:
    response = client.post(
        "/api/combine",
        json={
            "shares": split_response["payload"]["shares"][:2],
            "commitments": split_response["payload"]["commitments"],
            "group": "demo-256",
        },
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "insufficient_shares"


def test_combine_expected_length_mismatch(client: TestClient, split_response: dict) -> None:
    response = client.post(
        "/api/combine",
        json={
            "shares": split_response["payload"]["shares"][:3],
            "commitments": split_response["payload"]["commitments"],
            "expectedLength": 99,
            "group": "demo-256",
        },
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "decode_error"


def test_verify_endpoint(client: TestClient, split_response: dict) -> None:
    payload = split_response["payload"]
    honest = client.post(
        "/api/verify",
        json={
            "shares": payload["shares"],
            "commitments": payload["commitments"],
            "group": "demo-256",
        },
    )
    assert honest.status_code == 200
    body = honest.json()
    assert body["allValid"] is True
    assert body["faultyIndices"] == []
    assert len(body["results"]) == 5

    corrupted = json.loads(json.dumps(payload["shares"][:4]))
    corrupted[3]["value"] = str(int(corrupted[3]["value"]) ^ 4)
    mixed = client.post(
        "/api/verify",
        json={"shares": corrupted, "commitments": payload["commitments"], "group": "demo-256"},
    )
    assert mixed.status_code == 200
    assert mixed.json()["faultyIndices"] == [4]
    assert mixed.json()["allValid"] is False

    mismatch = client.post(
        "/api/verify",
        json={
            "shares": payload["shares"],
            "commitments": payload["commitments"],
            "threshold": 2,
            "group": "demo-256",
        },
    )
    assert mismatch.status_code == 400
    assert mismatch.json()["error"]["code"] == "commitment_mismatch"


def test_register_ceremony(client: TestClient, split_response: dict) -> None:
    payload = split_response["payload"]
    response = client.post(
        "/api/ceremonies",
        json={
            "group": "demo-256",
            "threshold": 3,
            "total": 5,
            "secretLength": len(SECRET),
            "commitments": payload["commitments"],
        },
    )
    assert response.status_code == 201, response.text
    record = response.json()
    assert record["threshold"] == 3
    listed = client.get("/api/ceremonies?limit=10").json()
    assert listed["total"] == 2
    assert record["id"] in {item["id"] for item in listed["items"]}
    audit = client.get("/api/audit?limit=10").json()
    assert [item["action"] for item in audit["items"]] == ["split", "register"]


def test_register_validation(client: TestClient) -> None:
    wrong_count = client.post(
        "/api/ceremonies",
        json={
            "group": "demo-256",
            "threshold": 3,
            "total": 5,
            "secretLength": 4,
            "commitments": ["1", "2"],
        },
    )
    assert wrong_count.status_code == 422
    non_decimal = client.post(
        "/api/ceremonies",
        json={
            "group": "demo-256",
            "threshold": 1,
            "total": 1,
            "secretLength": 4,
            "commitments": ["0x10"],
        },
    )
    assert non_decimal.status_code == 422


def test_oversized_decimal_inputs_are_rejected_without_500(
    client: TestClient, split_response: dict
) -> None:
    oversized = "9" * 5000
    payload = split_response["payload"]

    split = client.post(
        "/api/split",
        json={
            "secret": "",
            "threshold": 2,
            "total": 3,
            "group": "demo-256",
            "coefficients": [oversized],
        },
    )
    assert split.status_code == 422
    assert split.json()["error"]["code"] == "validation_error"

    combine = client.post(
        "/api/combine",
        json={"shares": payload["shares"][:3], "commitments": [oversized], "group": "demo-256"},
    )
    assert combine.status_code == 422

    verify = client.post(
        "/api/verify",
        json={"shares": payload["shares"][:3], "commitments": [oversized], "group": "demo-256"},
    )
    assert verify.status_code == 422

    register = client.post(
        "/api/ceremonies",
        json={
            "group": "demo-256",
            "threshold": 1,
            "total": 1,
            "secretLength": 4,
            "commitments": [oversized],
        },
    )
    assert register.status_code == 422


def test_register_rejects_impossible_secret_length(
    client: TestClient, split_response: dict
) -> None:
    response = client.post(
        "/api/ceremonies",
        json={
            "group": "demo-256",
            "threshold": 3,
            "total": 5,
            "secretLength": 9999,
            "commitments": split_response["payload"]["commitments"],
        },
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_payload"


def test_pagination_validation(client: TestClient) -> None:
    for _ in range(3):
        assert (
            client.post(
                "/api/split",
                json={"secret": "", "threshold": 2, "total": 3, "group": "demo-256"},
            ).status_code
            == 201
        )
    page = client.get("/api/ceremonies?limit=2&offset=0").json()
    assert page["total"] == 3
    assert len(page["items"]) == 2
    tail = client.get("/api/ceremonies?limit=2&offset=2").json()
    assert len(tail["items"]) == 1
    assert client.get("/api/ceremonies?limit=0").status_code == 422
    assert client.get("/api/ceremonies?limit=101").status_code == 422
    assert client.get("/api/ceremonies?offset=-1").status_code == 422


def test_get_unknown_ceremony_and_route(client: TestClient) -> None:
    missing = client.get("/api/ceremonies/does-not-exist")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "not_found"
    unknown_route = client.get("/api/nope")
    assert unknown_route.status_code == 404
    assert unknown_route.json()["error"]["code"] == "not_found"


def test_audit_verification_and_tamper_detection(
    client: TestClient, settings: Settings, split_response: dict
) -> None:
    assert split_response["ceremony"]["id"]
    healthy = client.get("/api/audit/verify").json()
    assert healthy["ok"] is True
    assert healthy["entries"] == 1
    with sqlite3.connect(settings.database_path) as connection:
        connection.execute("UPDATE audit_log SET digest = ? WHERE seq = 1", ("0" * 64,))
    broken = client.get("/api/audit/verify").json()
    assert broken["ok"] is False
    assert broken["firstBadSeq"] == 1
    assert broken["reason"] == "hash_mismatch"


def test_secrets_and_shares_are_never_persisted(
    client: TestClient, settings: Settings, split_response: dict
) -> None:
    payload = split_response["payload"]
    connection = sqlite3.connect(settings.database_path)
    try:
        ceremonies = connection.execute("SELECT * FROM ceremonies").fetchall()
        audit = connection.execute("SELECT * FROM audit_log").fetchall()
    finally:
        connection.close()
    serialized = repr(ceremonies) + repr(audit)
    assert SECRET.decode() not in serialized
    for share in payload["shares"]:
        assert share["value"] not in serialized
    assert payload["commitments"][0] in serialized
    for path in Path(settings.database_path).parent.glob("ledger.db*"):
        assert SECRET not in path.read_bytes()


def test_body_size_limit(tmp_path: Path) -> None:
    settings = Settings.from_env(
        {
            "VSS_DATABASE_PATH": str(tmp_path / "small.db"),
            "VSS_LOG_LEVEL": "critical",
            "VSS_MAX_REQUEST_BYTES": "1024",
        }
    )
    client = TestClient(create_app(settings))
    response = client.post(
        "/api/split",
        content=b"x" * 4096,
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "payload_too_large"


def test_cors_preflight(client: TestClient) -> None:
    response = client.options(
        "/api/verify",
        headers={
            "Origin": "http://127.0.0.1:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://127.0.0.1:5173"


def test_malformed_json_and_validation_envelope(client: TestClient) -> None:
    malformed = client.post(
        "/api/split",
        content=b"{not json",
        headers={"Content-Type": "application/json"},
    )
    assert malformed.status_code == 422
    envelope = malformed.json()["error"]
    assert envelope["code"] == "validation_error"
    assert isinstance(envelope["details"]["errors"], list)
    assert envelope["requestId"]


def test_settings_validation(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        Settings.from_env({"VSS_PORT": "abc"})
    with pytest.raises(ValueError):
        Settings.from_env({"VSS_PORT": "70000"})
    with pytest.raises(ValueError):
        Settings.from_env({"VSS_LOG_LEVEL": "verbose"})
    with pytest.raises(ValueError):
        Settings.from_env({"VSS_DEFAULT_GROUP": "nope"})
    with pytest.raises(ValueError):
        Settings.from_env({"VSS_MAX_REQUEST_BYTES": "12"})
    settings = Settings.from_env(
        {
            "VSS_HOST": "0.0.0.0",
            "VSS_PORT": "9000",
            "VSS_DATABASE_PATH": str(tmp_path / "x.db"),
            "VSS_CORS_ORIGINS": "https://a.example, https://b.example",
            "VSS_MAX_REQUEST_BYTES": "2048",
        }
    )
    assert settings.host == "0.0.0.0"
    assert settings.port == 9000
    assert settings.cors_origins == ("https://a.example", "https://b.example")
    assert settings.max_request_bytes == 2048
