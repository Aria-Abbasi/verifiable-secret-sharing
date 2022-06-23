"""CLI tests: split, combine, verify, tamper, vectors and error exits."""

from __future__ import annotations

import base64
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest
from vss_cli.cli import main
from vss_core.codec import parse_split
from vss_core.feldman import verify_shares
from vss_core.shamir import combine_secret

REPO_ROOT = Path(__file__).resolve().parents[1]


def _split_file(
    tmp_path: Path, secret: str = "cli secret", threshold: int = 3, total: int = 5
) -> Path:
    path = tmp_path / "payload.json"
    code = main(
        [
            "split",
            "--secret",
            secret,
            "--threshold",
            str(threshold),
            "--total",
            str(total),
            "--group",
            "demo-256",
            "--out",
            str(path),
            "--quiet",
        ]
    )
    assert code == 0
    return path


def test_groups_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["groups", "--json"]) == 0
    groups = json.loads(capsys.readouterr().out)
    assert [group["name"] for group in groups] == ["rfc3526-2048", "demo-256"]
    assert groups[1]["production"] is False


def test_groups_human_output(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["groups"]) == 0
    output = capsys.readouterr().out
    assert "rfc3526-2048" in output
    assert "demo-256" in output
    assert "production" in output


def test_split_to_stdout_and_combine(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        main(
            [
                "split",
                "--secret",
                "cli secret",
                "--threshold",
                "3",
                "--total",
                "5",
                "--group",
                "demo-256",
            ]
        )
        == 0
    )
    captured = capsys.readouterr()
    payload = parse_split(captured.out)
    assert "split 10 byte(s) into 5 shares" in captured.err
    assert combine_secret(payload.shares[:3], payload.group) == b"cli secret"


def test_split_to_file_and_combine_text(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _split_file(tmp_path)
    assert path.exists()
    parsed = parse_split(path.read_text(encoding="utf-8"))
    assert parsed.threshold == 3
    assert main(["combine", str(path), "--indices", "1,3,5"]) == 0
    assert capsys.readouterr().out.strip() == "cli secret"


def test_combine_json_and_base64_outputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _split_file(tmp_path, secret="binary \u2713 secret")
    assert main(["combine", str(path), "--output", "json"]) == 0
    body = json.loads(capsys.readouterr().out)
    assert base64.b64decode(body["secret"]).decode() == "binary \u2713 secret"
    assert body["verified"] is True
    assert body["sharesUsed"] == 3
    assert body["group"] == "demo-256"
    assert main(["combine", str(path), "--output", "base64"]) == 0
    assert base64.b64decode(capsys.readouterr().out.strip()).decode() == "binary \u2713 secret"


def test_combine_reads_stdin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _split_file(tmp_path)
    monkeypatch.setattr(sys, "stdin", io.StringIO(path.read_text(encoding="utf-8")))
    assert main(["combine", "-", "--indices", "2,4,5"]) == 0
    assert capsys.readouterr().out.strip() == "cli secret"


def test_deterministic_split_is_reproducible(tmp_path: Path) -> None:
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    for target in (first, second):
        assert (
            main(
                [
                    "split",
                    "--secret",
                    "vector secret",
                    "--threshold",
                    "3",
                    "--total",
                    "5",
                    "--group",
                    "demo-256",
                    "--deterministic",
                    "--out",
                    str(target),
                    "--quiet",
                ]
            )
            == 0
        )
    assert first.read_bytes() == second.read_bytes()
    assert parse_split(first.read_text()) == parse_split(second.read_text())


def test_vector_json_and_human_output(capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        main(["vector", "--group", "demo-256", "--threshold", "2", "--total", "3", "--json"]) == 0
    )
    payload = parse_split(capsys.readouterr().out)
    assert payload.threshold == 2
    assert payload.total == 3
    assert main(["vector", "--group", "demo-256"]) == 0
    human = capsys.readouterr().out
    assert "known answer vector" in human
    assert "commitments:" in human


def test_verify_honest_and_tampered(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _split_file(tmp_path)
    assert main(["verify", str(path)]) == 0
    assert "OK" in capsys.readouterr().out
    tampered = tmp_path / "tampered.json"
    assert main(["tamper", str(path), "--index", "2", "--bit", "3", "--out", str(tampered)]) == 0
    pay = parse_split(tampered.read_text(encoding="utf-8"))
    assert [
        result.ok for result in verify_shares(pay.shares, pay.commitments, pay.group, threshold=3)
    ] == [
        True,
        False,
        True,
        True,
        True,
    ]
    assert main(["verify", str(tampered)]) == 1
    output = capsys.readouterr().out
    assert "FAILED" in output
    assert "share   2" in output

    # Verification defaults to every share, not just the first t, so a faulty
    # share outside the reconstruction window is still reported.
    late = tmp_path / "late.json"
    assert main(["tamper", str(path), "--index", "5", "--out", str(late)]) == 0
    capsys.readouterr()
    assert main(["verify", str(late)]) == 1
    assert "share   5" in capsys.readouterr().out


def test_combine_refuses_tampered_shares(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _split_file(tmp_path)
    tampered = tmp_path / "tampered.json"
    assert main(["tamper", str(path), "--index", "1", "--out", str(tampered)]) == 0
    assert main(["combine", str(tampered), "--indices", "1,2,3"]) == 2
    captured = capsys.readouterr()
    assert "verification_failed" in captured.err
    assert "refusing" in captured.err
    assert captured.out == ""


def test_combine_reports_insufficient_shares(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _split_file(tmp_path)
    assert main(["combine", str(path), "--indices", "1,2"]) == 2
    assert "insufficient_shares" in capsys.readouterr().err


def test_invalid_inputs_exit_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["split", "--secret", "x", "--threshold", "4", "--total", "3"]) == 2
    assert "invalid_threshold" in capsys.readouterr().err
    assert (
        main(
            [
                "split",
                "--secret",
                "x",
                "--threshold",
                "2",
                "--total",
                "3",
                "--group",
                "nope",
            ]
        )
        == 2
    )
    assert "unknown_group" in capsys.readouterr().err
    assert (
        main(
            [
                "split",
                "--secret-base64",
                "!!!!",
                "--threshold",
                "2",
                "--total",
                "3",
                "--group",
                "demo-256",
            ]
        )
        == 2
    )
    assert "base64" in capsys.readouterr().err
    large = "x" * 40
    assert (
        main(
            [
                "split",
                "--secret",
                large,
                "--threshold",
                "2",
                "--total",
                "3",
                "--group",
                "demo-256",
            ]
        )
        == 2
    )
    assert "secret_too_large" in capsys.readouterr().err
    missing = tmp_path / "missing.json"
    assert main(["verify", str(missing)]) == 2
    assert "file not found" in capsys.readouterr().err
    malformed = tmp_path / "bad.json"
    malformed.write_text("{not json", encoding="utf-8")
    assert main(["combine", str(malformed)]) == 2
    assert "not valid JSON" in capsys.readouterr().err


def test_oversized_payload_is_a_typed_cli_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _split_file(tmp_path)
    document = json.loads(path.read_text(encoding="utf-8"))
    document["commitments"][0] = "9" * 5000
    oversized = tmp_path / "oversized.json"
    oversized.write_text(json.dumps(document), encoding="utf-8")
    assert main(["verify", str(oversized)]) == 2
    captured = capsys.readouterr()
    assert "invalid_payload" in captured.err
    assert "Traceback" not in captured.err

    huge_number = tmp_path / "huge-number.json"
    huge_number.write_text('{"version":' + ("9" * 5000) + "}", encoding="utf-8")
    assert main(["verify", str(huge_number)]) == 2
    captured_number = capsys.readouterr()
    assert "not valid JSON" in captured_number.err
    assert "Traceback" not in captured_number.err


def test_tamper_argument_validation(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _split_file(tmp_path)
    assert main(["tamper", str(path), "--index", "99"]) == 2
    assert "no share with index 99" in capsys.readouterr().err
    assert main(["tamper", str(path), "--index", "1", "--bit", "9999"]) == 2
    assert "bit" in capsys.readouterr().err
    assert main(["combine", str(path), "--indices", "99"]) == 2
    assert "no share with index 99" in capsys.readouterr().err


def test_argparse_help_and_version() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2


def test_module_entrypoint() -> None:
    completed = subprocess.run(
        [sys.executable, "-m", "vss_cli", "groups", "--json"],
        cwd=REPO_ROOT,
        env={
            "PATH": "/usr/bin:/bin",
            "PYTHONPATH": str(REPO_ROOT / "python"),
        },
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert completed.returncode == 0, completed.stderr
    groups = json.loads(completed.stdout)
    assert any(group["name"] == "demo-256" for group in groups)
