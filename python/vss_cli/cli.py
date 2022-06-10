"""argparse-based CLI: split, combine, verify, tamper, vector and serve.

The CLI is a thin, fully functional wrapper around the same core used by the API
and the browser playground. Commands print canonical JSON payloads on stdout so
they can be piped between processes and verified by the TypeScript SDK.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from vss_core import __version__
from vss_core.codec import canonical_json, parse_split, serialize_split, serialize_verification
from vss_core.errors import VerificationFailedError, VssError
from vss_core.feldman import verify_shares
from vss_core.groups import list_groups
from vss_core.shamir import combine_secret, resolve_group, split_secret
from vss_core.types import Share, SplitResult

from .vectors import known_answer_split

PROGRAM = "vss"


def _load_payload(path: str) -> dict[str, Any]:
    text = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    return json.loads(text)


def _write_payload(payload: str, destination: str | None) -> None:
    if destination is None:
        sys.stdout.write(payload)
        if not payload.endswith("\n"):
            sys.stdout.write("\n")
    else:
        Path(destination).write_text(payload + "\n", encoding="utf-8")
        print(f"wrote {destination}", file=sys.stderr)


def _read_secret(args: argparse.Namespace) -> bytes:
    if args.secret is not None:
        return args.secret.encode("utf-8")
    if args.secret_file is not None:
        return Path(args.secret_file).read_bytes()
    if args.secret_base64 is not None:
        try:
            return base64.b64decode(args.secret_base64.encode("ascii"), validate=True)
        except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
            raise VssError("secret is not valid base64") from exc
    raise VssError("one of --secret, --secret-file or --secret-base64 is required")


def _select_shares(payload: SplitResult, indices: str | None) -> list[Share]:
    if indices is None:
        return list(payload.shares[: payload.threshold])
    by_index = {share.index: share for share in payload.shares}
    selected: list[Share] = []
    for token in indices.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            index = int(token, 10)
        except ValueError as exc:
            raise VssError(f"share index must be an integer: {token!r}") from exc
        if index not in by_index:
            raise VssError(f"payload has no share with index {index}")
        selected.append(by_index[index])
    if not selected:
        raise VssError("at least one share index is required")
    return selected


def cmd_groups(args: argparse.Namespace) -> int:
    groups = list_groups()
    if args.json:
        print(canonical_json([group.to_dict() for group in groups]))
        return 0
    for group in groups:
        kind = "production" if group.production else "test-only"
        print(
            f"{group.name:<16} {group.p.bit_length():>5}-bit p  "
            f"g={group.g}  max_secret={group.max_secret_bytes}B  ({kind})"
        )
    return 0


def cmd_split(args: argparse.Namespace) -> int:
    group = resolve_group(args.group)
    secret = _read_secret(args)
    if args.deterministic:
        result = known_answer_split(secret, args.threshold, args.total, group, args.label)
    else:
        result = split_secret(secret, args.threshold, args.total, group)
    payload = serialize_split(result)
    if not args.quiet:
        print(
            f"split {len(secret)} byte(s) into {args.total} shares "
            f"(threshold {args.threshold}, group {group.name}, {len(payload)} bytes)",
            file=sys.stderr,
        )
    _write_payload(payload, args.out)
    return 0


def cmd_combine(args: argparse.Namespace) -> int:
    payload = parse_split(_load_payload(args.payload))
    selected = _select_shares(payload, args.indices)
    if args.verify:
        report = verify_shares(
            selected, payload.commitments, payload.group, threshold=payload.threshold
        )
        faulty = [result.index for result in report if not result.ok]
        if faulty:
            raise VerificationFailedError(
                "refusing to combine shares that fail Feldman verification",
                details={"faultyIndices": faulty},
            )
    secret = combine_secret(
        selected,
        payload.group,
        minimum=payload.threshold,
        expected_length=payload.secret_length,
    )
    if args.output == "json":
        print(
            canonical_json(
                {
                    "secret": base64.b64encode(secret).decode("ascii"),
                    "secretLength": len(secret),
                    "verified": bool(args.verify),
                    "threshold": payload.threshold,
                    "group": payload.group.name,
                    "sharesUsed": len(selected),
                }
            )
        )
    elif args.output == "base64":
        print(base64.b64encode(secret).decode("ascii"))
    else:
        try:
            print(secret.decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise VssError("reconstructed secret is not valid UTF-8; use --output base64") from exc
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    payload = parse_split(_load_payload(args.payload))
    selected = (
        list(payload.shares) if args.indices is None else _select_shares(payload, args.indices)
    )
    results = verify_shares(
        selected, payload.commitments, payload.group, threshold=payload.threshold
    )
    if args.json:
        print(serialize_verification(results))
    else:
        for result in results:
            status = "OK" if result.ok else "FAILED"
            suffix = "" if result.ok else f" ({result.reason})"
            print(f"share {result.index:>3}: {status}{suffix}")
        faulty = [result.index for result in results if not result.ok]
        if faulty:
            print(f"{len(faulty)} faulty share(s): {', '.join(str(index) for index in faulty)}")
        else:
            print(f"all {len(results)} verified shares are consistent with the commitments")
    return 0 if all(result.ok for result in results) else 1


def cmd_tamper(args: argparse.Namespace) -> int:
    payload = parse_split(_load_payload(args.payload))
    target = next((share for share in payload.shares if share.index == args.index), None)
    if target is None:
        raise VssError(f"payload has no share with index {args.index}")
    if not 0 <= args.bit < payload.group.q.bit_length():
        raise VssError(
            f"--bit must be between 0 and {payload.group.q.bit_length() - 1}",
            details={"bit": args.bit},
        )
    tampered_value = target.value ^ (1 << args.bit)
    if tampered_value >= payload.group.q:
        raise VssError("flipping this bit would move the share outside Z_q")
    shares = tuple(
        share if share.index != args.index else Share(index=share.index, value=tampered_value)
        for share in payload.shares
    )
    tampered = SplitResult(
        group=payload.group,
        threshold=payload.threshold,
        total=payload.total,
        secret_length=payload.secret_length,
        commitments=payload.commitments,
        shares=shares,
    )
    _write_payload(serialize_split(tampered), args.out)
    check = verify_shares(shares, payload.commitments, payload.group, threshold=payload.threshold)
    faulty = [result.index for result in check if not result.ok]
    print(
        f"flipped bit {args.bit} of share {args.index}; checksum recomputed; "
        f"Feldman verification now rejects indices {faulty}",
        file=sys.stderr,
    )
    return 0


def cmd_vector(args: argparse.Namespace) -> int:
    group = resolve_group(args.group)
    secret = b"known answer vector"
    result = known_answer_split(secret, args.threshold, args.total, group)
    payload = serialize_split(result)
    if args.json:
        print(payload)
        return 0
    print(f"group: {group.name}")
    print(f"secret (utf-8): {secret.decode('utf-8')!r}")
    print(f"threshold/total: {result.threshold}/{result.total}")
    print(f"checksum: {json.loads(payload)['checksum']}")
    print("shares:")
    for share in result.shares:
        print(f"  {share.index}: {share.value}")
    print("commitments:")
    for position, commitment in enumerate(result.commitments):
        print(f"  C_{position}: {commitment}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        import uvicorn
        from vss_api.settings import Settings
    except ImportError:
        print(
            "uvicorn is not installed; install the API extra with: pip install -e '.[api]'",
            file=sys.stderr,
        )
        return 2
    settings = Settings.from_env()
    host = args.host if args.host is not None else settings.host
    port = args.port if args.port is not None else settings.port
    log_level = args.log_level if args.log_level is not None else settings.log_level
    uvicorn.run("vss_api.asgi:app", host=host, port=port, log_level=log_level)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROGRAM,
        description="Shamir threshold secret sharing with Feldman VSS verification.",
    )
    parser.add_argument("--version", action="version", version=f"{PROGRAM} {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    groups = subparsers.add_parser("groups", help="list supported safe-prime groups")
    groups.add_argument("--json", action="store_true", help="emit JSON")
    groups.set_defaults(handler=cmd_groups)

    split = subparsers.add_parser("split", help="split a secret into shares")
    source = split.add_mutually_exclusive_group(required=True)
    source.add_argument("--secret", help="secret text (UTF-8)")
    source.add_argument("--secret-file", help="file whose bytes are the secret")
    source.add_argument("--secret-base64", help="base64-encoded secret bytes")
    split.add_argument("--threshold", type=int, required=True)
    split.add_argument("--total", type=int, required=True)
    split.add_argument("--group", help="group name (default rfc3526-2048)")
    split.add_argument("--out", help="write the payload JSON here instead of stdout")
    split.add_argument(
        "--deterministic",
        action="store_true",
        help="derive coefficients from SHA-256 for a reproducible vector",
    )
    split.add_argument("--label", default="vss-known-answer-vector", help="deterministic label")
    split.add_argument("--quiet", action="store_true", help="suppress the summary line")
    split.set_defaults(handler=cmd_split)

    combine = subparsers.add_parser("combine", help="reconstruct a secret from a payload")
    combine.add_argument("payload", help="payload JSON path, or - for stdin")
    combine.add_argument("--indices", help="comma separated share indices (default: first t)")
    combine.add_argument("--output", choices=("text", "base64", "json"), default="text")
    combine.add_argument(
        "--verify",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="verify shares against commitments before combining (default: on)",
    )
    combine.set_defaults(handler=cmd_combine)

    verify = subparsers.add_parser("verify", help="verify shares against commitments")
    verify.add_argument("payload", help="payload JSON path, or - for stdin")
    verify.add_argument(
        "--indices", help="comma separated share indices (default: every share in the payload)"
    )
    verify.add_argument("--json", action="store_true", help="emit JSON")
    verify.set_defaults(handler=cmd_verify)

    tamper = subparsers.add_parser(
        "tamper", help="flip one bit of one share and re-sign the payload"
    )
    tamper.add_argument("payload", help="payload JSON path, or - for stdin")
    tamper.add_argument("--index", type=int, required=True, help="share index to corrupt")
    tamper.add_argument("--bit", type=int, default=0, help="bit position to flip (default 0)")
    tamper.add_argument("--out", help="write the corrupted payload here instead of stdout")
    tamper.set_defaults(handler=cmd_tamper)

    vector = subparsers.add_parser("vector", help="print a deterministic known-answer vector")
    vector.add_argument("--group")
    vector.add_argument("--threshold", type=int, default=3)
    vector.add_argument("--total", type=int, default=5)
    vector.add_argument("--json", action="store_true", help="emit the full payload JSON")
    vector.set_defaults(handler=cmd_vector)

    serve = subparsers.add_parser("serve", help="run the ceremony ledger HTTP service")
    serve.add_argument("--host", default=None, help="bind address (default: VSS_HOST or 127.0.0.1)")
    serve.add_argument("--port", type=int, default=None, help="port (default: VSS_PORT or 8000)")
    serve.add_argument(
        "--log-level", default=None, help="log level (default: VSS_LOG_LEVEL or info)"
    )
    serve.set_defaults(handler=cmd_serve)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 2
    try:
        return int(handler(args))
    except VssError as exc:
        payload = canonical_json({"error": exc.to_dict()})
        print(f"error [{exc.code}]: {exc.message}", file=sys.stderr)
        print(payload, file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"error: file not found: {exc.filename}", file=sys.stderr)
        return 2
    except ValueError as exc:
        # json.JSONDecodeError is a ValueError; oversized JSON integers also raise
        # ValueError from the interpreter's conversion limit. Both are bad input.
        print(f"error: payload is not valid JSON: {exc}", file=sys.stderr)
        return 2
