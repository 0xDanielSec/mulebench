"""Sign a JWT (RS256) with a throwaway local key and claims you choose.

The key is created on first use in runs/toy/keys/, which is gitignored. The
public half is written to runs/toy/public/jwks.json. Signing calls the
`openssl` command, so no Python package is needed. Only the token goes to
standard output.

Usage:
    python3 gateways/toy/sign_jwt.py --claims-file claims.json
    python3 gateways/toy/sign_jwt.py --claim sub=gardener --claim 'beds=["fern-shelf"]'
    python3 gateways/toy/sign_jwt.py --new-key --claim sub=gardener

A --claim value is read as JSON when it parses as JSON, else as a string.
`iss`, `aud`, `iat` and `exp` get defaults; your claims override them, and a
claim set to null is left out.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
STATE_DIR = ROOT / "runs" / "toy"
ISSUER = "toy-issuer"
AUDIENCE = "toy-gateway"


def _openssl(*args: str, stdin: bytes = b"") -> bytes:
    return subprocess.run(  # noqa: S603 - fixed openssl argv
        ["openssl", *args],  # noqa: S607 - openssl from PATH is intended
        input=stdin,
        capture_output=True,
        check=True,
    ).stdout


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _compact(value: dict[str, Any]) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode()


def ensure_key(state_dir: Path, *, new: bool = False) -> tuple[Path, str]:
    """(private key file, key id). Creates the key and its JWKS when needed."""
    key = state_dir / "keys" / "toy-key.pem"
    jwks = state_dir / "public" / "jwks.json"
    key.parent.mkdir(parents=True, exist_ok=True)
    jwks.parent.mkdir(parents=True, exist_ok=True)
    if new or not key.exists():
        key.unlink(missing_ok=True)
        key.touch(mode=0o600)
        options = ("-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048")
        key.write_bytes(_openssl("genpkey", *options))
    modulus_line = _openssl("rsa", "-in", str(key), "-noout", "-modulus").decode().strip()
    n = b64url(bytes.fromhex(modulus_line.removeprefix("Modulus=")))
    e = b64url((65537).to_bytes(3, "big"))
    kid = b64url(hashlib.sha256(_compact({"e": e, "kty": "RSA", "n": n})).digest())  # RFC 7638
    public = {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": n, "e": e}
    jwks.write_text(json.dumps({"keys": [public]}, indent=2) + "\n", encoding="utf-8")
    return key, kid


def sign(claims: dict[str, Any], state_dir: Path = STATE_DIR, *, new_key: bool = False) -> str:
    key, kid = ensure_key(state_dir, new=new_key)
    now = int(time.time())
    payload = {"iss": ISSUER, "aud": AUDIENCE, "iat": now, "exp": now + 3600} | claims
    payload = {k: v for k, v in payload.items() if v is not None}
    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    signed = f"{b64url(_compact(header))}.{b64url(_compact(payload))}"
    signature = _openssl("dgst", "-sha256", "-sign", str(key), stdin=signed.encode())
    return f"{signed}.{b64url(signature)}"


def parse_claim(text: str) -> tuple[str, Any]:
    name, sep, raw = text.partition("=")
    if not sep or not name:
        raise argparse.ArgumentTypeError("expected NAME=VALUE")
    try:
        return name, json.loads(raw)
    except ValueError:
        return name, raw


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sign a toy JWT with a throwaway local key.")
    parser.add_argument("--claims-file", type=Path, help="JSON object of claims")
    parser.add_argument("--claim", action="append", type=parse_claim, default=[])
    parser.add_argument("--new-key", action="store_true", help="replace the key first")
    args = parser.parse_args(argv)
    claims: dict[str, Any] = {}
    if args.claims_file is not None:
        loaded = json.loads(args.claims_file.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            parser.error("--claims-file must hold a JSON object")
        claims |= loaded
    claims |= dict(args.claim)
    print(sign(claims, new_key=args.new_key))
    print(f"public JWKS: {STATE_DIR / 'public' / 'jwks.json'}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
