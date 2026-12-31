#!/usr/bin/env python3
"""Optional Ed25519 signer/keygen for zap-skills index.json -> index.json.sig (128-hex).

Requires either `openssl` (3.0+) or Python `cryptography`.
Example:
  python3 scripts/sign_index.py keygen --priv ~/.config/zap-skills/ed25519.pem
  python3 scripts/sign_index.py sign --priv ~/.config/zap-skills/ed25519.pem --file index.json
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path


def cmd_keygen(priv: Path) -> int:
    priv.parent.mkdir(parents=True, exist_ok=True)
    if not shutil.which("openssl"):
        print("error: openssl not found", file=sys.stderr)
        return 1
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True)
    priv.chmod(0o600)
    raw = subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-outform", "DER"],
        check=True,
        capture_output=True,
    ).stdout
    pub_hex = raw[-32:].hex()
    print(f"Private key saved (chmod 600): {priv}")
    print(f"Add this to ~/.config/zap/zap.conf:")
    print(f"  SkillPublicKey = {pub_hex}")
    print(f"  RequireSkillSignature = true")
    return 0


def cmd_sign(priv: Path, file_path: Path) -> int:
    if not shutil.which("openssl"):
        print("error: openssl not found", file=sys.stderr)
        return 1
    sig_raw = subprocess.run(
        ["openssl", "pkeyutl", "-sign", "-inkey", str(priv), "-rawin", "-in", str(file_path)],
        check=True,
        capture_output=True,
    ).stdout
    if len(sig_raw) != 64:
        raise RuntimeError(f"unexpected Ed25519 signature size: {len(sig_raw)}")
    out = file_path.with_suffix(file_path.suffix + ".sig")
    out.write_text(sig_raw.hex() + "\n", encoding="utf-8")
    print(f"Wrote Ed25519 signature: {out}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    kg = sub.add_parser("keygen")
    kg.add_argument("--priv", required=True, type=Path)
    sg = sub.add_parser("sign")
    sg.add_argument("--priv", required=True, type=Path)
    sg.add_argument("--file", default=Path("index.json"), type=Path)
    args = ap.parse_args()
    if args.cmd == "keygen":
        return cmd_keygen(args.priv)
    return cmd_sign(args.priv, args.file)


if __name__ == "__main__":
    raise SystemExit(main())
