#!/usr/bin/env python3
"""Build deterministic .tar.gz archives and index.json for Luxion-AI/zap-skills."""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import re
import tarfile
from pathlib import Path

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def parse_frontmatter(skill_md: Path) -> dict[str, str]:
    text = skill_md.read_text(encoding="utf-8")
    meta: dict[str, str] = {}
    if not text.startswith("---\n"):
        return meta
    end = text.find("\n---", 4)
    if end == -1:
        return meta
    for raw in text[4:end].splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        meta[k.strip()] = v.strip().strip('"').strip("'")
    return meta


def pack_skill_deterministic(skill_dir: Path, out_tar: Path) -> tuple[str, int]:
    skill_id = skill_dir.name
    if not ID_RE.match(skill_id):
        raise ValueError(f"invalid skill id: {skill_id!r}")
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file() or skill_md.is_symlink():
        raise ValueError(f"missing regular SKILL.md in {skill_dir}")

    files: list[Path] = []
    for root, dirs, filenames in os.walk(skill_dir, followlinks=False):
        root_p = Path(root)
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for d in dirs:
            dp = root_p / d
            if dp.is_symlink():
                raise ValueError(f"symlink directory forbidden in skill: {dp}")
        for fn in sorted(filenames):
            if fn.startswith("."):
                continue
            fp = root_p / fn
            if fp.is_symlink():
                raise ValueError(f"symlink file forbidden in skill: {fp}")
            if fp.is_file():
                files.append(fp)

    raw_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw_buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for fp in files:
                rel = fp.relative_to(skill_dir).as_posix()
                data = fp.read_bytes()
                info = tarfile.TarInfo(name=f"{skill_id}/{rel}")
                info.size = len(data)
                info.mtime = 0
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mode = 0o755 if os.access(fp, os.X_OK) else 0o644
                tf.addfile(info, io.BytesIO(data))

    payload = raw_buf.getvalue()
    out_tar.parent.mkdir(parents=True, exist_ok=True)
    out_tar.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    return digest, len(payload)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default="Luxion-AI/zap-skills")
    ap.add_argument("--branch", default="main")
    ap.add_argument("--scan-status", default="pending-ci", choices=["pending-ci", "verified"])
    ap.add_argument("--scanner", default="nvidia/skillspector")
    ap.add_argument("--results-json", help="Optional JSON mapping skill_id -> pass/fail")
    args = ap.parse_args()

    root = Path(__file__).resolve().parent.parent
    skills_root = root / "skills"
    dist_root = root / "dist"
    dist_root.mkdir(parents=True, exist_ok=True)

    scan_map: dict[str, str] = {}
    if args.results_json:
        scan_map = json.loads(Path(args.results_json).read_text(encoding="utf-8"))

    # Remove stale archives whose skill folder no longer exists.
    valid_ids = {
        p.name for p in sorted(skills_root.iterdir()) if p.is_dir() and not p.name.startswith(".")
    } if skills_root.is_dir() else set()
    for old in dist_root.glob("*.tar.gz"):
        sid = old.name[: -len(".tar.gz")]
        if sid not in valid_ids:
            old.unlink()

    entries = []
    for sid in sorted(valid_ids):
        skill_dir = skills_root / sid
        meta = parse_frontmatter(skill_dir / "SKILL.md")
        tar_path = dist_root / f"{sid}.tar.gz"
        sha256, size_bytes = pack_skill_deterministic(skill_dir, tar_path)
        status = scan_map.get(sid, args.scan_status)
        entries.append(
            {
                "id": sid,
                "name": meta.get("name", sid),
                "version": meta.get("version", "1.0.0"),
                "description": meta.get("description", ""),
                "archive_url": f"https://raw.githubusercontent.com/{args.repo}/{args.branch}/dist/{sid}.tar.gz",
                "sha256": sha256,
                "size_bytes": size_bytes,
                "source": args.repo,
                "scan_status": status,
                "scanner": args.scanner,
            }
        )

    index = {
        "schema": 1,
        "mirror": args.repo,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "skills": entries,
    }
    (root / "index.json").write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    print(f"Built index.json with {len(entries)} skill(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
