#!/usr/bin/env python3
"""Render zap-skills/README.md with the live verified skill catalog table from index.json."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def esc(text: str) -> str:
    return (text or "").replace("|", "\\|").replace("\n", " ").strip()


def caps_badge(caps: dict) -> str:
    tags = []
    if caps.get("shell"):
        tags.append("shell")
    if caps.get("network"):
        tags.append("net")
    if caps.get("filesystem_write"):
        tags.append("write")
    if caps.get("read_only"):
        tags.append("ro")
    return ", ".join(tags) if tags else "none"


def main() -> int:
    idx = json.loads((ROOT / "index.json").read_text(encoding="utf-8"))
    skills = idx.get("skills", [])
    verified_cnt = sum(1 for s in skills if s.get("scan_status") == "verified")
    l0_cnt = sum(1 for s in skills if s.get("scan_status") == "layer0-verified")

    sources_seen: dict[str, str] = {}
    rows: list[str] = []
    for i, s in enumerate(skills, 1):
        sid = s["id"]
        ver = s.get("version", "1.0.0")
        desc = esc(s.get("description", ""))
        if len(desc) > 105:
            desc = desc[:102].rstrip() + "..."
        lic = esc(s.get("license", "MIT"))
        src_repo = s.get("source_repo") or s.get("source") or "Luxion-AI/zap-skills"
        src_url = s.get("source_url") or f"https://github.com/{src_repo}"
        if src_repo not in sources_seen:
            sources_seen[src_repo] = f"https://github.com/{src_repo}"
        status = s.get("scan_status", "unknown")
        risk = s.get("verification", {}).get("risk_score")
        status_cell = f"`{status}`" + (f" ({risk})" if isinstance(risk, int) else "")
        caps = caps_badge(s.get("capabilities") or {})
        sha12 = s.get("sha256", "")[:12]
        rows.append(
            f"| {i} | **`{sid}`** | {ver} | [{src_repo}]({src_url}) | {lic} | `{caps}` | {status_cell} | `{sha12}` | {desc} |"
        )

    src_lines = "\n".join(f"- [{repo}]({url})" for repo, url in sorted(sources_seen.items()))
    table_body = "\n".join(rows)

    readme = f"""<div align="center">

# zap-skills

**Curated, SHA-256-pinned, Ed25519-signed, 4-layer verified AI agent skill mirror for [`zap-next`](https://github.com/Luxion-AI/zap-next).**

**{len(skills)} skills** · **{verified_cnt} full 4-layer `verified`** · **{l0_cnt} `layer0-verified`** · `schema: {idx.get("schema", 2)}` · `sequence: {idx.get("sequence", 1)}`

</div>

---

## Trust Chain (4-Layer Defense)

1. **Layer 0 — Hard Hygiene Gate (`security/scripts/layer0_hygiene.py`):** blocks symlinks, native binaries (`ELF`/`PE`/`Mach-O`), bytecode/nested archives, invisible Unicode / Trojan Source bidi / Tag-block smuggling, policy regex hits, and `read_only` capability contradictions.
2. **Layer 1 — Dual Static Scanners:** runs **[NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector)** (`v2.14.0`) and **[Cisco `cisco-ai-skill-scanner`](https://github.com/cisco-ai-defense/skill-scanner)** (`v2.3.4`) on every skill folder.
3. **Layer 2 — LLM Judge (local verification):** evaluates semantic intent, hidden prompt injections, and capability alignment using pinned judge models via FreeLLMAPI (or local Ollama fallback). Passing results are recorded as SHA-256-pinned attestations under `security/attestations/<id>.json` — if even 1 byte changes in a skill, its attestation is automatically invalidated.
4. **Layer 3 — Deterministic Index + Ed25519 Signature:** `scripts/build_index.py` packs deterministic `dist/<id>.tar.gz` (`mtime=0`, `uid=0`, `gid=0`), records per-file SHA-256 hashes (`schema: 2`) and monotonic `sequence`, and signs `index.json` → `index.json.sig` via Ed25519. `zap skill` verifies **signature + anti-rollback + archive SHA-256 + per-file SHA-256** before activating.

> [!IMPORTANT]
> Automated scanning dramatically reduces risk, but cannot guarantee 100% immunity against subtle natural-language prompt injections. Always review `SKILL.md` and diffs before installing or updating skills.

## Usage with `zap`

```sh
zap skill sync                              # Sync & verify Ed25519-signed schema-v2 index
zap skill search react                      # Search mirrored skills + [caps:...] badges
zap skill info frontend-design              # Inspect source, license, caps & SHA-256
zap skill install frontend-design           # Verify SHA-256, scan, review & symlink
zap skill targets                           # Show auto-detected popular agent harnesses
zap skill link [id] [--target=codex,claude] # Adapt installed skills to new harnesses
zap skill unlink <id> --target=codex        # Cleanly remove zap-managed symlinks
zap skill list                              # List installed skills & active targets
zap skill scan frontend-design              # Re-run static + SkillSpector audit locally
zap skill update                            # Check mirror SHA-256 changes & diff-update
zap skill rollback frontend-design          # Swap back to previous .bak version
zap skill remove frontend-design            # Remove skill & zap-managed symlinks
```

Supported adaptive harnesses (`--target=auto` auto-detects installed tools, or pass names / `all` / `path:/abs/dir`):
`agents`, `antigravity` (`agy`), `gemini`, `opencode`, `claude`, `codex`, `cursor`, `windsurf`, `cline`, `roo`, `copilot`, `goose`, `amp`, `factory` (`droid`), `kiro`, `trae`, `qwen`, `continue`.

## Upstream Sources & Attribution

All mirrored third-party skills are sourced exclusively from reputable, official open-source repositories with permissive licenses preserved inside each skill (`LICENSE` / `skill.meta.json`):

{src_lines}

## Skill Catalog ({len(skills)} Skills)

| # | Skill ID | Ver | Upstream Source | License | Caps | Scan Status | SHA-256 | Description |
|---:|---|---|---|---|---|---|---|---|
{table_body}

## Adding a Skill

```sh
python3 scripts/new_skill.py my-skill --description "Short trigger summary" --read-only
python3 security/scripts/run_pipeline.py --target skills/my-skill
python3 scripts/build_index.py --results-json .ci/pipeline.json
python3 scripts/update_readme.py
```

Licensed under the **MIT License** (`Luxion-AI`) for original mirror tooling & `zap-arch-ops`; mirrored skills retain their respective upstream open-source licenses linked above.
"""
    (ROOT / "README.md").write_text(readme, encoding="utf-8")
    print(f"Updated README.md with {len(skills)} skills ({verified_cnt} verified, {l0_cnt} layer0-verified).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
