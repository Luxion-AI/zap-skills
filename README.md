<div align="center">

# zap-skills

**Curated, SHA-256-pinned, [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector)-verified AI agent skill mirror for [`zap-next`](https://github.com/Luxion-AI/zap-next).**

</div>

---

## Trust Chain

1. Every skill lives under `skills/<skill-id>/` with a `SKILL.md` (no symlinks allowed).
2. On every push or pull request, GitHub Actions runs **NVIDIA SkillSpector** (`skillspector scan <dir> --no-llm`) — checking prompt injection, data exfiltration, privilege escalation, YARA signatures, AST/taint sinks, and OSV.dev supply-chain advisories.
3. Passing skills are packed deterministically (`mtime=0`, `uid=0`, `gid=0`, sorted entries) into `dist/<id>.tar.gz` and indexed in `index.json` with exact `sha256`, `size_bytes`, `scan_status: "verified"`, and `scanner: "nvidia/skillspector"`.
4. `zap skill install <id>` downloads over **HTTPS only**, verifies the exact **SHA-256** *before* extraction, validates the tarball against path traversal/symlinks, runs a local static check (plus `skillspector` if installed), requires `SKILL.md` review, stores canonically in `~/.local/share/zap/skills/<id>/` with `.bak` rollback, and symlinks cleanly into your chosen agent directories (`~/.agents/skills`, `~/.gemini/config/skills`, `~/.claude/skills`).

> [!IMPORTANT]
> Automated scanning dramatically lowers risk, but cannot catch 100% of subtle natural-language prompt injections. Always review `SKILL.md` and diffs before approving new skills or updates.

## Usage with `zap`

```sh
zap skill sync                              # Fetch latest verified index.json
zap skill search zap                        # Search cached mirror index
zap skill install zap-arch-ops              # Verify SHA-256, review, install & symlink
zap skill install ./my-local-skill          # Install & scan a local skill folder
zap skill list [--json | -q]                # Show installed skills & scan status
zap skill scan zap-arch-ops                 # Re-scan locally (+ SkillSpector if installed)
zap skill update                            # Check mirror SHA-256 changes & update
zap skill rollback zap-arch-ops             # Swap back to previous .bak version
zap skill remove zap-arch-ops               # Remove skill & zap-managed symlinks
```

## Adding a Skill

1. Add `skills/<id>/SKILL.md` (lowercase alphanumeric, `-`, `_`, max 64 chars) with YAML frontmatter (`name`, `description`, `version`).
2. Never commit symlinks or unreviewed binaries.
3. Open a PR — `Verify Skills with NVIDIA SkillSpector & Build Index` must pass before merge.
4. Once merged to `main`, CI automatically publishes deterministic `dist/<id>.tar.gz` and updates `index.json` with `scan_status: "verified"`.

## Local Index Rebuild

```sh
python3 scripts/build_index.py
```

Licensed under the **MIT License** (`Luxion-AI`).
