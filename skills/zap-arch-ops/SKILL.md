---
name: zap-arch-ops
description: Safely operate zap (zap-next) on Arch Linux / CachyOS for searching, installing, auditing, checking Arch News, downgrading packages, and managing user-local AppImages.
version: 1.0.0
---

# Zap Arch Ops

Use `zap` (`zap-next`) as the fast, safety-first package manager on Arch Linux / CachyOS.

## Safe Read-Only Commands (Prefer First)

- Search merged official repos + AUR: `zap -Ss <words...>` (supports `--sort=votes|pop|name|recent`, `--limit=<N>`, `--json`, `-q`)
- Inspect package metadata & deps: `zap -Si <pkg|repo/pkg|aur/pkg>` and `zap -Sp <pkg>`
- Check pending updates: `zap -Qu` / `zap -Qua` / `zap -Qur` (`--json` supported)
- Preview upgrade plan safely: `zap -Syu --dry-run`
- Preview orphan cleanup safely: `zap -Yc --dry-run`
- Check Arch Linux News & manual intervention alerts: `zap news` (`--all`, `--json`)
- Audit installed packages vs Arch Security Tracker CVEs: `zap audit` (`--json`, `-q`)
- Audit foreign packages (AUR vs local-only): `zap -Qma` (`--json`, `-q`)
- Inspect system telemetry & health: `zap stats --json` and `zap doctor`
- List cached downgrade archives: `zap downgrade <pkg> --json`

## Safety Rules

- **Never** run `zap -Sy <pkg>` (partial upgrades break shared libraries on Arch). Always prefer full upgrade `zap -Syu <pkg>` when syncing databases.
- **Never** run `makepkg` or AUR builds as `root` (`zap` refuses automatically).
- **Never** pass `--noconfirm` to destructive removals (`-Rns`, `-Yc`) or core package downgrades without showing the user the exact package list first.
- Always check `zap news` before a major system upgrade to catch manual intervention notices.

## AppImage & Skill Management

- AppImages: `zap app list --json`, `zap app info <id>`, `zap app install <src>`, `zap app update`, `zap app rollback <id>`, `zap app remove <id>`.
- Agent skills: `zap skill sync`, `zap skill search <q>`, `zap skill install <id>`, `zap skill scan <id|dir>`, `zap skill list`, `zap skill rollback <id>`, `zap skill remove <id>`.
