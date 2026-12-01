# Status (clean)
## Goal
Spec #184 (`boetticher-agent-broker` + `agent-lab`) complete; repository tidied after upgrading to `groundhog-agency` Spec #117 harness.
## Completed
- #185–#189 → PRs #190–#194 (restricted agent broker, Mac CLI, controller commands, packaging, and docs)
- Upgraded to `groundhog-agency` Spec #117 harness (`install.py --check` reports `ok: no drift`; `.ws/` CoW workspaces enabled; zero stale worktrees or branches)
## In flight
- Local protected-path harness updates (`.agents/`, `.claude/`, `AGENTS.md`, `STATUS.md`) awaiting human commit/PR/merge on `main`.
- 0 open issues and 0 open PRs in `gofastercloud/boetticher`.
## Next
- Ship the harness upgrade PR from the working tree and pull `main`.
- When ready on the homelab: build/install the updated Controller payload on the Pi, run `agent-lab init` on the Mac, and run `boetticher controller agent-access enable --key '...' --yes` over your Secretive session.
- Optionally run `/retro` or start the next `/spec` (e.g. retiring the ~30k LOC legacy `site`/`proxmox`/`sops` stack).
