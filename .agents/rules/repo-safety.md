---
description: Repository boundary and git-history safety policy for all agents and subagents
---

# Repository Boundary & Git-History Safety Rules

Applies to the primary agent and all invoked subagents working in
`/home/billi/Bulk/TestFacility/GO/Resource_Manager`:

1. **Stay strictly inside the repository folder:**
   - All file writes, edits, builds, test outputs, and shell side effects must remain inside
     `/home/billi/Bulk/TestFacility/GO/Resource_Manager` (plus Antigravity's artifact directory for
     plans/walkthroughs).
   - Never modify files outside this repository (including `~/TestFacility/brainlab-v0.0.10-min`,
     which is read-only, or `~/.gemini/`).
2. **Never mess with git commit history:**
   - Strictly forbidden: `git reset`, `git rebase`, `git commit --amend`, `git push --force` / `-f`,
     `git filter-branch`, `git filter-repo`, `git branch -D`, `git tag -d`, `git clean -f`,
     `git checkout --`, `git restore`, `git reflog expire`, `git update-ref`, and any direct edits
     inside `.git/`.
   - Only non-destructive forward-only commits (`git add <exact files>` + `git commit`) are allowed
     under CON-8 / CON-9 (after independent second-agent test & review approval, strictly for Go
     implementation slices — never staging SDLC docs or `.agents/`).
3. **Subagent discipline:**
   - `qa-reviewer` subagents author only `*_test.go` files, run `go vet`/`go test -race`, review
     diffs, and never run `git commit` or modify production `.go` files.
