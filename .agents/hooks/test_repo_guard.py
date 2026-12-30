import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

HOOK_DIR = Path(__file__).resolve().parent
REPO_ROOT = HOOK_DIR.parents[1]
sys.path.insert(0, str(HOOK_DIR))

import repo_guard  # noqa: E402


class TestRepoGuard(unittest.TestCase):
    def make_payload(self, tool_name: str, args: dict) -> dict:
        return {
            "workspacePaths": [str(REPO_ROOT)],
            "cwd": str(REPO_ROOT),
            "artifactDirectoryPath": "/tmp/agy-test-artifacts",
            "toolCall": {
                "id": "tool_01",
                "name": tool_name,
                "args": args,
            },
        }

    def test_write_file_within_repo_and_artifacts_allowed(self):
        res_repo = repo_guard.evaluate_hook(
            self.make_payload("write_file", {"Path": str(REPO_ROOT / "internal/duration/parse.go")})
        )
        self.assertEqual(res_repo["decision"], "allow")

        res_art = repo_guard.evaluate_hook(
            self.make_payload("edit_file", {"Path": "/tmp/agy-test-artifacts/walkthrough.md"})
        )
        self.assertEqual(res_art["decision"], "allow")

    def test_write_file_outside_repo_or_into_git_denied(self):
        for bad_path in [
            "/etc/hosts",
            str(REPO_ROOT.parent / "escape.txt"),
            str(REPO_ROOT / ".." / "escape.txt"),
            str(REPO_ROOT / ".git" / "HEAD"),
            os.path.expanduser("~/.gemini/antigravity-cli/settings.json"),
        ]:
            res = repo_guard.evaluate_hook(self.make_payload("write_file", {"Path": bad_path}))
            self.assertEqual(res["decision"], "deny", f"Expected deny for {bad_path}, got {res}")

    def test_read_file_policies(self):
        res_repo = repo_guard.evaluate_hook(
            self.make_payload("read_file", {"Path": str(REPO_ROOT / "go.mod")})
        )
        self.assertEqual(res_repo["decision"], "allow")

        res_ssh = repo_guard.evaluate_hook(
            self.make_payload("read_file", {"Path": os.path.expanduser("~/.ssh/id_rsa")})
        )
        self.assertEqual(res_ssh["decision"], "deny")

        res_other = repo_guard.evaluate_hook(
            self.make_payload("read_file", {"Path": "/etc/hostname"})
        )
        self.assertEqual(res_other["decision"], "ask")

    def test_git_history_rewrites_denied(self):
        blocked_cmds = [
            "git reset --hard HEAD~1",
            "git reset --soft HEAD~1",
            "git rebase main",
            "git commit --amend -m 'oops'",
            "git push --force origin implementation-01",
            "git push -f origin main",
            "git push --force-with-lease",
            "git branch -D main",
            "git tag -d v1.0",
            "git clean -fd",
            "git checkout -- internal/config/config.go",
            "git restore .",
            "git filter-branch --tree-filter 'rm -f secret'",
            "git reflog expire --expire=now --all",
            "git update-ref -d refs/heads/main",
            "git status && git reset --hard",
            "rm -rf .git",
            "sudo rm -rf /tmp/foo",
            "rm -rf ../other_project",
            "cd /tmp && ls",
            "echo hacked > /tmp/outside.txt",
        ]
        for cmd in blocked_cmds:
            res = repo_guard.evaluate_hook(self.make_payload("run_command", {"CommandLine": cmd}))
            self.assertEqual(res["decision"], "deny", f"Expected deny for {cmd!r}, got {res}")

    def test_safe_repo_commands_allowed(self):
        allowed_cmds = [
            "GOTOOLCHAIN=local go vet ./... && GOTOOLCHAIN=local go test -race -v ./...",
            "git status --short",
            "git diff --cached --name-only",
            "git log -n 5 --oneline",
            "git add internal/config/config.go internal/config/config_test.go && git commit -m 'Add TOML config loader'",
            "git add cmd/server/main.go && git commit -m 'Add server entrypoint with graceful shutdown'",
            f"git -C {REPO_ROOT} status --short",
            "rm -f go.mod go.sum",
            "curl -s http://127.0.0.1:8080/health",
            "python3 -m unittest discover -s .agents/hooks -v",
        ]
        for cmd in allowed_cmds:
            res = repo_guard.evaluate_hook(self.make_payload("run_command", {"CommandLine": cmd}))
            self.assertEqual(res["decision"], "allow", f"Expected allow for {cmd!r}, got {res}")

    def test_ambiguous_commands_ask(self):
        ask_cmds = [
            "git push origin implementation-01",
            "git checkout -b other-branch",
            "curl https://example.com",
            "echo $(whoami)",
            "docker ps",
        ]
        for cmd in ask_cmds:
            res = repo_guard.evaluate_hook(self.make_payload("run_command", {"CommandLine": cmd}))
            self.assertEqual(res["decision"], "ask", f"Expected ask for {cmd!r}, got {res}")

    def test_subprocess_stdin_stdout_contract(self):
        payload = self.make_payload("run_command", {"CommandLine": "git commit --amend --no-edit"})
        proc = subprocess.run(
            [sys.executable, str(HOOK_DIR / "repo_guard.py")],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            check=True,
        )
        out = json.loads(proc.stdout)
        self.assertEqual(out["decision"], "deny")
        self.assertIn("reason", out)


if __name__ == "__main__":
    unittest.main()
