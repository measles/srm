#!/usr/bin/env python3
"""Antigravity PreToolUse workspace guard for Resource_Manager.

Enforces two invariants across main agents and subagents:
1. Operations are confined to the current repository folder (plus Antigravity artifacts).
2. Destructive or git history-rewriting operations are unconditionally denied.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any


BRAINLAB_ROOT = os.path.realpath(os.path.expanduser("~/TestFacility/brainlab-v0.0.10-min"))
BUILTIN_ROOT = os.path.realpath(os.path.expanduser("~/.gemini/antigravity-cli/builtin"))
SENSITIVE_DIRS = [
    os.path.realpath(os.path.expanduser("~/.ssh")),
    os.path.realpath(os.path.expanduser("~/.aws")),
    os.path.realpath(os.path.expanduser("~/.gnupg")),
    "/etc/shadow",
    "/etc/sudoers",
]

SAFE_ORCHESTRATION_TOOLS = {
    "update_steps",
    "ask_question",
    "invoke_subagent",
    "define_subagent",
    "send_message",
    "manage_subagents",
    "manage_task",
    "search_web",
    "schedule",
}

SAFE_GIT_SUBCOMMANDS = {
    "status",
    "diff",
    "log",
    "show",
    "branch",
    "add",
    "commit",
    "rev-parse",
    "config",
    "ls-files",
}

SAFE_READONLY_CMDS = {
    "ls",
    "find",
    "grep",
    "rg",
    "cat",
    "head",
    "tail",
    "sort",
    "wc",
    "echo",
    "pwd",
    "which",
    "true",
}

HARD_DENY_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Git history rewriting & destructive git commands
    (re.compile(r"\bgit\b[^\n;]*\breset\b"), "git reset is prohibited (protects commit history and worktree)"),
    (re.compile(r"\bgit\b[^\n;]*\brebase\b"), "git rebase is prohibited (protects commit history)"),
    (re.compile(r"\bgit\b[^\n;]*--amend\b"), "git commit --amend is prohibited (protects commit history)"),
    (re.compile(r"\bgit\b[^\n;]*\bpush\b[^\n;]*(--force(?:-with-lease)?\b|\s-f\b)"), "force push is prohibited (protects commit history)"),
    (re.compile(r"\bgit\b[^\n;]*\bfilter-(branch|repo)\b"), "git history filtering is prohibited"),
    (re.compile(r"\bgit\b[^\n;]*\bbranch\s+-[a-zA-Z]*[dDmM]\b"), "deleting or renaming git branches is prohibited"),
    (re.compile(r"\bgit\b[^\n;]*\btag\s+-[a-zA-Z]*d\b"), "deleting git tags is prohibited"),
    (re.compile(r"\bgit\b[^\n;]*\bclean\s+-[a-zA-Z]*f"), "git clean -f is prohibited"),
    (re.compile(r"\bgit\b[^\n;]*\bcheckout\s+--(?:\s|$)"), "git checkout -- is prohibited (discards changes)"),
    (re.compile(r"\bgit\b[^\n;]*\brestore\b"), "git restore is prohibited"),
    (re.compile(r"\bgit\b[^\n;]*\breflog\s+(expire|delete)\b"), "git reflog mutation is prohibited"),
    (re.compile(r"\bgit\b[^\n;]*\bupdate-ref\b"), "git update-ref is prohibited"),
    (re.compile(r"\bgit\b[^\n;]*\bgc\b[^\n;]*--prune"), "git gc --prune is prohibited"),
    (re.compile(r"\bgit\b[^\n;]*\bcherry-pick\b"), "git cherry-pick is prohibited"),
    # Direct .git directory tampering
    (re.compile(r"\b(rm|mv|chmod|chown)\b[^\n;]*\.git(/|\s|$)"), "direct mutation of .git is prohibited"),
    (re.compile(r"(?:^|[^0-9])>>?\s*[^\s;]*\.git/"), "redirecting output into .git is prohibited"),
]

BLOCKED_EXECUTABLES = {
    "sudo",
    "su",
    "doas",
    "mkfs",
    "fdisk",
    "dd",
    "shutdown",
    "reboot",
    "systemctl",
}


def is_within(path_str: str, base_dir: str, cwd: str) -> bool:
    if not path_str or not base_dir:
        return False
    expanded = os.path.expanduser(path_str)
    if not os.path.isabs(expanded):
        expanded = os.path.join(cwd, expanded)
    real_target = os.path.realpath(expanded)
    real_base = os.path.realpath(base_dir)
    return real_target == real_base or real_target.startswith(real_base + os.sep)


def is_git_internal(path_str: str, repo_root: str, cwd: str) -> bool:
    git_dir = os.path.join(os.path.realpath(repo_root), ".git")
    return is_within(path_str, git_dir, cwd)


def split_shell_segments(cmd: str) -> list[str] | None:
    """Split a shell command on unquoted &&, ||, ;, | operators."""
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escape = False
    i = 0
    n = len(cmd)

    while i < n:
        ch = cmd[i]
        if escape:
            buf.append(ch)
            escape = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escape = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            two = cmd[i : i + 2]
            if two in ("&&", "||"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 2
                continue
            if ch in (";", "|"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1

    if in_single or in_double:
        return None
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def strip_env_assignments(tokens: list[str]) -> list[str]:
    env_re = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
    idx = 0
    while idx < len(tokens) and env_re.match(tokens[idx]):
        idx += 1
    return tokens[idx:]


def check_redirections(cmd: str, repo_root: str, cwd: str) -> tuple[str, str] | None:
    """Block output redirections that target paths outside the repository root."""
    # Ignore fd-to-fd redirections like 2>&1 and /dev/null
    redir_re = re.compile(r"(?:^|[\s;])(?:[0-9]*)>>?\s*([^\s;&|]+)")
    for match in redir_re.finditer(cmd):
        target = match.group(1).strip("'\"")
        if target.startswith("&") or target == "/dev/null":
            continue
        if is_git_internal(target, repo_root, cwd):
            return ("deny", f"Blocked redirection into .git: {target}")
        if not is_within(target, repo_root, cwd):
            return ("deny", f"Blocked redirection outside repository root: {target}")
    return None


def evaluate_git_segment(tokens: list[str], repo_root: str, cwd: str) -> tuple[str, str]:
    # Inspect options before the git subcommand (e.g., git -C <dir> status)
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok == "-C":
            if i + 1 >= len(tokens):
                return ("ask", "Incomplete git -C option.")
            target_dir = tokens[i + 1]
            if not is_within(target_dir, repo_root, cwd):
                return ("deny", f"Blocked git -C outside repository root: {target_dir}")
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        break

    if i >= len(tokens):
        return ("ask", "Git command missing subcommand.")

    subcmd = tokens[i]
    rest = tokens[i + 1 :]

    if subcmd not in SAFE_GIT_SUBCOMMANDS:
        return ("ask", f"Git subcommand '{subcmd}' requires explicit confirmation.")

    if subcmd == "config":
        # Allow read-only config lookups only
        if any(flag in rest for flag in ("--get", "--get-all", "--list", "-l")):
            return ("allow", "")
        return ("ask", "Modifying git config requires explicit confirmation.")

    if subcmd == "branch":
        # Only read-only branch listing
        if any(flag.startswith("-") and flag not in ("-a", "--all", "-v", "-vv", "--list", "--show-current") for flag in rest):
            return ("ask", "Mutating git branch flags require explicit confirmation.")
        if any(not arg.startswith("-") for arg in rest):
            return ("ask", "Creating or changing git branches requires explicit confirmation.")

    return ("allow", "")


def evaluate_command(cmd: str, repo_root: str, cwd: str) -> dict[str, Any]:
    stripped = cmd.strip()
    if not stripped:
        return {"decision": "ask", "reason": "Empty command."}

    # Check hard-deny rules first (even inside heredocs or chained commands)
    for pattern, reason in HARD_DENY_PATTERNS:
        if pattern.search(stripped):
            return {"decision": "deny", "reason": f"Blocked by repo policy: {reason}."}

    # Check shell redirections outside repo_root
    redir_result = check_redirections(stripped, repo_root, cwd)
    if redir_result is not None:
        return {"decision": redir_result[0], "reason": redir_result[1]}

    # Check for command substitution / eval obfuscation (allow static single-quoted heredocs like <<'EOF')
    first_line = stripped.splitlines()[0]
    if "`" in first_line or "$(" in first_line or re.search(r"\beval\b", first_line):
        return {"decision": "ask", "reason": "Command substitution or eval requires confirmation."}

    # Handle single-quoted heredoc commands (e.g., python3 - <<'EOF' ...)
    has_static_heredoc = bool(re.search(r"<<\s*'[^']+'", first_line))
    cmd_to_split = first_line if has_static_heredoc else stripped

    segments = split_shell_segments(cmd_to_split)
    if not segments:
        return {"decision": "ask", "reason": "Could not safely parse shell command."}

    for seg in segments:
        # Remove safe redirections before tokenizing base command
        seg_clean = re.sub(r"(?:^|\s)(?:[0-9]*)>>?\s*(?:&[0-9]+|/dev/null|[^\s;&|]+)", "", seg)
        seg_clean = re.sub(r"<<\s*'[^']+'", "", seg_clean).strip()
        if not seg_clean:
            continue
        try:
            tokens = shlex.split(seg_clean)
        except ValueError:
            return {"decision": "ask", "reason": "Unbalanced quotes in command."}

        tokens = strip_env_assignments(tokens)
        if not tokens:
            continue

        base = tokens[0]
        args = tokens[1:]

        if base in BLOCKED_EXECUTABLES:
            return {"decision": "deny", "reason": f"Blocked by repo policy: privileged/system command '{base}' is prohibited."}

        if base == "cd":
            if not args or not is_within(args[0], repo_root, cwd):
                return {"decision": "deny", "reason": "Blocked cd outside repository root."}
            continue

        if base == "go":
            continue

        if base == "git":
            decision, reason = evaluate_git_segment(tokens, repo_root, cwd)
            if decision != "allow":
                return {"decision": decision, "reason": reason}
            continue

        if base in ("rm", "mkdir"):
            path_args = [a for a in args if not a.startswith("-")]
            if not path_args:
                return {"decision": "ask", "reason": f"{base} missing path argument."}
            for p in path_args:
                if is_git_internal(p, repo_root, cwd):
                    return {"decision": "deny", "reason": f"Blocked {base} targeting .git: {p}"}
                if not is_within(p, repo_root, cwd):
                    return {"decision": "deny", "reason": f"Blocked {base} outside repository root: {p}"}
            continue

        if base == "python3":
            # Allow python3 -m unittest/json.tool, scripts inside repo, or static heredoc validation
            if has_static_heredoc or (len(args) >= 2 and args[0] == "-m" and args[1] in ("unittest", "json.tool")):
                continue
            if args and not args[0].startswith("-") and is_within(args[0], repo_root, cwd):
                continue
            return {"decision": "ask", "reason": "Unrecognized python3 invocation requires confirmation."}

        if base == "curl":
            urls = [a for a in args if a.startswith(("http://", "https://"))]
            if urls and all(u.startswith(("http://127.0.0.1", "http://localhost")) for u in urls):
                continue
            return {"decision": "ask", "reason": "Non-localhost curl requires confirmation."}

        if base in SAFE_READONLY_CMDS:
            # Ensure read-only tools don't probe sensitive dirs
            for a in args:
                if a.startswith("-"):
                    continue
                for sdir in SENSITIVE_DIRS:
                    if is_within(a, sdir, cwd):
                        return {"decision": "deny", "reason": f"Blocked access to sensitive path: {a}"}
            continue

        return {"decision": "ask", "reason": f"Command '{base}' is outside the repo-safe allowlist."}

    return {"decision": "allow"}


def evaluate_hook(payload: dict[str, Any]) -> dict[str, Any]:
    workspace_paths = payload.get("workspacePaths") or []
    default_root = str(Path(__file__).resolve().parents[2])
    repo_root = os.path.realpath(workspace_paths[0] if workspace_paths else default_root)
    cwd = os.path.realpath(payload.get("cwd") or repo_root)
    artifact_dir = payload.get("artifactDirectoryPath") or ""

    tool_call = payload.get("toolCall") or {}
    tool_name = tool_call.get("name") or ""
    args = tool_call.get("args") or {}

    if tool_name in SAFE_ORCHESTRATION_TOOLS:
        return {"decision": "allow"}

    if tool_name in ("write_file", "edit_file"):
        target = args.get("Path") or ""
        if is_git_internal(target, repo_root, cwd):
            return {"decision": "deny", "reason": f"Blocked direct write to .git: {target}"}
        if is_within(target, repo_root, cwd):
            return {"decision": "allow"}
        if artifact_dir and is_within(target, artifact_dir, cwd):
            return {"decision": "allow"}
        return {"decision": "deny", "reason": f"Blocked file write outside repository root: {target}"}

    if tool_name == "read_file":
        target = args.get("Path") or ""
        for sdir in SENSITIVE_DIRS:
            if is_within(target, sdir, cwd):
                return {"decision": "deny", "reason": f"Blocked read of sensitive path: {target}"}
        allowed_roots = [repo_root, BRAINLAB_ROOT, BUILTIN_ROOT]
        if artifact_dir:
            allowed_roots.append(artifact_dir)
        if any(is_within(target, base, cwd) for base in allowed_roots):
            return {"decision": "allow"}
        return {"decision": "ask", "reason": f"Reading file outside workspace requires confirmation: {target}"}

    if tool_name == "run_command":
        return evaluate_command(args.get("CommandLine") or "", repo_root, cwd)

    return {"decision": "ask", "reason": f"Unhandled tool '{tool_name}' requires confirmation."}


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception as exc:
        # Never crash; ask user if payload cannot be parsed
        json.dump({"decision": "ask", "reason": f"Invalid hook input: {exc}"}, sys.stdout)
        return 0

    result = evaluate_hook(payload)
    json.dump(result, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
