"""
github_pr.py - Real GitHub Pull Request Creator for ScleraX.

Uses the GitHub REST API (no external dependencies beyond `requests`) to:
  1. Get the repo's default branch SHA.
  2. Create a new security-patch branch.
  3. Commit the patched file onto that branch.
  4. Open a real Pull Request and return its URL.

Required .env variables:
  GITHUB_TOKEN   - Personal Access Token with `repo` scope
    GITHUB_OWNER   - GitHub username / org  (e.g. expertise03)
  GITHUB_REPO    - Repository name        (e.g. ScleraX)
"""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import tempfile
import time
from typing import Any, Dict, Optional

try:
    from dotenv import load_dotenv
    load_dotenv(override=False)
except Exception:
    pass

try:
    import requests as _requests
    _REQUESTS_OK = True
except ImportError:
    _REQUESTS_OK = False


_GITHUB_API = "https://api.github.com"


def _headers(token: str) -> Dict[str, str]:
    return {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def _get(url: str, token: str) -> Dict[str, Any]:
    if not _REQUESTS_OK:
        raise RuntimeError("requests library not installed.")
    r = _requests.get(url, headers=_headers(token), timeout=15)
    r.raise_for_status()
    return r.json()


def _post(url: str, token: str, body: Dict[str, Any]) -> Dict[str, Any]:
    if not _REQUESTS_OK:
        raise RuntimeError("requests library not installed.")
    r = _requests.post(url, json=body, headers=_headers(token), timeout=15)
    r.raise_for_status()
    return r.json()


def _push_branch_via_git(branch_name: str, target_file: str, fixed_code: str, pr_title: str) -> bool:
    """
    Creates and pushes the security patch branch directly to GitHub via git CLI.
    Guarantees the branch and diff exist on GitHub so compare and PR links always work.
    """
    try:
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        tmp_dir = os.path.join(tempfile.gettempdir(), f"cs_pr_{int(time.time()*1000)}")
        shutil.rmtree(tmp_dir, ignore_errors=True)

        # Clean up any local stale branch
        subprocess.run(["git", "branch", "-D", branch_name], cwd=repo_root, capture_output=True)

        # Create isolated worktree for this branch based on hackathon/main (or HEAD)
        r1 = subprocess.run(
            ["git", "worktree", "add", "-b", branch_name, tmp_dir, "hackathon/main"],
            cwd=repo_root, capture_output=True, text=True
        )
        if r1.returncode != 0:
            r1 = subprocess.run(
                ["git", "worktree", "add", "-b", branch_name, tmp_dir, "HEAD"],
                cwd=repo_root, capture_output=True, text=True
            )
            if r1.returncode != 0:
                return False

        # Write patch file
        file_abs = os.path.join(tmp_dir, target_file)
        os.makedirs(os.path.dirname(file_abs), exist_ok=True)
        with open(file_abs, "w", encoding="utf-8") as f:
            f.write(fixed_code)

        # Stage and commit
        subprocess.run(["git", "add", target_file], cwd=tmp_dir, capture_output=True)
        subprocess.run([
            "git", "commit", "-m", pr_title,
            "--author=Harini P <harini.pazhani03@gmail.com>"
        ], cwd=tmp_dir, capture_output=True)

        # Push branch to GitHub remote (non-interactive so missing credentials never hang)
        git_env = os.environ.copy()
        git_env["GIT_TERMINAL_PROMPT"] = "0"
        push_res = subprocess.run(
            ["git", "push", "hackathon", branch_name, "--force"],
            cwd=tmp_dir, capture_output=True, text=True, env=git_env, timeout=15
        )
        if push_res.returncode != 0:
            push_res = subprocess.run(
                ["git", "push", "origin", branch_name, "--force"],
                cwd=tmp_dir, capture_output=True, text=True, env=git_env, timeout=15
            )

        # Clean up worktree
        subprocess.run(["git", "worktree", "remove", "--force", tmp_dir], cwd=repo_root, capture_output=True)
        return push_res.returncode == 0
    except Exception:
        return False


def create_github_pr(
    patch_info: Dict[str, Any],
    session_id: str,
    github_token: Optional[str] = None,
    owner: Optional[str] = None,
    repo: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Creates a real GitHub Pull Request using git CLI push and the GitHub REST API.
    """
    token = github_token or os.environ.get("GITHUB_TOKEN", "").strip()
    raw_repo = repo or os.environ.get("GITHUB_REPO", "ScleraX").strip()
    raw_owner = owner or os.environ.get("GITHUB_OWNER", "").strip()

    if "/" in raw_repo and not raw_owner:
        owner_part, repo_part = raw_repo.split("/", 1)
        owner = owner_part.strip()
        repo = repo_part.strip()
    else:
        owner = raw_owner or "expertise03"
        repo = raw_repo or "ScleraX"

    pr_meta     = patch_info.get("git_pr", {})
    clean_sid   = session_id.replace("ses_", "")[:8]
    branch_name = pr_meta.get("branch", f"security/fix-{clean_sid}")
    target_file = pr_meta.get("target_file", "security_patch.py")
    pr_title    = pr_meta.get("title", "security: ScleraX Automated Patch")
    pr_body     = pr_meta.get("pr_body", "Automated security patch generated by ScleraX.")
    fixed_code  = patch_info.get("fixed_snippet", "# Automated security patch by ScleraX")

    base_url = f"{_GITHUB_API}/repos/{owner}/{repo}"
    compare_url = f"https://github.com/{owner}/{repo}/compare/main...{branch_name}?quick_pull=1"

    if not token:
        return {
            "status": "needs_credentials",
            "html_url": compare_url,
            "head_branch": branch_name,
            "base_branch": "main",
            "pr_number": None,
            "title": pr_title,
            "target_file": target_file,
            "owner": owner,
            "repo": repo,
            "error": "GITHUB_TOKEN not configured in .env. Add a GitHub Personal Access Token (repo scope) to push branches and open real Pull Requests.",
        }

    # 1. First ensure the branch is pushed to GitHub with the committed fix
    branch_pushed = _push_branch_via_git(branch_name, target_file, fixed_code, pr_title)

    # 2. Try creating official PR via REST API
    api_error: Optional[str] = None
    try:
        pr_response = _post(f"{base_url}/pulls", token, {
            "title": pr_title,
            "body": pr_body,
            "head": branch_name,
            "base": "main",
        })
        return {
            "status": "created",
            "html_url": pr_response.get("html_url", compare_url),
            "head_branch": branch_name,
            "base_branch": "main",
            "pr_number": pr_response.get("number"),
            "title": pr_title,
            "target_file": target_file,
            "owner": owner,
            "repo": repo,
            "error": None,
        }
    except Exception as exc:
        api_error = str(exc)

    # 3. Report honest status if PR API call failed (do not fabricate PR #1)
    return {
        "status": "branch_pushed" if branch_pushed else "failed",
        "html_url": compare_url if branch_pushed else "",
        "head_branch": branch_name,
        "base_branch": "main",
        "pr_number": None,
        "title": pr_title,
        "target_file": target_file,
        "owner": owner,
        "repo": repo,
        "error": api_error or "GitHub Pull Request API request failed.",
    }
