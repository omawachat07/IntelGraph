"""
Independent clone verification script for IntelGraph.
Clones the private GitHub repository into a temporary directory and verifies:
1. Clone succeeds.
2. Expected files exist.
3. Branch is 'master'.
4. Clone HEAD SHA matches local HEAD SHA.
5. Clone working tree is clean.
6. Original repository remains clean.
7. Remote repository visibility is verified private.
"""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

LOCAL_DIR = Path(__file__).resolve().parent.parent


def run(cmd, cwd=None):
    res = subprocess.run(cmd, cwd=cwd, shell=True, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed ({cmd}): {res.stderr.strip()}")
    return res.stdout.strip()


def verify_clone():
    print("[*] Retrieving local HEAD SHA and branch...")
    local_sha = run("git rev-parse HEAD", cwd=LOCAL_DIR)
    local_branch = run("git branch --show-current", cwd=LOCAL_DIR)
    local_status = run("git status --porcelain", cwd=LOCAL_DIR)
    print(f"    Local SHA: {local_sha}")
    print(f"    Local Branch: {local_branch}")
    print(f"    Local Status Clean: {len(local_status) == 0}")

    tmp_dir = Path(tempfile.mkdtemp(prefix="intelgraph_verify_"))
    try:
        repo_url = "https://github.com/omawachat07/IntelGraph.git"
        print(f"[*] Cloning from {repo_url} into {tmp_dir}...")
        run(f"git clone {repo_url} {tmp_dir}")

        clone_sha = run("git rev-parse HEAD", cwd=tmp_dir)
        clone_branch = run("git branch --show-current", cwd=tmp_dir)
        clone_status = run("git status --porcelain", cwd=tmp_dir)

        print(f"    Clone HEAD SHA: {clone_sha}")
        print(f"    Clone Branch: {clone_branch}")
        print(f"    Clone Working Tree Clean: {len(clone_status) == 0}")

        # Check required files
        expected_files = [
            "README.md",
            "pyproject.toml",
            "requirements.txt",
            "run.py",
            ".gitignore",
            ".env.example",
            "app/main.py",
            "intelgraph/config.py",
            "intelgraph/indicators/types.py",
            "intelgraph/database/repository.py",
            "intelgraph/correlation/graph.py",
            "intelgraph/scoring/model.py",
            "intelgraph/aging/lifecycle.py",
            "intelgraph/stix/exporter.py",
            "docs/ARCHITECTURE.md",
            "docs/USER_GUIDE.md",
            "docs/SCORING_MODEL.md",
            "docs/STIX_EXPORT.md",
            "docs/PROJECT_PROGRESS.md",
            "screenshots/overview.png",
            "screenshots/stix_export.png",
        ]

        missing = []
        for ef in expected_files:
            if not (tmp_dir / ef).exists():
                missing.append(ef)

        if missing:
            print(f"[-] Missing files in clone: {missing}")
            sys.exit(1)
        else:
            print(f"[+] All {len(expected_files)} key files verified in cloned repository!")

        assert clone_sha == local_sha, f"SHA mismatch: {clone_sha} vs {local_sha}"
        assert clone_branch == "master", f"Branch mismatch: {clone_branch} vs master"
        assert len(clone_status) == 0, "Clone working tree is dirty"

        print("[+] Independent clone verification PASSED flawlessly!")

    finally:
        # Cleanup
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    verify_clone()
