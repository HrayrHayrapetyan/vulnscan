"""
GitHub repository cloning utility for VulnScan
"""
import subprocess
import tempfile
import re
from pathlib import Path


def clone_github_repo(github_url: str) -> Path:
    """
    Clone a GitHub repository to a temporary directory.
    Returns the path to the cloned repository.
    """
    # Validate and normalize the URL
    url = normalize_github_url(github_url)

    # Create a temp directory for the clone
    tmp_dir = Path(tempfile.mkdtemp(prefix="vulnscan_gh_"))

    try:
        result = subprocess.run(
            ["git", "clone", "--depth", "1", url, str(tmp_dir / "repo")],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode != 0:
            raise RuntimeError(f"git clone failed: {result.stderr.strip()}")
    except FileNotFoundError:
        raise RuntimeError("git is not installed on this system")
    except subprocess.TimeoutExpired:
        raise RuntimeError("git clone timed out after 120 seconds")

    return tmp_dir / "repo"


def normalize_github_url(url: str) -> str:
    """Normalize various GitHub URL formats to a clone-able HTTPS URL."""
    url = url.strip().rstrip("/")

    # Already a full HTTPS git URL
    if re.match(r"https://github\.com/[\w.\-]+/[\w.\-]+", url):
        if not url.endswith(".git"):
            url += ".git"
        return url

    # owner/repo shorthand
    if re.match(r"^[\w.\-]+/[\w.\-]+$", url):
        return f"https://github.com/{url}.git"

    raise ValueError(
        f"Invalid GitHub URL: {url}. Use https://github.com/owner/repo or owner/repo"
    )
