"""Safe cross-platform updater and update checker for EndpointGalaxy."""

from __future__ import annotations

import importlib.metadata
import json
import os
import re
import subprocess
import sys
import sysconfig
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .__version__ import (
    APP_NAME,
    GITHUB_API_LATEST_RELEASE,
    GITHUB_API_TAGS,
    REPO_SLUG,
    REPO_URL,
    __version__,
)
from .utils import COLORS, find_executable, safe_print

_EXPECTED_REMOTE_RE = re.compile(
    r"^(?:https://github\.com/|git@github\.com:)VictorAzariah/EndpointGalaxy(?:\.git)?/?$",
    re.I,
)


@dataclass
class InstallContext:
    mode: str  # "git", "pip", "source_archive"
    root_path: Path
    is_editable: bool = False
    dist_name: str = "endpointgalaxy"


def parse_version_tuple(ver: str) -> Tuple[int, ...]:
    """Parse semantic version strings like 'v4.1.0', '4.0', '4.1.0rc1' safely."""
    clean = (ver or "").strip().lstrip("vV")
    nums = [int(x) for x in re.findall(r"\d+", clean.split("-", 1)[0].split("+", 1)[0])]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums[:4])


def is_newer_version(latest: str, current: str) -> bool:
    return parse_version_tuple(latest) > parse_version_tuple(current)


def _in_virtualenv() -> bool:
    """Return True if executing inside a virtual environment or conda environment."""
    return bool(os.getenv("VIRTUAL_ENV") or os.getenv("CONDA_PREFIX")) or (
        getattr(sys, "prefix", "") != getattr(sys, "base_prefix", "")
    )


def _is_externally_managed_env() -> bool:
    """Detect PEP 668 EXTERNALLY-MANAGED Python installations (Debian/Ubuntu/Kali)."""
    candidates: List[Path] = []
    try:
        stdlib = sysconfig.get_path("stdlib")
        if stdlib:
            candidates.append(Path(stdlib) / "EXTERNALLY-MANAGED")
    except Exception:
        pass
    try:
        candidates.append(Path(sys.prefix) / "EXTERNALLY-MANAGED")
    except Exception:
        pass
    return any(p.is_file() for p in candidates)


def _parse_pip_version(pip_version_out: str) -> Tuple[int, ...]:
    m = re.search(r"pip\s+(\d+\.\d+(?:\.\d+)?)", pip_version_out or "", re.I)
    return parse_version_tuple(m.group(1)) if m else (0, 0, 0)


def should_use_break_system_packages(pip_version_out: str = "") -> bool:
    """
    Determine whether pip updates on Linux should include --break-system-packages
    (for PEP 668 system Python installs outside virtual environments).
    """
    if not sys.platform.startswith("linux") or _in_virtualenv():
        return False
    if _is_externally_managed_env():
        return True
    pip_ver = _parse_pip_version(pip_version_out)
    return pip_ver >= (23, 0, 1)


def build_pip_install_cmd(pip_args: Sequence[str], *, break_system_packages: bool = False) -> List[str]:
    cmd = [sys.executable, "-m", "pip", "install"]
    if break_system_packages and "--break-system-packages" not in pip_args:
        cmd.append("--break-system-packages")
    cmd.extend(pip_args)
    return cmd


def _run_pip_install_with_pep668_fallback(
    pip_args: Sequence[str],
    *,
    cwd: Optional[Path] = None,
    timeout: int = 180,
    pip_version_out: str = "",
) -> Tuple[int, str, str]:
    """
    Run `pip install` using `--break-system-packages` on non-venv Linux installs when
    supported, with automatic retry/fallback on PEP 668 errors or legacy pip versions.
    """
    use_bsp = should_use_break_system_packages(pip_version_out)
    cmd = build_pip_install_cmd(pip_args, break_system_packages=use_bsp)
    rc, out, err = _run_cmd(cmd, cwd=cwd, timeout=timeout)
    combined = f"{err}\n{out}".lower()

    if rc != 0 and not use_bsp and sys.platform.startswith("linux") and "externally-managed" in combined:
        retry_cmd = build_pip_install_cmd(pip_args, break_system_packages=True)
        return _run_cmd(retry_cmd, cwd=cwd, timeout=timeout)

    if rc != 0 and use_bsp and "no such option: --break-system-packages" in combined:
        fallback_cmd = build_pip_install_cmd(pip_args, break_system_packages=False)
        return _run_cmd(fallback_cmd, cwd=cwd, timeout=timeout)

    return rc, out, err


def _find_git_root(start: Path) -> Optional[Path]:
    cur = start.resolve()
    for parent in [cur, *cur.parents]:
        if (parent / ".git").exists():
            return parent
    return None


def detect_install_context(package_file: Optional[Path] = None) -> InstallContext:
    """Identify whether running from a Git checkout, pip install, or non-git source archive."""
    pkg_dir = (package_file or Path(__file__)).resolve().parent
    repo_candidate = pkg_dir.parent

    # Check distribution metadata for site-packages / editable installs
    in_site_packages = any(part in ("site-packages", "dist-packages") for part in pkg_dir.parts)
    is_editable = False
    try:
        dist = importlib.metadata.distribution("endpointgalaxy")
        direct_url = dist.read_text("direct_url.json")
        if direct_url:
            info = json.loads(direct_url)
            is_editable = bool((info.get("dir_info") or {}).get("editable", False))
    except Exception:
        pass

    git_root = _find_git_root(pkg_dir)
    if git_root is not None and (not in_site_packages or is_editable):
        return InstallContext(mode="git", root_path=git_root, is_editable=is_editable)

    if in_site_packages:
        return InstallContext(mode="pip", root_path=pkg_dir, is_editable=False)

    # Check if dist metadata exists even without site-packages path match
    try:
        importlib.metadata.distribution("endpointgalaxy")
        return InstallContext(mode="pip", root_path=pkg_dir, is_editable=is_editable)
    except importlib.metadata.PackageNotFoundError:
        pass

    return InstallContext(mode="source_archive", root_path=repo_candidate, is_editable=False)


def fetch_latest_github_release(timeout: float = 12.0) -> Tuple[Optional[Dict[str, str]], str]:
    """Query official GitHub Releases API (with Tags fallback) using stdlib urllib."""
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": f"{APP_NAME}-Updater/{__version__}",
    }

    def _get_json(url: str) -> Tuple[Optional[Any], int, str]:
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return json.loads(body), resp.status, ""
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 429):
                reset = exc.headers.get("X-RateLimit-Reset", "")
                hint = f" (rate limit resets at epoch {reset})" if reset else ""
                return None, exc.code, f"GitHub API rate limit reached (HTTP {exc.code}){hint}."
            return None, exc.code, f"GitHub API returned HTTP {exc.code}."
        except urllib.error.URLError as exc:
            return None, 0, f"Network connection failed: {exc.reason}"
        except Exception as exc:
            return None, 0, f"Unexpected error querying GitHub: {exc}"

    data, status, err = _get_json(GITHUB_API_LATEST_RELEASE)
    if isinstance(data, dict) and data.get("tag_name"):
        tag = str(data["tag_name"]).strip()
        if not data.get("prerelease") and not data.get("draft"):
            return {
                "tag": tag,
                "version": tag.lstrip("vV"),
                "name": str(data.get("name") or tag),
                "html_url": str(data.get("html_url") or f"{REPO_URL}/releases/tag/{tag}"),
                "zipball_url": f"{REPO_URL}/archive/refs/tags/{tag}.zip",
            }, ""

    if status in (403, 429) or status == 0:
        return None, err

    # Fallback to tags endpoint if no release exists yet
    tags_data, t_status, t_err = _get_json(GITHUB_API_TAGS)
    if isinstance(tags_data, list):
        stable_tags = []
        for item in tags_data:
            if not isinstance(item, dict):
                continue
            tag = str(item.get("name") or "").strip()
            if tag and not re.search(r"(alpha|beta|rc|dev)", tag, re.I):
                stable_tags.append(tag)
        if stable_tags:
            best_tag = max(stable_tags, key=parse_version_tuple)
            return {
                "tag": best_tag,
                "version": best_tag.lstrip("vV"),
                "name": best_tag,
                "html_url": f"{REPO_URL}/releases/tag/{best_tag}",
                "zipball_url": f"{REPO_URL}/archive/refs/tags/{best_tag}.zip",
            }, ""

    return None, t_err or err or "No stable release found on GitHub."


def _run_cmd(cmd: list[str], cwd: Optional[Path] = None, timeout: int = 120) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout}s"
    except FileNotFoundError as exc:
        return 127, "", str(exc)
    except OSError as exc:
        return 1, "", str(exc)


def check_for_updates(timeout: float = 12.0) -> int:
    """Check GitHub for the latest stable release without modifying the installation."""
    ctx = detect_install_context()
    safe_print(f"[*] Installed version : {__version__} ({ctx.mode} install at {ctx.root_path})")
    safe_print(f"[*] Checking updates  : {REPO_URL}")

    release, err = fetch_latest_github_release(timeout=timeout)
    if not release:
        safe_print(COLORS.Fore.RED + f"[!] Could not check updates: {err}")
        return 1

    latest_ver = release["version"]
    safe_print(f"[*] Latest stable     : {latest_ver} ({release['tag']})")
    if is_newer_version(latest_ver, __version__):
        safe_print(COLORS.Fore.GREEN + f"[+] Update available: {__version__} -> {latest_ver}")
        safe_print(f"    Release URL: {release['html_url']}")
        hint = "python endpoint_galaxy.py --update" if ctx.mode == "git" else "endpointgalaxy --update"
        safe_print(f"    Run '{hint}' to upgrade.")
    else:
        safe_print(COLORS.Fore.GREEN + f"[+] EndpointGalaxy is already up to date ({__version__}).")
    return 0


def _update_git_checkout(ctx: InstallContext, timeout: int = 90) -> int:
    git_bin = find_executable(["git"])
    if not git_bin:
        safe_print(COLORS.Fore.RED + "[!] Git executable not found in PATH.")
        safe_print("    Install Git or update manually from: " + REPO_URL)
        return 1

    repo_root = ctx.root_path
    rc, inside, err = _run_cmd([git_bin, "-C", str(repo_root), "rev-parse", "--is-inside-work-tree"], timeout=15)
    if rc != 0 or inside.lower() != "true":
        safe_print(COLORS.Fore.RED + f"[!] Invalid Git repository at {repo_root}: {err}")
        return 1

    rc, remote_url, err = _run_cmd([git_bin, "-C", str(repo_root), "remote", "get-url", "origin"], timeout=15)
    if rc != 0 or not _EXPECTED_REMOTE_RE.match(remote_url.strip()):
        safe_print(COLORS.Fore.RED + f"[!] Remote 'origin' does not point to {REPO_SLUG}.")
        safe_print(f"    Found: {remote_url or '(none)'}")
        safe_print(f"    Expected: {REPO_URL}.git")
        return 1

    rc, branch, err = _run_cmd([git_bin, "-C", str(repo_root), "symbolic-ref", "--short", "HEAD"], timeout=15)
    if rc != 0 or not branch:
        safe_print(COLORS.Fore.RED + "[!] Repository is in detached HEAD state; refusing automatic update.")
        safe_print("    Recover safely with: git checkout main && git pull --ff-only origin main")
        return 1

    rc, porcelain, err = _run_cmd([git_bin, "-C", str(repo_root), "status", "--porcelain"], timeout=15)
    if rc != 0:
        safe_print(COLORS.Fore.RED + f"[!] Failed to check Git status: {err}")
        return 1
    if porcelain:
        safe_print(COLORS.Fore.RED + "[!] Local uncommitted changes detected; aborting update to preserve your work.")
        for line in porcelain.splitlines()[:10]:
            safe_print(f"    {line}")
        safe_print("    Commit or stash your changes first ('git stash push'), then re-run --update.")
        return 1

    safe_print(COLORS.Fore.CYAN + f"[*] Fetching latest changes from origin ({branch})...")
    rc, _, err = _run_cmd([git_bin, "-C", str(repo_root), "fetch", "origin", "--tags"], timeout=timeout)
    if rc != 0:
        safe_print(COLORS.Fore.RED + f"[!] Git fetch failed: {err}")
        return 1

    rc, upstream_ref, _ = _run_cmd(
        [git_bin, "-C", str(repo_root), "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
        timeout=15,
    )
    target_ref = upstream_ref if (rc == 0 and upstream_ref) else f"origin/{branch}"

    rc, counts_out, err = _run_cmd(
        [git_bin, "-C", str(repo_root), "rev-list", "--left-right", "--count", f"HEAD...{target_ref}"],
        timeout=15,
    )
    if rc != 0:
        safe_print(COLORS.Fore.RED + f"[!] Could not compare local branch with {target_ref}: {err}")
        return 1

    parts = counts_out.split()
    ahead = int(parts[0]) if len(parts) >= 2 else 0
    behind = int(parts[1]) if len(parts) >= 2 else 0

    if behind == 0 and ahead == 0:
        safe_print(COLORS.Fore.GREEN + f"[+] Git checkout is already up to date (v{__version__}, branch '{branch}').")
        return 0
    if ahead > 0:
        safe_print(COLORS.Fore.RED + f"[!] Local branch '{branch}' has {ahead} unpushed commit(s); refusing automatic pull.")
        safe_print(f"    Reconcile manually: git pull --rebase origin {branch}")
        return 1

    safe_print(COLORS.Fore.CYAN + f"[*] Fast-forwarding branch '{branch}' ({behind} commit(s) behind)...")
    rc, _, err = _run_cmd([git_bin, "-C", str(repo_root), "merge", "--ff-only", target_ref], timeout=timeout)
    if rc != 0:
        safe_print(COLORS.Fore.RED + f"[!] Fast-forward update failed: {err}")
        safe_print("    No files were forcefully overwritten. Resolve with 'git status' and 'git merge --abort' if needed.")
        return 1

    # Sync Python dependencies if requirements.txt is present
    req_file = repo_root / "requirements.txt"
    if req_file.is_file():
        rc_pip, pip_ver_out, _ = _run_cmd([sys.executable, "-m", "pip", "--version"], timeout=15)
        if rc_pip == 0:
            safe_print(COLORS.Fore.CYAN + "[*] Checking Python dependencies...")
            rc_dep, _, dep_err = _run_pip_install_with_pep668_fallback(
                ["--upgrade", "-r", str(req_file)],
                cwd=repo_root,
                timeout=180,
                pip_version_out=pip_ver_out,
            )
            if rc_dep != 0:
                safe_print(COLORS.Fore.YELLOW + f"[!] Dependency sync warning: {dep_err[:240]}")
                bsp_flag = "--break-system-packages " if should_use_break_system_packages(pip_ver_out) else ""
                safe_print(f"    Run manually: {sys.executable} -m pip install {bsp_flag}-r requirements.txt")

    # Verify updated version via fresh subprocess
    entry = repo_root / "endpoint_galaxy.py"
    verify_cmd = [sys.executable, str(entry), "--version"] if entry.is_file() else [sys.executable, "-m", "endpointgalaxy", "--version"]
    v_rc, v_out, v_err = _run_cmd(verify_cmd, cwd=repo_root, timeout=20)
    if v_rc != 0:
        safe_print(COLORS.Fore.RED + f"[!] Update verification failed: {v_err}")
        return 1

    safe_print(COLORS.Fore.GREEN + f"[+] Update complete and verified: {v_out.strip()}")
    return 0


def cleanup_stale_launcher_backups() -> None:
    """Remove leftover Windows *.eg-old launcher backups once unlocked."""
    if os.name != "nt":
        return
    scripts_dir = Path(sys.executable).resolve().parent
    for name in ("endpointgalaxy.exe.eg-old", "endpoint-galaxy.exe.eg-old"):
        bak = scripts_dir / name
        if bak.is_file():
            try:
                bak.unlink()
            except OSError:
                pass


def _stage_windows_launchers_for_upgrade() -> List[Tuple[Path, Path]]:
    """
    On Windows, a running pip console-script .exe cannot be unlinked in-place (WinError 32),
    but can be safely renamed within the same directory before pip replaces it.
    """
    if os.name != "nt":
        return []
    argv0 = Path(sys.argv[0])
    argv0_stem = argv0.stem.lower()
    if argv0_stem not in ("endpointgalaxy", "endpoint-galaxy"):
        return []

    scripts_dir = Path(sys.executable).resolve().parent
    staged: List[Tuple[Path, Path]] = []
    for exe_name in ("endpointgalaxy.exe", "endpoint-galaxy.exe"):
        exe_path = scripts_dir / exe_name
        if exe_path.is_file():
            bak_path = scripts_dir / f"{exe_name}.eg-old"
            if bak_path.exists():
                try:
                    bak_path.unlink()
                except OSError:
                    bak_path = scripts_dir / f"{exe_name}.{os.getpid()}.eg-old"
            try:
                os.replace(exe_path, bak_path)
                staged.append((exe_path, bak_path))
            except OSError:
                pass
    return staged


def _restore_or_cleanup_staged_launchers(staged: List[Tuple[Path, Path]], success: bool) -> None:
    if not staged:
        return
    if not success:
        for orig, bak in staged:
            if not orig.exists() and bak.exists():
                try:
                    os.replace(bak, orig)
                except OSError:
                    pass
        return

    # Schedule non-blocking pure-Python cleanup after parent .exe exits
    bak_paths = [str(bak) for _, bak in staged if bak.exists()]
    if bak_paths:
        cleanup_code = (
            "import os, sys, time; time.sleep(1.5)\n"
            "for p in sys.argv[1:]:\n"
            "    try:\n"
            "        if os.path.exists(p): os.unlink(p)\n"
            "    except OSError: pass\n"
        )
        flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            subprocess.Popen(
                [sys.executable, "-c", cleanup_code, *bak_paths],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
                shell=False,
            )
        except Exception:
            pass


def _find_locked_windows_launchers() -> List[Path]:
    """
    Check if Windows console-script .exe wrappers are currently locked by the OS.
    Returning locked paths BEFORE invoking pip prevents pip from uninstalling
    the package and then crashing mid-upgrade with WinError 32.
    """
    if os.name != "nt":
        return []
    argv0_stem = Path(sys.argv[0]).stem.lower()
    if argv0_stem not in ("endpointgalaxy", "endpoint-galaxy"):
        return []

    scripts_dir = Path(sys.executable).resolve().parent
    locked: List[Path] = []
    for exe_name in ("endpointgalaxy.exe", "endpoint-galaxy.exe"):
        exe_path = scripts_dir / exe_name
        if exe_path.is_file():
            probe_path = scripts_dir / f"{exe_name}.eg-probe-{os.getpid()}"
            try:
                os.replace(exe_path, probe_path)
                os.replace(probe_path, exe_path)
            except OSError:
                locked.append(exe_path)
    return locked


def _update_pip_install(ctx: InstallContext, timeout: int = 180) -> int:
    safe_print(COLORS.Fore.CYAN + f"[*] Detected pip installation (Python: {sys.executable})")
    rc_pip, pip_ver_out, pip_err = _run_cmd([sys.executable, "-m", "pip", "--version"], timeout=15)
    if rc_pip != 0:
        safe_print(COLORS.Fore.RED + f"[!] pip is not available for {sys.executable}: {pip_err}")
        return 1

    release, err = fetch_latest_github_release(timeout=15.0)
    if not release:
        safe_print(COLORS.Fore.RED + f"[!] Failed to retrieve latest release from GitHub: {err}")
        return 1

    latest_ver = release["version"]
    if not is_newer_version(latest_ver, __version__):
        safe_print(COLORS.Fore.GREEN + f"[+] EndpointGalaxy is already up to date (v{__version__}).")
        return 0

    archive_url = release["zipball_url"]
    bsp_hint = "--break-system-packages " if should_use_break_system_packages(pip_ver_out) else ""
    locked_exes = _find_locked_windows_launchers()
    if locked_exes:
        safe_print(
            COLORS.Fore.YELLOW
            + f"[!] Update available: {__version__} -> {latest_ver} ({release['tag']})"
        )
        safe_print(
            COLORS.Fore.YELLOW
            + f"[!] Windows locks running executable '{locked_exes[0].name}' during in-place upgrades."
        )
        safe_print("    No files were modified; your current installation remains intact.")
        safe_print("    Run the update via Python module mode instead:")
        safe_print(f"      \"{sys.executable}\" -m endpointgalaxy --update")
        safe_print("    Or directly with pip:")
        safe_print(f"      \"{sys.executable}\" -m pip install {bsp_hint}--upgrade \"{archive_url}\"")
        return 1

    safe_print(COLORS.Fore.CYAN + f"[*] Updating EndpointGalaxy: {__version__} -> {latest_ver} ({release['tag']})")

    staged = _stage_windows_launchers_for_upgrade()
    upgrade_ok = False
    try:
        rc, out, err = _run_pip_install_with_pep668_fallback(
            ["--upgrade", "--no-input", archive_url],
            timeout=timeout,
            pip_version_out=pip_ver_out,
        )
        if rc != 0:
            safe_print(COLORS.Fore.RED + f"[!] pip upgrade failed (rc={rc}): {err or out}")
            err_low = (err or "").lower()
            if "permission" in err_low or "access is denied" in err_low or "externally-managed" in err_low:
                hint_flags = "--break-system-packages " if (bsp_hint or "externally-managed" in err_low) else ""
                safe_print("    Recovery: run upgrade using Python module mode or inside your virtualenv:")
                safe_print(f"    \"{sys.executable}\" -m pip install {hint_flags}--upgrade \"{archive_url}\"")
            return 1

        v_rc, v_out, v_err = _run_cmd(
            [sys.executable, "-c", "import endpointgalaxy; print(endpointgalaxy.__version__)"],
            timeout=20,
        )
        if v_rc != 0 or parse_version_tuple(v_out.strip()) < parse_version_tuple(latest_ver):
            safe_print(
                COLORS.Fore.RED
                + f"[!] Update verification failed: expected >= {latest_ver}, got '{v_out.strip() or v_err}'"
            )
            return 1

        upgrade_ok = True
        safe_print(COLORS.Fore.GREEN + f"[+] Successfully updated and verified EndpointGalaxy v{v_out.strip()}.")
        return 0
    finally:
        _restore_or_cleanup_staged_launchers(staged, upgrade_ok)


def run_update() -> int:
    """Safely update EndpointGalaxy from GitHub based on installation type."""
    ctx = detect_install_context()
    if ctx.mode == "git":
        return _update_git_checkout(ctx)
    if ctx.mode == "pip":
        return _update_pip_install(ctx)

    # Non-git source archive fallback — never destructively overwrite local files
    safe_print(COLORS.Fore.YELLOW + "[!] Source archive installation detected without Git metadata.")
    release, err = fetch_latest_github_release(timeout=12.0)
    if release:
        safe_print(f"[*] Current version: {__version__} | Latest release: {release['version']} ({release['tag']})")
    elif err:
        safe_print(f"[*] Could not reach GitHub releases: {err}")

    bsp_flag = "--break-system-packages " if should_use_break_system_packages() else ""
    safe_print("\nSafe update options:")
    safe_print("  1. Clone via Git for automatic updates:")
    safe_print(f"       git clone {REPO_URL}.git")
    safe_print("  2. Or install as a package via pip:")
    safe_print(f"       {sys.executable} -m pip install {bsp_flag}--upgrade git+{REPO_URL}.git")
    return 1
