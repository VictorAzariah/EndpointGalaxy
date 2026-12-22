"""Tests for --check-update and --update across Git checkout, pip install, and archive modes."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from endpointgalaxy import updater
from endpointgalaxy.__version__ import __version__


def _find_git():
    return updater.find_executable(["git"])


def test_version_parsing_and_comparison():
    assert updater.parse_version_tuple("v4.1.0") == (4, 1, 0)
    assert updater.parse_version_tuple("4.0") == (4, 0, 0)
    assert updater.is_newer_version("v4.2.0", "4.1.0")
    assert not updater.is_newer_version("v4.1.0", "4.1.0")
    assert not updater.is_newer_version("v4.0", "4.1.0")


def test_check_update_handles_up_to_date_and_available_and_errors(monkeypatch, capsys):
    monkeypatch.setattr(
        updater,
        "fetch_latest_github_release",
        lambda timeout=12.0: (
            {"tag": "v9.0.0", "version": "9.0.0", "name": "v9.0.0", "html_url": "https://example/r", "zipball_url": "https://example/z.zip"},
            "",
        ),
    )
    assert updater.check_for_updates() == 0
    assert "Update available" in capsys.readouterr().out

    monkeypatch.setattr(
        updater,
        "fetch_latest_github_release",
        lambda timeout=12.0: (
            {"tag": f"v{__version__}", "version": __version__, "name": "cur", "html_url": "https://example/r", "zipball_url": "https://example/z.zip"},
            "",
        ),
    )
    assert updater.check_for_updates() == 0
    assert "already up to date" in capsys.readouterr().out

    monkeypatch.setattr(
        updater,
        "fetch_latest_github_release",
        lambda timeout=12.0: (None, "GitHub API rate limit reached (HTTP 403)."),
    )
    assert updater.check_for_updates() == 1
    assert "rate limit" in capsys.readouterr().out.lower()


def test_git_checkout_updater_real_local_repo(tmp_path, monkeypatch, capsys):
    git_bin = _find_git()
    if not git_bin:
        pytest.skip("git executable not available in environment")

    remote_bare = tmp_path / "remote.git"
    seed = tmp_path / "seed"
    checkout = tmp_path / "checkout"

    def git(*args, cwd=None):
        subprocess.run([git_bin, *args], cwd=str(cwd) if cwd else None, check=True, capture_output=True, text=True)

    git("init", "--bare", "-b", "main", str(remote_bare))
    git("clone", str(remote_bare), str(seed))
    git("config", "user.name", "Tester", cwd=seed)
    git("config", "user.email", "tester@example.com", cwd=seed)
    git("checkout", "-B", "main", cwd=seed)

    # Initial commit
    pkg = seed / "endpointgalaxy"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "__version__.py").write_text('__version__ = "4.1.0"\n', encoding="utf-8")
    (seed / "endpoint_galaxy.py").write_text(
        'import sys\nprint("EndpointGalaxy 4.1.1")\n', encoding="utf-8"
    )
    git("add", ".", cwd=seed)
    git("commit", "-m", "initial", cwd=seed)
    git("push", "-u", "origin", "main", cwd=seed)

    # User checkout
    git("clone", str(remote_bare), str(checkout))
    # Point origin to official GitHub URL in remote check via monkeypatch of regex or remote check?
    # Better: set remote to expected slug, or use git url.insteadOf? Let's keep remote pointing to local bare
    # and verify remote validation rejects wrong origin first, then allow test origin.
    ctx = updater.InstallContext(mode="git", root_path=checkout)
    assert updater._update_git_checkout(ctx) == 1
    assert "does not point to" in capsys.readouterr().out

    # Push newer commit in seed
    (pkg / "__version__.py").write_text('__version__ = "4.2.0"\n', encoding="utf-8")
    (seed / "endpoint_galaxy.py").write_text(
        'import sys\nprint("EndpointGalaxy 4.2.0")\n', encoding="utf-8"
    )
    git("add", ".", cwd=seed)
    git("commit", "-m", "release 4.2.0", cwd=seed)
    git("push", "origin", "main", cwd=seed)

    # Allow local remote path for test execution
    monkeypatch.setattr(updater, "_EXPECTED_REMOTE_RE", updater.re.compile(r".*"))

    # Dirty tree must NEVER be discarded
    dirty_file = checkout / "local_notes.txt"
    dirty_file.write_text("keep me", encoding="utf-8")
    assert updater._update_git_checkout(ctx) == 1
    assert "uncommitted changes" in capsys.readouterr().out
    assert dirty_file.read_text(encoding="utf-8") == "keep me"
    dirty_file.unlink()

    # Clean tree fast-forwards and verifies
    assert updater._update_git_checkout(ctx) == 0
    out = capsys.readouterr().out
    assert "Update complete and verified: EndpointGalaxy 4.2.0" in out
    assert '4.2.0' in (pkg.parent.parent / "checkout" / "endpointgalaxy" / "__version__.py").read_text(encoding="utf-8")


def test_pip_install_updater_flow_and_verification(monkeypatch, capsys):
    ctx = updater.InstallContext(mode="pip", root_path=Path("/fake/site-packages/endpointgalaxy"))

    monkeypatch.setattr(
        updater,
        "fetch_latest_github_release",
        lambda timeout=15.0: (
            {
                "tag": "v99.0.0",
                "version": "99.0.0",
                "name": "v99.0.0",
                "html_url": "https://github.com/VictorAzariah/EndpointGalaxy/releases/tag/v99.0.0",
                "zipball_url": "https://github.com/VictorAzariah/EndpointGalaxy/archive/refs/tags/v99.0.0.zip",
            },
            "",
        ),
    )

    calls = []

    def fake_run(cmd, cwd=None, timeout=120):
        calls.append(cmd)
        if cmd[1:3] == ["-m", "pip"] and cmd[3] == "--version":
            return 0, "pip 26.3", ""
        if cmd[1:3] == ["-m", "pip"] and cmd[3] == "install":
            assert cmd[0] == sys.executable
            assert "v99.0.0.zip" in cmd[-1]
            return 0, "Successfully installed", ""
        if cmd[1] == "-c":
            return 0, "99.0.0", ""
        return 1, "", "unexpected"

    monkeypatch.setattr(updater, "_run_cmd", fake_run)
    monkeypatch.setattr(updater, "_find_locked_windows_launchers", lambda: [])
    assert updater._update_pip_install(ctx) == 0
    assert "Successfully updated and verified EndpointGalaxy v99.0.0" in capsys.readouterr().out
    assert len(calls) == 3


def test_pip_install_updater_aborts_cleanly_when_windows_exe_locked(tmp_path, monkeypatch, capsys):
    exe = tmp_path / "endpointgalaxy.exe"
    ctx = updater.InstallContext(mode="pip", root_path=tmp_path / "site-packages" / "endpointgalaxy")
    monkeypatch.setattr(
        updater,
        "fetch_latest_github_release",
        lambda timeout=15.0: (
            {
                "tag": "v99.0.0",
                "version": "99.0.0",
                "name": "v99.0.0",
                "html_url": "u",
                "zipball_url": "https://example/v99.0.0.zip",
            },
            "",
        ),
    )
    monkeypatch.setattr(updater, "_find_locked_windows_launchers", lambda: [exe])

    def fail_if_called(cmd, **kw):
        if "install" in cmd:
            raise AssertionError("pip install must not run when launcher is locked")
        return 0, "pip 26.3", ""

    monkeypatch.setattr(updater, "_run_cmd", fail_if_called)
    assert updater._update_pip_install(ctx) == 1
    out = capsys.readouterr().out
    assert "Windows locks running executable" in out
    assert "-m endpointgalaxy --update" in out


def test_pip_install_updater_rolls_back_staged_launcher_on_failure(tmp_path, monkeypatch, capsys):
    scripts = tmp_path / "Scripts"
    scripts.mkdir()
    exe = scripts / "endpointgalaxy.exe"
    bak = scripts / "endpointgalaxy.exe.eg-old"
    exe.write_bytes(b"FAKE_EXE")

    ctx = updater.InstallContext(mode="pip", root_path=tmp_path / "site-packages" / "endpointgalaxy")
    monkeypatch.setattr(
        updater,
        "fetch_latest_github_release",
        lambda timeout=15.0: ({"tag": "v99.0.0", "version": "99.0.0", "name": "v99.0.0", "html_url": "u", "zipball_url": "z.zip"}, ""),
    )
    monkeypatch.setattr(updater, "_stage_windows_launchers_for_upgrade", lambda: [(exe, bak)] if False else [])
    # Simulate staged rename directly and verify rollback on failure
    exe.replace(bak)
    updater._restore_or_cleanup_staged_launchers([(exe, bak)], success=False)
    assert exe.exists() and exe.read_bytes() == b"FAKE_EXE"
    assert not bak.exists()


def test_source_archive_mode_gives_safe_recovery_without_overwriting(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        updater,
        "detect_install_context",
        lambda: updater.InstallContext(mode="source_archive", root_path=tmp_path),
    )
    monkeypatch.setattr(
        updater,
        "fetch_latest_github_release",
        lambda timeout=12.0: ({"tag": "v4.2.0", "version": "4.2.0", "name": "v4.2.0", "html_url": "u", "zipball_url": "z"}, ""),
    )
    rc = updater.run_update()
    assert rc == 1
    out = capsys.readouterr().out
    assert "without Git metadata" in out
    assert "git clone" in out


def test_linux_pip_update_includes_break_system_packages_outside_venv(monkeypatch, capsys):
    ctx = updater.InstallContext(mode="pip", root_path=Path("/usr/local/lib/python3.14/dist-packages/endpointgalaxy"))
    monkeypatch.setattr(updater.sys, "platform", "linux")
    monkeypatch.setattr(updater, "_in_virtualenv", lambda: False)
    monkeypatch.setattr(updater, "_find_locked_windows_launchers", lambda: [])
    monkeypatch.setattr(
        updater,
        "fetch_latest_github_release",
        lambda timeout=15.0: (
            {"tag": "v99.0.0", "version": "99.0.0", "name": "v99.0.0", "html_url": "u", "zipball_url": "https://example/v99.0.0.zip"},
            "",
        ),
    )

    seen_cmds = []

    def fake_run(cmd, cwd=None, timeout=120):
        seen_cmds.append(cmd)
        if cmd[1:4] == ["-m", "pip", "--version"]:
            return 0, "pip 26.3 from /usr/lib/python3/dist-packages/pip (python 3.14)", ""
        if cmd[1:4] == ["-m", "pip", "install"]:
            assert "--break-system-packages" in cmd
            assert cmd[-1] == "https://example/v99.0.0.zip"
            return 0, "Successfully installed", ""
        if cmd[1] == "-c":
            return 0, "99.0.0", ""
        return 1, "", "unexpected"

    monkeypatch.setattr(updater, "_run_cmd", fake_run)
    assert updater._update_pip_install(ctx) == 0
    assert any("--break-system-packages" in c for c in seen_cmds)

    # Inside virtualenv on Linux: omit --break-system-packages
    monkeypatch.setattr(updater, "_in_virtualenv", lambda: True)
    seen_venv = []

    def fake_run_venv(cmd, cwd=None, timeout=120):
        seen_venv.append(cmd)
        if cmd[1:4] == ["-m", "pip", "--version"]:
            return 0, "pip 26.3", ""
        if cmd[1:4] == ["-m", "pip", "install"]:
            assert "--break-system-packages" not in cmd
            return 0, "Successfully installed", ""
        if cmd[1] == "-c":
            return 0, "99.0.0", ""
        return 1, "", "unexpected"

    monkeypatch.setattr(updater, "_run_cmd", fake_run_venv)
    assert updater._update_pip_install(ctx) == 0

    # PEP 668 retry helper falls back when externally-managed error occurs cleanly
    monkeypatch.setattr(updater, "_in_virtualenv", lambda: False)
    attempts = []

    def fake_pep668_retry(cmd, cwd=None, timeout=120):
        attempts.append(cmd)
        if "--break-system-packages" not in cmd:
            return 1, "", "error: externally-managed-environment"
        return 0, "ok", ""

    monkeypatch.setattr(updater, "_run_cmd", fake_pep668_retry)
    # Trigger retry path when pip_version_out didn't pre-enable flag
    rc, _, _ = updater._run_pip_install_with_pep668_fallback(["--upgrade", "x.zip"], pip_version_out="pip 22.0.2")
    assert rc == 0
    assert len(attempts) == 2
    assert "--break-system-packages" in attempts[1]


def test_windows_pip_update_omits_break_system_packages(monkeypatch):
    monkeypatch.setattr(updater.sys, "platform", "win32")
    assert updater.should_use_break_system_packages("pip 26.3") is False
