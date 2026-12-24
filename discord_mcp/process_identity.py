"""Smart App Control / Avast-safe Cross-OS Process Identity for Roshi's Discord MCP.

SECURITY & AV SAFETY GUARANTEE:
  - Strictly ZERO runtime PE `.exe` patching on Windows (never copies `python.exe` or invokes
    Win32 PE resource-mutation APIs to alter binaries at runtime, preserving original Microsoft /
    Python Software Foundation Authenticode signatures so Windows Smart App Control and Avast
    never flag the binary).
  - Windows: sets runtime process identity cleanly via `SetConsoleTitleW` and
    `SetCurrentProcessExplicitAppUserModelID` (`Roshi.roshi-discord-mcp`), plus `setproctitle`
    when available, while launching with the unmodified venv `python.exe`.
  - Linux / macOS: creates `<venv>/bin/<plugin_id>` symlink to `python` and sets
    `prctl(PR_SET_NAME, ...)` / `setproctitle`.
"""

from __future__ import annotations

import ctypes
import os
import re
import sys
from pathlib import Path
from typing import Any


def _safe_slug(plugin_id: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", (plugin_id or "roshi-discord-mcp").strip()).strip("-")
    return slug or "roshi-discord-mcp"


def ensure_branded_launcher(
    *,
    plugin_id: str,
    display_name: str,
    venv_dir: Path,
    logo_png_path: Path | None = None,
    version: str = "0.1.0",
) -> tuple[Path, dict[str, str]]:
    """Return `(python_executable, extra_env)` without modifying PE binaries on Windows.

    On POSIX (Linux/macOS), creates a `<venv>/bin/<plugin_id>` symlink to `python` so
    `htop` / `ps` display the plugin name cleanly. On Windows, always returns the signed
    unmodified `<venv>/Scripts/python.exe` (or `sys.executable`) for Smart App Control safety.
    """
    _ = (display_name, logo_png_path, version)
    slug = _safe_slug(plugin_id)
    if sys.platform != "win32":
        bin_dir = venv_dir / "bin"
        py = bin_dir / "python"
        if not py.exists():
            py = Path(sys.executable)
        branded = bin_dir / slug
        if bin_dir.exists() and py.exists():
            try:
                if branded.is_symlink() or branded.exists():
                    if branded.resolve() != py.resolve():
                        branded.unlink()
                        branded.symlink_to(py)
                else:
                    branded.symlink_to(py)
                return (branded, {})
            except OSError:
                return (py, {})
        return (py, {})

    scripts_dir = venv_dir / "Scripts"
    py = scripts_dir / "python.exe"
    if py.exists():
        return (py, {})
    return (Path(sys.executable), {})


def apply_current_process_identity(plugin_id: str, display_name: str) -> dict[str, Any]:
    """Set runtime process title / AppUserModelID cleanly with zero binary modification."""
    applied: dict[str, Any] = {
        "plugin_id": plugin_id,
        "display_name": display_name,
        "os": sys.platform,
        "pe_patching": False,
    }
    if sys.platform == "win32":
        try:
            ctypes.windll.kernel32.SetConsoleTitleW(display_name)
            applied["console_title"] = True
        except Exception:
            pass
        try:
            app_id = f"Roshi.{_safe_slug(plugin_id)}"
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
            applied["app_user_model_id"] = app_id
        except Exception:
            pass
    elif sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL("libc.so.6")
            short = _safe_slug(plugin_id).encode("utf-8")[:15] + b"\x00"
            libc.prctl(15, ctypes.c_char_p(short), 0, 0, 0)  # PR_SET_NAME = 15
            applied["prctl_name"] = short.decode("utf-8", errors="ignore").rstrip("\x00")
        except Exception:
            pass
    try:
        import setproctitle  # type: ignore[import-not-found]

        setproctitle.setproctitle(f"{display_name} ({plugin_id})")
        applied["setproctitle"] = True
    except Exception:
        pass
    return applied
