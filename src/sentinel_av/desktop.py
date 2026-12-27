"""Native Desktop App launcher for SentinelAV (Windows WebView2 / Edge App-Mode).

Starts the embedded FastAPI backend on a free localhost port in a background thread
and opens SentinelAV inside a dedicated native desktop window—no CLI needed.
"""

from __future__ import annotations

import logging
import os
import platform
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

import uvicorn

from sentinel_av.config import SentinelConfig
from sentinel_av.web.app import create_app


def _setup_windowless_logging(config: SentinelConfig) -> Path:
    """Redirect stdout/stderr to a log file when launched via pythonw.exe / --windowed."""
    config.ensure_dirs()
    log_path = config.data_dir / "desktop.log"
    if sys.stdout is None or sys.stderr is None:
        log_handle = log_path.open("a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = log_handle  # type: ignore[assignment]
        if sys.stderr is None:
            sys.stderr = log_handle  # type: ignore[assignment]

    logging.basicConfig(
        filename=str(log_path),
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    return log_path


def find_free_port(host: str = "127.0.0.1", preferred: int = 8765) -> int:
    """Return `preferred` if available, otherwise an OS-assigned free local port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((host, preferred))
            return int(sock.getsockname()[1])
        except OSError:
            sock.bind((host, 0))
            return int(sock.getsockname()[1])


def _wait_for_server(host: str, port: int, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.25)
            if sock.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.1)
    return False


def _find_chromium_executable() -> str | None:
    """Locate Microsoft Edge or Google Chrome on Windows/Linux/macOS."""
    path_candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    if platform.system() == "Windows":
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            path_candidates.append(str(Path(local_app) / "Google" / "Chrome" / "Application" / "chrome.exe"))
        for p in path_candidates:
            if Path(p).is_file():
                return p

    for cmd in ("msedge", "chrome", "google-chrome", "chromium"):
        found = shutil.which(cmd)
        if found:
            return found
    return None


def _launch_chromium_app_window(url: str, profile_dir: Path) -> subprocess.Popen[Any] | None:
    """Open a dedicated frameless app window using Edge/Chrome with an isolated app profile.

    Using a dedicated `--user-data-dir` ensures the browser process stays alive
    until the user closes the SentinelAV window (instead of handing off to an
    existing browser process and exiting immediately).
    """
    exe = _find_chromium_executable()
    if not exe:
        return None
    profile_dir.mkdir(parents=True, exist_ok=True)
    try:
        return subprocess.Popen(
            [
                exe,
                f"--app={url}",
                f"--user-data-dir={profile_dir}",
                "--window-size=1280,820",
                "--no-first-run",
                "--no-default-browser-check",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        logging.warning("Failed to launch Chromium app window: %s", exc)
        return None


def launch_desktop_app(
    host: str = "127.0.0.1",
    port: int | None = None,
    config: SentinelConfig | None = None,
) -> None:
    """Start SentinelAV's embedded server and open the native Desktop Application window."""
    cfg = config or SentinelConfig()
    _setup_windowless_logging(cfg)

    chosen_port = port or find_free_port(host)
    url = f"http://{host}:{chosen_port}"
    app = create_app(cfg)

    # log_config=None prevents uvicorn from calling sys.stdout.isatty() under pythonw.exe
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host=host,
            port=chosen_port,
            log_config=None,
            access_log=False,
        )
    )
    server_thread = threading.Thread(target=server.run, daemon=True)
    server_thread.start()

    if not _wait_for_server(host, chosen_port):
        logging.error("Embedded SentinelAV server failed to start on %s", url)
        return

    logging.info("SentinelAV backend listening at %s", url)

    # 1. Preferred: Native desktop window via pywebview (Windows WebView2)
    try:
        import webview  # type: ignore

        webview.create_window(
            title="SentinelAV - Personal Security & PC Optimizer",
            url=url,
            width=1280,
            height=820,
            min_size=(960, 640),
            background_color="#0b1120",
        )
        webview.start()
        server.should_exit = True
        return
    except Exception as exc:
        logging.warning("pywebview unavailable or failed (%s); falling back to Edge/Chrome app mode.", exc)

    # 2. Fallback: Frameless Edge/Chrome Desktop App window (built into Windows 10/11)
    profile_dir = cfg.data_dir / "app_window_profile"
    proc = _launch_chromium_app_window(url, profile_dir)
    if proc is not None:
        try:
            proc.wait()
        except KeyboardInterrupt:
            pass
        finally:
            server.should_exit = True
        return

    # 3. Last resort: open in default browser and keep server alive
    webbrowser.open(url)
    try:
        while server_thread.is_alive():
            time.sleep(0.5)
    except KeyboardInterrupt:
        server.should_exit = True


if __name__ == "__main__":
    launch_desktop_app()
