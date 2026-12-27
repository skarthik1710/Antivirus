"""Native Desktop App launcher for SentinelAV (Windows WebView2 / Edge App-Mode).

Starts the embedded FastAPI backend on a free localhost port in a background thread
and opens SentinelAV inside a dedicated native desktop window—no CLI needed.
"""

from __future__ import annotations

import platform
import shutil
import socket
import subprocess
import threading
import time
import webbrowser
from typing import Any

import uvicorn

from sentinel_av.config import SentinelConfig
from sentinel_av.web.app import create_app


def find_free_port(host: str = "127.0.0.1", preferred: int = 8765) -> int:
    """Return `preferred` if available, otherwise an OS-assigned free local port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((host, preferred))
            return int(sock.getsockname()[1])
        except OSError:
            sock.bind((host, 0))
            return int(sock.getsockname()[1])


def _wait_for_server(host: str, port: int, timeout: float = 8.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.25)
            if sock.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.1)
    return False


def _launch_chromium_app_window(url: str) -> subprocess.Popen[Any] | None:
    """Fallback: open a dedicated frameless app window using Edge or Chrome if pywebview is absent."""
    candidates = [
        "msedge",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        "chrome",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        "google-chrome",
        "chromium",
    ]
    for exe in candidates:
        resolved = shutil.which(exe) or (exe if platform.system() == "Windows" and exe.endswith(".exe") else None)
        if not resolved:
            continue
        try:
            return subprocess.Popen(
                [resolved, f"--app={url}", "--window-size=1280,820"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            continue
    return None


def launch_desktop_app(
    host: str = "127.0.0.1",
    port: int | None = None,
    config: SentinelConfig | None = None,
) -> None:
    """Start SentinelAV's embedded server and open the native Desktop Application window."""
    chosen_port = port or find_free_port(host)
    url = f"http://{host}:{chosen_port}"
    app = create_app(config)

    server = uvicorn.Server(
        uvicorn.Config(app, host=host, port=chosen_port, log_level="warning")
    )
    server_thread = threading.Thread(target=server.run, daemon=True)
    server_thread.start()

    _wait_for_server(host, chosen_port)

    # 1. Preferred: Native desktop window via pywebview (uses Windows WebView2)
    try:
        import webview  # type: ignore

        webview.create_window(
            title="SentinelAV — Personal Security & PC Optimizer",
            url=url,
            width=1280,
            height=820,
            min_size=(960, 640),
            background_color="#0b1120",
        )
        webview.start()
        server.should_exit = True
        return
    except ImportError:
        pass

    # 2. Fallback: Frameless Edge/Chrome Desktop App window (built into Windows 10/11)
    proc = _launch_chromium_app_window(url)
    if proc is not None:
        try:
            proc.wait()
        except KeyboardInterrupt:
            pass
        finally:
            server.should_exit = True
        return

    # 3. Last resort: open in default browser and keep server alive until interrupted
    webbrowser.open(url)
    try:
        while server_thread.is_alive():
            time.sleep(0.5)
    except KeyboardInterrupt:
        server.should_exit = True


if __name__ == "__main__":
    launch_desktop_app()
