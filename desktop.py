"""CyberShield AI desktop launcher.

Starts the FastAPI backend in a background thread, serves the compiled React
console from the same process, and opens it in a native window (WebView2).
If the native window backend is unavailable, the app falls back to the system
browser plus a small control window so it can still be started and closed
cleanly.

Source checkout::

    python desktop.py

Packaged build::

    CyberShieldAI.exe
"""

from __future__ import annotations

import argparse
import logging
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from logging.handlers import RotatingFileHandler
from pathlib import Path

HOST = "127.0.0.1"
APP_TITLE = "CyberShield AI — Security Operations"
DEFAULT_WIDTH = 1440
DEFAULT_HEIGHT = 940


def _app_dir() -> Path:
    """Return the writable application folder (next to the exe when frozen)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _resource_dir() -> Path:
    """Return the read-only bundled resource folder."""
    bundle = getattr(sys, "_MEIPASS", None)
    return Path(bundle) if bundle else _app_dir()


APP_DIR = _app_dir()
RESOURCE_DIR = _resource_dir()
LOG_DIR = APP_DIR / "data" / "logs"
LOG_FILE = LOG_DIR / "cybershield-app.log"


def _icon_path() -> Path | None:
    for candidate in (
        RESOURCE_DIR / "assets" / "cybershield.ico",
        APP_DIR / "assets" / "cybershield.ico",
    ):
        if candidate.is_file():
            return candidate
    return None


def _ensure_streams() -> None:
    """Windowed builds have no console; give logging usable streams."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def _configure_logging() -> logging.Logger:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("cybershield.desktop")
    logger.setLevel(logging.INFO)

    if not logger.handlers:
        handler = RotatingFileHandler(
            LOG_FILE, maxBytes=1_000_000, backupCount=3, encoding="utf-8"
        )
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
        )
        logger.addHandler(handler)

        # Route uvicorn, SQLAlchemy, and httpx logs to the same file.
        root = logging.getLogger()
        root.setLevel(logging.INFO)
        root.addHandler(handler)

    # The desktop logger already owns the handler above; without this every
    # message would be written twice through the root logger.
    logger.propagate = False

    return logger


def _port_available(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((HOST, port))
        except OSError:
            return False
    return True


def _start_server(preferred_port: int, logger: logging.Logger):
    """Start uvicorn on a background thread and return (server, port, thread)."""
    # Import the backend only after logging and stream handling are ready.
    backend = APP_DIR / "backend"
    if backend.is_dir() and str(backend) not in sys.path:
        sys.path.insert(0, str(backend))

    import uvicorn

    from app.main import app as fastapi_app

    port = preferred_port if _port_available(preferred_port) else 0
    config = uvicorn.Config(
        fastapi_app,
        host=HOST,
        port=port,
        log_level="info",
        log_config=None,  # keep our file logging instead of uvicorn's dictConfig
        access_log=False,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, name="cybershield-api", daemon=True)
    thread.start()

    deadline = time.monotonic() + 90
    while not getattr(server, "started", False):
        if not thread.is_alive():
            raise RuntimeError("The API server stopped during startup.")
        if time.monotonic() > deadline:
            raise RuntimeError("Timed out waiting for the API server to start.")
        time.sleep(0.1)

    bound_port = port
    try:
        bound_port = int(server.servers[0].sockets[0].getsockname()[1])
    except Exception:  # pragma: no cover - defensive, uvicorn internals
        logger.warning("Could not read the bound port; assuming %s", port)

    logger.info("API listening on http://%s:%s", HOST, bound_port)
    return server, bound_port, thread


def _wait_for_health(port: int, logger: logging.Logger, timeout: float = 60.0) -> None:
    url = f"http://{HOST}:{port}/health"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            # Read the body and ask for a non-keepalive connection so the
            # server does not log a connection reset when the probe closes.
            request = urllib.request.Request(url, headers={"Connection": "close"})
            with urllib.request.urlopen(request, timeout=1) as response:
                response.read()
                if response.status == 200:
                    logger.info("API health check passed")
                    return
        except (urllib.error.URLError, OSError):
            time.sleep(0.2)
    raise RuntimeError("The API did not become healthy in time.")


def _open_native_window(url: str, logger: logging.Logger) -> bool:
    """Open the app in a WebView2 window. Returns False when unavailable."""
    try:
        import webview
    except Exception:
        logger.exception("pywebview is unavailable; using the browser fallback")
        return False

    # Start maximized so the console always fits the current display work area.
    # A fixed 1440x940 window overflows smaller laptops and high-DPI screens.
    try:
        webview.create_window(
            APP_TITLE,
            url,
            width=DEFAULT_WIDTH,
            height=DEFAULT_HEIGHT,
            min_size=(900, 600),
            maximized=True,
            background_color="#f4efe6",
        )
        logger.info("native window opened")
        webview.start(debug=False)
        logger.info("native window closed")
        return True
    except Exception:
        logger.exception("native window failed; using the browser fallback")
        return False


def _run_browser_fallback(url: str, logger: logging.Logger) -> None:
    """Browser + control window used only when the native window fails."""
    import tkinter as tk
    import webbrowser

    root = tk.Tk()
    root.title("CyberShield AI")
    root.configure(bg="#f4efe6")
    root.geometry("480x230")
    root.resizable(False, False)

    icon = _icon_path()
    if icon is not None:
        try:
            root.iconbitmap(default=str(icon))
        except Exception:
            pass

    tk.Label(
        root,
        text="CyberShield AI",
        font=("Segoe UI Semibold", 17),
        bg="#f4efe6",
        fg="#241f1b",
    ).pack(pady=(24, 2))
    tk.Label(
        root,
        text="The console is running locally.",
        font=("Segoe UI", 10),
        bg="#f4efe6",
        fg="#6b6156",
    ).pack()
    tk.Label(
        root,
        text=url,
        font=("Consolas", 9),
        bg="#f4efe6",
        fg="#8c2f3d",
    ).pack(pady=(8, 16))

    row = tk.Frame(root, bg="#f4efe6")
    row.pack()

    def open_console() -> None:
        try:
            webbrowser.open(url, new=2)
        except Exception:
            logger.exception("could not open the system browser")

    tk.Button(row, text="Open console", width=16, command=open_console).pack(
        side="left", padx=6
    )
    tk.Button(row, text="Quit", width=10, command=root.destroy).pack(
        side="left", padx=6
    )
    tk.Label(
        root,
        text="Close this window to stop the app.",
        font=("Segoe UI", 8),
        bg="#f4efe6",
        fg="#8b8175",
    ).pack(pady=(16, 0))

    logger.info("using browser fallback at %s", url)
    open_console()
    root.mainloop()


def _show_error(logger: logging.Logger) -> None:
    message = (
        "CyberShield AI could not start.\n\n"
        f"Details were written to:\n{LOG_FILE}\n\n"
        "Close this dialog and check the log file for the cause."
    )
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("CyberShield AI", message)
        root.destroy()
    except Exception:
        logger.exception("could not display the startup error dialog")


def _shutdown(server, thread: threading.Thread | None, logger: logging.Logger) -> None:
    if server is None:
        return
    logger.info("shutting down")
    try:
        server.should_exit = True
    except Exception:
        pass
    if thread is not None:
        thread.join(timeout=10)
        if thread.is_alive():
            try:
                server.force_exit = True
            except Exception:
                pass
            thread.join(timeout=5)
    logger.info("stopped")


def main(argv: list[str] | None = None) -> int:
    _ensure_streams()
    logger = _configure_logging()

    parser = argparse.ArgumentParser(
        prog="CyberShieldAI",
        description="Run CyberShield AI as a local desktop application.",
    )
    parser.add_argument("--port", type=int, default=8000, help="Preferred API port.")
    parser.add_argument(
        "--browser",
        action="store_true",
        help="Use the system browser instead of the native window.",
    )
    parser.add_argument(
        "--no-window",
        action="store_true",
        help="Run the API only, without opening a window.",
    )
    args = parser.parse_args(argv)

    logger.info("starting CyberShield AI desktop app (python %s)", sys.version.split()[0])

    server = None
    thread = None
    try:
        server, port, thread = _start_server(args.port, logger)
        _wait_for_health(port, logger)

        url = f"http://{HOST}:{port}/"
        logger.info("console available at %s", url)

        if args.no_window:
            while thread.is_alive():
                time.sleep(0.5)
        elif args.browser or not _open_native_window(url, logger):
            _run_browser_fallback(url, logger)
    except KeyboardInterrupt:
        logger.info("interrupted")
    except Exception:
        logger.exception("fatal startup error")
        _show_error(logger)
        return 1
    finally:
        _shutdown(server, thread, logger)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
