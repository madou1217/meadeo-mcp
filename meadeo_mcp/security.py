"""URL and private-state rules shared by the installer and MCP adapter."""
from __future__ import annotations
import json
import os
from pathlib import Path, PurePosixPath
import platform
import subprocess
import tempfile
from urllib.parse import urlsplit

class SafetyError(ValueError):
    pass

def origin(value: str) -> str:
    p = urlsplit(value)
    if p.username or p.password or p.query or p.fragment or p.path not in ("", "/"):
        raise SafetyError("Use an HTTPS origin without credentials, path, query or fragment")
    if not p.hostname or p.scheme not in ("https", "http"):
        raise SafetyError("HTTPS origin required")
    if p.scheme == "http" and p.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise SafetyError("HTTP is allowed only on loopback for local tests")
    try:
        p.port
    except ValueError as e:
        raise SafetyError("Invalid port") from e
    if any(c.isspace() for c in value):
        raise SafetyError("Whitespace in origin")
    return value.rstrip("/")

def private(path: Path, directory: bool = False) -> None:
    if path.is_symlink():
        raise SafetyError("Private state must not be a symlink")
    if os.name == "nt":
        user = subprocess.check_output(["whoami"], text=True).strip()
        grant = user + (":(OI)(CI)F" if directory else ":F")
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", grant],
                       check=True, stdout=subprocess.DEVNULL)
    else:
        path.chmod(0o700 if directory else 0o600)

def state_dir(value: str | Path | None = None) -> Path:
    if value:
        path = Path(value).expanduser().absolute()
    elif os.name == "nt":
        path = Path(os.environ.get("LOCALAPPDATA", str(Path.home()/"AppData/Local"))) / "MeadeoMCP"
    else:
        path = Path.home()/".local/share/meadeo-mcp"
    if path.is_symlink():
        raise SafetyError("State directory must not be a symlink")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    private(path, True)
    return path

def save_json(path: Path, data: dict) -> None:
    if path.is_symlink():
        raise SafetyError("Refusing to overwrite a symlink")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, name = tempfile.mkstemp(prefix=".meadeo-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
        private(Path(name))
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)

def load_json(path: Path) -> dict:
    if path.is_symlink():
        raise SafetyError("Refusing to read private state through a symlink")
    return json.loads(path.read_text(encoding="utf-8"))

def archive_path(name: str) -> Path:
    p = PurePosixPath(name.replace("\\", "/"))
    if p.is_absolute() or ".." in p.parts or any(":" in s for s in p.parts):
        raise SafetyError("Unsafe archive entry")
    if not p.parts:
        raise SafetyError("Empty archive entry")
    return Path(*p.parts)

def platform_key(system: str | None = None, machine: str | None = None) -> str:
    system = (system or platform.system()).lower()
    machine = (machine or platform.machine()).lower()
    arch = {"x86_64":"amd64", "amd64":"amd64", "aarch64":"arm64", "arm64":"arm64"}.get(machine)
    if system not in ("linux", "darwin", "windows") or not arch:
        raise SafetyError("No pinned build for this OS/CPU; use a supported remote host")
    return system + "-" + arch
