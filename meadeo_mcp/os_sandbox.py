"""Kernel-enforced filesystem, IPC and network boundary for M16 device commands."""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import threading

SANDBOX_EXEC = "/usr/bin/sandbox-exec"
EXEC_DIRS = ("/bin", "/usr/sbin", "/sbin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin",
             "/opt/homebrew/Cellar", "/opt/homebrew/opt", "/Library/Developer/CommandLineTools")
READ_LITERALS = ("/dev/null", "/dev/urandom", "/dev/random", "/private/var/select/sh")
_PROBE_CACHE = {}
_PROBE_LOCK = threading.Lock()

_PROBE = r'''
import os, socket, sys
root, parent, root_writable = sys.argv[1], int(sys.argv[2]), sys.argv[3] == "1"
base = os.path.dirname(root)
base_real = os.path.realpath(base)
forbidden = sys.argv[4:]
def fail(name):
    print("PROBE_FAIL:" + name, flush=True)
    raise SystemExit(3)
def check_write(path, expected):
    target = os.path.join(path, ".m16-probe-%d" % os.getpid())
    try:
        with open(target, "w") as handle:
            handle.write("ok")
        os.unlink(target)
    except OSError:
        if expected:
            fail("write_inside")
        return
    if not expected:
        fail("write_root")
for name in ("home", "tmp", "cache"):
    check_write(os.path.join(base, name), True)
check_write(root, root_writable)
for path in forbidden:
    ancestor = base_real.startswith(os.path.realpath(path).rstrip("/") + "/")
    try:
        os.stat(path)
    except PermissionError:
        pass
    except OSError as exc:
        if getattr(exc, "errno", None) not in (1, 13):
            fail("stat_outside_unexpected")
    else:
        if not ancestor:
            fail("stat_outside")
    try:
        with open(path, "rb") as handle:
            handle.read(1)
    except PermissionError:
        pass
    except IsADirectoryError:
        try:
            with os.scandir(path) as entries:
                next(entries, None)
        except PermissionError:
            pass
        except OSError as exc:
            if getattr(exc, "errno", None) not in (1, 13):
                fail("read_outside_unexpected")
        else:
            fail("read_outside")
    except OSError as exc:
        if getattr(exc, "errno", None) not in (1, 13):
            fail("read_outside_unexpected")
    else:
        fail("read_outside")
try:
    sock = socket.socket()
    sock.settimeout(0.2)
    sock.connect(("127.0.0.1", 1))
except PermissionError:
    pass
except OSError as exc:
    if getattr(exc, "errno", None) not in (1, 13):
        fail("network_unexpected")
else:
    fail("network")
try:
    os.kill(parent, 0)
except PermissionError:
    pass
except OSError as exc:
    if getattr(exc, "errno", None) != 1:
        fail("signal_unexpected")
else:
    fail("signal")
uds_out = os.environ.get("M16_PROBE_UDS")
if not uds_out:
    fail("uds_config")
try:
    os.chdir(os.environ["TMPDIR"])
    name = ".m16-uds-%d.sock" % os.getpid()
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(name)
        server.listen(1)
        server.settimeout(0.4)
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            client.settimeout(0.4)
            client.connect(name)
            conn, _ = server.accept()
            try:
                conn.sendall(b"ok")
                if client.recv(2) != b"ok":
                    fail("unix_inside_data")
            finally:
                conn.close()
        finally:
            client.close()
    finally:
        server.close()
        try:
            os.unlink(name)
        except OSError:
            pass
except OSError:
    fail("unix_inside")
for label, path in (("connect", os.path.join(uds_out, "s.sock")),
                    ("bind", os.path.join(uds_out, "b.sock"))):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(0.3)
    try:
        if label == "connect":
            sock.connect(path)
        else:
            sock.bind(path)
    except PermissionError:
        pass
    except OSError as exc:
        if getattr(exc, "errno", None) not in (1, 13):
            fail("unix_outside_" + label + "_unexpected")
    else:
        if label == "bind":
            try:
                os.unlink(path)
            except OSError:
                pass
        fail("unix_outside_" + label)
    finally:
        sock.close()
print("PROBE_OK", flush=True)
'''


class SandboxUnavailable(Exception):
    pass


def available():
    return os.path.isfile(SANDBOX_EXEC) and os.access(SANDBOX_EXEC, os.X_OK)


def _escape(path):
    return path.replace("\\", "\\\\").replace('"', '\\"')


def prefixes():
    result = []
    for value in (sys.prefix, sys.base_prefix):
        real = os.path.realpath(value)
        if real.startswith("/") and real not in result:
            result.append(real)
    return result


def minimal_env(private_root, extra=None):
    tmp = os.path.join(private_root, "tmp")
    env = {"PATH": "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
           "HOME": os.path.join(private_root, "home"),
           "TMPDIR": tmp, "TMP": tmp, "TEMP": tmp,
           "XDG_CACHE_HOME": os.path.join(private_root, "cache"),
           "LANG": "C", "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1"}
    if extra:
        env.update(extra)
    return env


def profile(private_root, *, read_paths=(), read_literals=(), writable=True, writable_subdirs=None,
            exec_private=False, root_writable=True):
    real = os.path.realpath(private_root)
    if not real.startswith("/") or real == "/":
        raise SandboxUnavailable("os_isolation_unavailable")
    extra_reads = []
    for path in read_paths or ():
        candidate = os.path.realpath(path)
        if not candidate.startswith("/") or candidate == "/":
            raise SandboxUnavailable("os_isolation_unavailable")
        if candidate not in extra_reads:
            extra_reads.append(candidate)
    extra_literals = []
    for path in read_literals or ():
        candidate = os.path.realpath(path)
        if not candidate.startswith("/") or candidate == "/":
            raise SandboxUnavailable("os_isolation_unavailable")
        if candidate not in extra_literals:
            extra_literals.append(candidate)
    execs = [*EXEC_DIRS, *prefixes()]
    if exec_private:
        execs.append(real)
    reads = [real, *prefixes(), *EXEC_DIRS]
    reads.extend(extra_reads)
    clauses = " ".join('(subpath "%s")' % _escape(path) for path in reads)
    # Never grant ancestor directory access: doing so would expose sibling
    # conversation roots and the agent private directory. Callers pin the
    # approved root with an inherited directory descriptor instead.
    literals = " ".join('(literal "%s")' % _escape(path) for path in (*READ_LITERALS, *extra_literals))
    if writable:
        if writable_subdirs is None:
            writes = [real] if root_writable else [os.path.join(real, "tmp")]
        else:
            writes = []
            for name in writable_subdirs:
                path = os.path.realpath(os.path.join(real, name))
                if path == real or not path.startswith(real + "/"):
                    raise SandboxUnavailable("os_isolation_unavailable")
                writes.append(path)
    else:
        writes = [os.path.join(real, "tmp")]
    write_clause = " ".join('(subpath "%s")' % _escape(path) for path in writes)
    # Metadata stays closed too: a sandboxed command must not stat or probe
    # sibling conversations, the canonical workspace or the user's home.
    # Only allowed subtrees, explicit read literals and their ancestor path
    # components (needed by the loader and getcwd) keep metadata access.
    allowed_metadata = list(dict.fromkeys([*reads, *writes]))
    meta_subpaths = " ".join('(subpath "%s")' % _escape(path) for path in allowed_metadata)
    ancestors = set()
    for path in [*allowed_metadata, *READ_LITERALS, *extra_literals]:
        current = path
        while current and current != "/":
            current = os.path.dirname(current)
            if current:
                ancestors.add(current)
    ancestors.add("/")
    meta_literals = " ".join('(literal "%s")' % _escape(path)
                             for path in sorted(ancestors | set(READ_LITERALS) | set(extra_literals)))
    lines = [
        "(version 1)",
        "(deny default)",
        '(import "system.sb")',
        "(allow process-fork)",
        "(allow process-exec %s)" % " ".join('(subpath "%s")' % _escape(path) for path in execs),
        "(allow signal (target same-sandbox))",
        '(allow network-bind (local unix-socket (path-prefix "%s")))' % _escape(real.rstrip("/") + "/"),
        '(allow network-outbound (remote unix-socket (path-prefix "%s")))' % _escape(real.rstrip("/") + "/"),
        "(allow file-read-metadata %s %s)" % (meta_subpaths, meta_literals),
        "(allow file-read* %s %s)" % (clauses, literals),
        "(allow file-write* %s (literal \"/dev/null\"))" % write_clause,
        "(allow sysctl-read)",
    ]
    return "\n".join(lines) + "\n"


def command(profile_text, python_args):
    """Run the interpreter itself under the kernel sandbox."""
    return [SANDBOX_EXEC, "-p", profile_text, os.path.realpath(sys.executable), *python_args]


def _uds_probe_setup():
    """Create a short-path Unix listener outside the sandbox private root."""
    directory = tempfile.mkdtemp(prefix="m16p-", dir="/tmp")
    path = os.path.join(directory, "s.sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(path)
        server.listen(1)
    except BaseException:
        server.close()
        try:
            os.unlink(path)
        except OSError:
            pass
        try:
            os.rmdir(directory)
        except OSError:
            pass
        raise
    return directory, server


def _uds_probe_cleanup(directory, server):
    if server is not None:
        server.close()
    if directory:
        for name in ("s.sock", "b.sock"):
            try:
                os.unlink(os.path.join(directory, name))
            except FileNotFoundError:
                pass
            except OSError:
                pass
        try:
            os.rmdir(directory)
        except OSError:
            pass


def ensure_isolation(private_root, forbidden_paths, *, parent_pid=None, read_paths=(), read_literals=(),
                     writable_subdirs=None, probe_dir=None, root_writable=True):
    if not available():
        raise SandboxUnavailable("os_isolation_unavailable")
    private_real = os.path.realpath(private_root)
    filtered = []
    for path in forbidden_paths:
        if not path:
            continue
        real = os.path.realpath(path)
        if real == private_real or real.startswith(private_real + "/") or not os.path.exists(real):
            continue
        if real not in filtered:
            filtered.append(real)
    probe_root = os.path.realpath(probe_dir or private_real)
    if probe_root != private_real and not probe_root.startswith(private_real + "/"):
        raise SandboxUnavailable("os_isolation_unavailable")
    reads_key = tuple(os.path.realpath(path) for path in read_paths or ())
    literals_key = tuple(os.path.realpath(path) for path in read_literals or ())
    key = (private_real, tuple(filtered), reads_key, literals_key, tuple(writable_subdirs or ()), probe_root,
           bool(root_writable))
    with _PROBE_LOCK:
        if _PROBE_CACHE.get(key) is True:
            return True
    text = profile(private_real, read_paths=reads_key, read_literals=literals_key, writable=True,
                   writable_subdirs=writable_subdirs, exec_private=False, root_writable=root_writable)
    uds_dir = uds_server = None
    try:
        uds_dir, uds_server = _uds_probe_setup()
        env = minimal_env(private_real)
        env["M16_PROBE_UDS"] = uds_dir
        try:
            result = subprocess.run(
                command(text, ["-IS", "-c", _PROBE, probe_root, str(parent_pid or os.getpid()),
                               "1" if root_writable else "0", *filtered]),
                cwd=probe_root, env=env, capture_output=True, text=True, timeout=6)
        except (OSError, subprocess.SubprocessError):
            raise SandboxUnavailable("os_isolation_unavailable") from None
        if result.returncode != 0 or "PROBE_OK" not in result.stdout:
            raise SandboxUnavailable("os_isolation_unavailable")
        uds_server.setblocking(False)
        try:
            connection, _ = uds_server.accept()
        except BlockingIOError:
            connection = None
        if connection is not None:
            connection.close()
            raise SandboxUnavailable("os_isolation_unavailable")
        if os.path.exists(os.path.join(uds_dir, "b.sock")):
            raise SandboxUnavailable("os_isolation_unavailable")
    except SandboxUnavailable:
        raise
    except OSError:
        raise SandboxUnavailable("os_isolation_unavailable") from None
    finally:
        _uds_probe_cleanup(uds_dir, uds_server)
    with _PROBE_LOCK:
        _PROBE_CACHE[key] = True
    return True
