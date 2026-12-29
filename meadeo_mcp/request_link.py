"""Explicit one-use CLI correlation. Never a source of authority or a logging sink."""
from contextlib import contextmanager
import os
import re
import socket

from .security import SafetyError


def require(condition):
    if not condition:
        raise SafetyError('Private request correlation unavailable')


def local(origin):
    require(isinstance(origin, str) and re.fullmatch(r'http://127\.0\.0\.1:[1-9][0-9]{0,4}', origin)
            and int(origin.rsplit(':', 1)[1]) <= 65535)


@contextmanager
def channel(fd, origin):
    local(origin)
    require(os.getuid() == os.geteuid() != 0 and type(fd) is int and fd > 2)
    try:
        os.set_inheritable(fd, False)
        with socket.socket(fileno=fd) as sock:
            require(sock.family == socket.AF_UNIX and sock.type == socket.SOCK_STREAM and
                    not sock.getsockname() and not sock.getpeername())
            sock.settimeout(3)
            yield sock
    except OSError:
        raise SafetyError('Private correlation channel closed') from None


def publish(sock, headers, *, login=False):
    values = headers.get_all('X-Request-Id')
    require(values and len(values) == 1 and re.fullmatch('[0-9a-f]{32}', values[0]))
    sock.sendall(values[0].encode('ascii'))
    sock.shutdown(socket.SHUT_WR)  # peer can prove exact length/EOF before releasing either login
    if login:
        # The original browser deadline has NOT started. An admin's full browser
        # interaction may finish while the client is held at anonymous discovery.
        sock.settimeout(72)
        require(sock.recv(2) == b'1' and sock.recv(1) == b'')
