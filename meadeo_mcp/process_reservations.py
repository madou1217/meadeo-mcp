"""Agent-epoch reservation book. A handshake does not publish a control handle."""
import threading
import time

from .agent_protocol import audit
from .file_tools import FileError
from .process_protocol import MAX_SESSIONS


MAX_CONNECTION_SESSIONS = 64


class ReservationBook:
    def __init__(self):
        self.lock = threading.RLock()
        self.sessions = {}

    def observe(self, s, action):
        # Called at transitions, not in a poll loop. No paths, commands or data.
        audit('process.reservation', start_call_id=s.cid, action=action,
              delivery=s.delivery, handshake=s.adopted, spawned=s.p is not None,
              cleanupConfirmed=s.done.is_set() and s.gone, slots=len(self.sessions))

    def reserve(self, s):
        with self.lock:
            now = time.monotonic()
            for old in list(self.sessions.values()):
                if old.visible and old.finished and old.gone and now - old.finished > 120:
                    del self.sessions[old.sid]
                    self.observe(old, 'retention_expired')
            namespace = s.m16['namespace'] if s.m16 is not None else None
            in_namespace = sum(1 for old in self.sessions.values()
                               if (old.m16['namespace'] if old.m16 is not None else None) == namespace)
            if in_namespace >= MAX_SESSIONS or len(self.sessions) >= MAX_CONNECTION_SESSIONS:
                raise FileError('process_busy')
            self.sessions[s.sid] = s
            self.observe(s, 'reserved')

    def decide(self, s, deadline, ready):
        with self.lock:
            deliver = (ready and time.monotonic() <= deadline and s.adopted
                       and not s.stop.is_set() and self.sessions.get(s.sid) is s)
            s.delivery = 'delivered' if deliver else 'abandoned'
            if not deliver:
                s.stop.set()
            self.observe(s, 'decision')
            self.release_abandoned(s)
            return deliver

    def release_abandoned(self, s):
        with self.lock:
            if (s.delivery == 'abandoned' and s.done.is_set() and s.gone
                    and self.sessions.get(s.sid) is s):
                del self.sessions[s.sid]
                self.observe(s, 'released')
