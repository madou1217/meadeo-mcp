"""Isolated acceptance entry: exception metadata only; unchanged service behavior."""
from contextlib import contextmanager
from pathlib import Path
import json
import sqlite3
import os
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from meadeo_mcp.server.httpd import Service
from meadeo_mcp.security import SafetyError
from meadeo_mcp.redaction import redact_text
from meadeo_mcp.cli import main
original=Service.session
@contextmanager
def observed(self,*args,**kwargs):
    try:
        with original(self,*args,**kwargs) as result:yield result
    except (OSError,sqlite3.Error,SafetyError) as exc:
        print(json.dumps({'event':'m17.session_exception','exceptionType':type(exc).__name__,
            'code':getattr(exc,'sqlite_errorname',None),'errno':getattr(exc,'errno',None),
            'message':redact_text(str(exc))[:200]}),file=sys.stderr,flush=True)
        raise
Service.session=observed
# Explicit acceptance-only crash window: the real log has been fsynced, while
# its persisted cursor still points at the preceding real execution record.
from meadeo_mcp.server.observability import Observer
original_checkpoint=Observer._checkpoint
def interrupted_checkpoint(self,offset):
    try:
        os.stat('m17-crash-after-log',dir_fd=self.service.home.fd,follow_symlinks=False)
        try:
            with os.fdopen(self._open_log('cursor.json',os.O_RDONLY),'r') as stream:prior=json.load(stream)['emitted']
        except FileNotFoundError:prior=0
        if self.emitted>prior:
            os.unlink('m17-crash-after-log',dir_fd=self.service.home.fd)
            os.fsync(self.fd)
            print(json.dumps({'event':'m17.controlled_interrupt','action':'after_log_fsync_before_cursor','exit':87}),file=sys.stderr,flush=True)
            os._exit(87)
    except FileNotFoundError:pass
    return original_checkpoint(self,offset)
Observer._checkpoint=interrupted_checkpoint
raise SystemExit(main())
