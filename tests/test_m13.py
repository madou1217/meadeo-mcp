import json
import sqlite3
import unittest
from types import SimpleNamespace

from meadeo_mcp import search_protocol as search
from meadeo_mcp.server import calls, drains, store, workspace_roots
from meadeo_mcp.server.channels import Peer
from meadeo_mcp.server.resources import DeviceError
from starlette.datastructures import Headers


class SearchContract(unittest.TestCase):
    def test_strict_search_arguments(self):
        args = dict(path=".", pattern="needle", searchType="content")
        self.assertTrue(search.valid_args("start_search", args))
        for key,value in (("regex",1), ("maxResults",True), ("timeout_ms",30001), ("pageSize",17),
                          ("maxFileSize",1048577), ("include",["../x"]), ("exclude",["x"]*17),
                          ("pattern","针"*171), ("path","/tmp"), ("path","sub//dir")):
            with self.subTest(key=key,value=value):
                self.assertFalse(search.valid_args("start_search", {**args,key:value}))
        for p in ("dir/.git/x","cache/x","Library/Containers/x","a/snapshots/b","file.IMG"):
            self.assertTrue(search.excluded(p.split("/")))

    def test_old_agent(self):
        peer = Peer(SimpleNamespace(headers=Headers({})), {})
        with self.assertRaisesRegex(DeviceError, "search_unsupported"):
            peer.require_files("read","start_search")
        with self.assertRaisesRegex(DeviceError, "file_tools_unsupported"):
            peer.require_files("read","read_file")


class Migration(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.execute("pragma foreign_keys=on")
        for sql in (*store.V1,*store.V2,*store.V3,store.V4[1],*store.V5,store.V6_DETAILS,
                    workspace_roots.TABLE,*drains.TABLES):
            self.db.execute(sql)
        self.db.execute("pragma user_version=8")
        self.db.execute("insert into instance values(1, '00000000-0000-4000-8000-000000000001','origin',zeroblob(32),'active')")
        self.db.execute("insert into devices values('dev','owner')")
        self.db.execute("insert into calls values('call','owner','dev',1)")
        self.db.execute("""insert into call_details(call_id,instance_id,issuer,tool,state,request_id,rpc_id,
            request_digest,result) select 'call',instance_id,'iss','get_device_info','succeeded','rid','rpc',
            'digest','{"old":true}' from instance""")
        self.db.execute("insert into events values('call',1,1,'queued','time')")
        self.db.execute("insert into call_event_details values('call',1,'{}')")

    def test_preserves_old_rows_and_constraints(self):
        before = dict(calls.record(self.db,"call"))
        with store.transaction(self.db,write=True):
            store.upgrade_search_calls(self.db)
        for _ in range(2):
            self.assertEqual(store.identity(self.db,"origin")["status"],"active")
        self.assertEqual(dict(calls.record(self.db,"call")),before)
        self.assertEqual(json.loads(before["result"]),{"old":True})
        self.assertEqual(self.db.execute("select count(*) from events").fetchone()[0],1)
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("update call_details set tool='start_search'")

    def test_ddl_failure_rolls_back(self):
        self.db.execute("create table search_routes(unexpected int)")
        with self.assertRaises(sqlite3.OperationalError), store.transaction(self.db,write=True):
            store.upgrade_search_calls(self.db)
        self.assertEqual(self.db.execute("pragma user_version").fetchone()[0],8)
        self.assertEqual(self.db.execute("select sql from sqlite_master where name='call_details'").fetchone()[0],store.V6_DETAILS)
        self.assertEqual(calls.record(self.db,"call")["state"],"succeeded")


class LifecycleFixture(unittest.TestCase):
    """Controlled clock/process fixtures. No device search is executed here."""
    def setUp(self):
        import threading
        import time
        from meadeo_mcp.search_sessions import Session, SearchManager
        self.m = SearchManager.__new__(SearchManager)
        self.m.cv = threading.Condition()
        self.m.closed = False
        self.m.rg = ("unused","fixture")
        self.m.key = bytes(32)
        self.task = dict(subject="subject",workspaceId="wid",workspaceRevision=1,arguments={})
        self.s = Session({},self.task,"fixture",time.monotonic()+1)
        self.m.sessions = {self.s.sid:self.s}

    def test_stop_race_and_signal_ownership(self):
        from unittest.mock import patch
        import time
        self.s.process = SimpleNamespace(pid=512,returncode=None)
        with patch("os.waitid",return_value=None), patch("os.getpgid",return_value=512), patch("os.killpg") as kill, self.m.cv:
            self.m.interrupt(self.s,"cancelled")
            self.m.interrupt(self.s,"cancelled")
            self.assertEqual(kill.call_count,1)
            self.s.finished = time.monotonic()
            self.s.state = "completed"
            self.m.interrupt(self.s,"cancelled")
            self.assertEqual(self.s.state,"completed")
            self.assertEqual(kill.call_count,1)

    def test_limits_and_purge(self):
        import time
        from meadeo_mcp.file_tools import FileError
        from meadeo_mcp.search_sessions import Session
        for i in range(7):
            s = Session({},self.task,str(i),time.monotonic()+1)
            s.finished = time.monotonic()
            self.m.sessions[s.sid] = s
        self.task.update(leaseExpiresAt=int(time.time()+60))
        with self.assertRaisesRegex(FileError,"search_busy"):
            self.m.start(self.task,{},"call")
        sessions = list(self.m.sessions.values())
        self.m.sessions = {s.sid:s for s in sessions[:2]}
        for s in self.m.sessions.values():
            s.finished = None
        with self.assertRaisesRegex(FileError,"search_busy"):
            self.m.start(self.task,{},"call")
        for s in self.m.sessions.values():
            s.finished = time.monotonic()
            s.rows.append({"path":"fixture"})
        self.assertTrue(self.m.forget("wid"))
        self.assertEqual(self.m.sessions,{})
        self.assertEqual(sessions[0].rows,[])

    def test_start_exposes_available_partial_page(self):
        self.s.rows = [dict(path="one",snippet="one",truncated=False)]
        first = self.m.page(self.s,0,2,start=True)
        self.assertEqual(first["results"],self.s.rows)
        self.assertFalse(first["completed"])
        self.assertEqual(first["nextCursor"],self.m.cursor(self.s,1))

    def test_stopping_page_replay_and_empty_poll(self):
        self.s.rows = [dict(path="one",snippet=str(i),truncated=False) for i in range(3)]
        self.s.stopping_at = 1
        self.s.state = "stopping"
        page = self.m.page(self.s,1,16)
        end = self.m.page(self.s,3,16)
        self.assertTrue(page["hasMore"] and end["hasMore"])
        self.assertFalse(end["completed"])
        self.assertEqual(end["nextCursor"],page["nextCursor"])
        self.s.finished = 2
        self.s.state = self.s.reason = "timed_out"
        again = self.m.page(self.s,1,16)
        self.assertEqual((again["results"],again["nextCursor"]),(page["results"],page["nextCursor"]))
        self.assertTrue(again["completed"])
        self.assertFalse(again["hasMore"])

    def test_unconfirmed_cleanup_pins_session_past_retention(self):
        from unittest.mock import patch
        from meadeo_mcp.file_tools import FileError
        self.s.stopping_at = 1
        self.s.state = "stopping"
        self.s.process = SimpleNamespace(pid=123,returncode=0)
        self.s.reason = "cancelled"
        self.task.update(tool="stop_search",arguments={"search_id":self.s.sid})
        with patch("time.monotonic",return_value=300), patch.object(self.m.cv,"wait_for",return_value=False):
            with self.assertRaisesRegex(FileError,"search_cleanup_unconfirmed"):
                self.m.execute(self.task)
            with patch.object(self.m.cv,"wait",side_effect=StopIteration), self.assertRaises(StopIteration):
                self.m.watch()
            self.m.release(self.s)
            self.assertIs(self.m.sessions[self.s.sid], self.s)
            self.assertFalse(self.m.forget("wid"))
            self.assertIsNone(self.s.finished)
            self.assertTrue(self.s.purge)
            self.assertIs(self.m.sessions[self.s.sid], self.s)

    def test_recovery_cannot_ack_live_search_fence(self):
        import os
        import tempfile
        from pathlib import Path
        from meadeo_mcp.agent_drain import search_fence
        from meadeo_mcp.security import SafetyError
        with tempfile.TemporaryDirectory(dir=Path("runtime")) as root:
            fd = os.open(root,os.O_RDONLY)
            try:
                with search_fence(fd):
                    with self.assertRaisesRegex(SafetyError,"cleanup unconfirmed"), search_fence(fd,verify=True):
                        pass
                with search_fence(fd,verify=True):
                    pass
            finally:
                os.close(fd)

    def test_terminal_frame_before_deadline_signal(self):
        import signal
        from meadeo_mcp.search_sessions import terminal_reason
        self.assertEqual(terminal_reason(True,"timed_out",-signal.SIGTERM,"timed_out",True),"timed_out")
        self.assertIsNone(terminal_reason(True,None,-signal.SIGTERM,"cancelled",True))
        self.assertEqual(terminal_reason(False,None,-signal.SIGTERM,"cancelled",True),"cancelled")
        self.assertEqual(terminal_reason(True,"cancelled",0,"cancelled",False),"search_cleanup_unconfirmed")


class WorkerBatches(unittest.TestCase):
    """Synthetic stdout exercises batch boundaries without running a device search."""
    def test_validation_and_byte_budget(self):
        import io
        from contextlib import nullcontext
        from unittest.mock import patch
        from meadeo_mcp.search_worker import Scan
        from meadeo_mcp.file_tools import FileError
        scan = Scan(dict(root="/fixture", deadline=1, rg="fixture",
                         arguments=dict(pattern="x",searchType="content")))
        lines = b"".join(str(i).encode()+b":"+("界"*4000).encode()+b"\n" for i in range(1,36))
        def run(limit, reject=None):
            scan.results = scan.retained = 0
            batches = []
            def publish(rows):
                if reject and len(batches)==1:
                    raise FileError(reject)
                batches.append(rows.copy())
                scan.results += len(rows)
            proc = SimpleNamespace(stdout=io.BytesIO(lines),wait=lambda:0)
            with patch.object(scan,"check"), patch.object(scan,"matcher",return_value=nullcontext(proc)), patch.object(search,"MAX_RETAINED",limit):
                try:
                    scan.matches(None,"one",False,publish)
                except FileError as exc:
                    return batches,str(exc)
            return batches,None
        batches,reason = run(search.MAX_RETAINED)
        self.assertIsNone(reason)
        self.assertEqual([len(b) for b in batches],[16,16,3])
        self.assertTrue(all(r["truncated"] and len(r["snippet"].encode())<=512 for b in batches for r in b))
        budget = sum(len(json.dumps(r).encode()) for r in batches[0]+batches[1][:1])
        partial,reason = run(budget)
        self.assertEqual(([len(b) for b in partial],reason),([16,1],"result_bytes_limit"))
        for error in ("directory_changed","timed_out"):
            with self.subTest(error=error):
                partial,reason = run(search.MAX_RETAINED,error)
                self.assertEqual((partial,reason),([batches[0]],error))
