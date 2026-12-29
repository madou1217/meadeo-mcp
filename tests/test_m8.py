"""Isolated fixtures for migration, state and wire boundaries."""
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
import uuid


@unittest.skipUnless(os.name == "posix", "POSIX service")
class Migration(unittest.TestCase):
    def test_v3_conflict_rolls_back_and_legacy_rows_survive(self):
        from meadeo_mcp.server.config import DEFAULT_ORIGIN
        from meadeo_mcp.server.state import open_home
        from meadeo_mcp.server.store import migrate, V1, V2, V3
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            cfg = root / "server.json"
            cfg.touch(mode=0o600)
            cfg.write_text('{"schemaVersion":1}')
            path = root / "server.sqlite3"
            path.touch(mode=0o600)
            with closing(sqlite3.connect(path)) as db, db:
                for sql in (*V1, *V2, *V3):
                    db.execute(sql)
                db.execute("INSERT INTO instance VALUES(1,?,?,zeroblob(32),'revoked')", (str(uuid.uuid4()), DEFAULT_ORIGIN))
                db.execute("INSERT INTO config VALUES('logLevel','warning')")
                instance = db.execute("SELECT instance_id FROM instance").fetchone()[0]
                db.execute("INSERT INTO pairings VALUES('grant',zeroblob(32),'issuer','manager','owner','Mac',?,?,0,'consumed')",
                           (instance, DEFAULT_ORIGIN))
                db.execute("INSERT INTO devices VALUES('dev','owner')")
                db.execute("INSERT INTO device_channels VALUES('dev','grant',zeroblob(32),0,3)")
                db.execute("""INSERT INTO workspaces VALUES('ws',?,'issuer','dev','owner','owner','manager',
                           '/root','/root','fixture','read','active',2,'registered','confirmed')""", (instance,))
                workspace = db.execute("SELECT * FROM workspaces").fetchall()
                db.execute("INSERT INTO calls VALUES('legacy','member',NULL,1)")
                db.execute("INSERT INTO events VALUES('legacy',1,1,'legacy','legacy')")
                db.execute("CREATE TABLE call_event_details(conflict INTEGER)")
                db.execute("PRAGMA user_version=3")
            with open_home(root, "server") as home, home.lock():
                with self.assertRaises(sqlite3.Error):
                    migrate(home)
                with closing(sqlite3.connect(path)) as db, db:
                    self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (3,))
                    self.assertFalse(db.execute("SELECT 1 FROM sqlite_schema WHERE name='call_details'").fetchall())
                    db.execute("DROP TABLE call_event_details")
                self.assertEqual([migrate(home)["migration"] for _ in range(2)], ["upgraded", "verified"])
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT * FROM workspaces").fetchall(), workspace)
                self.assertEqual(db.execute("SELECT * FROM calls").fetchall(), [("legacy", "member", None, 1)])
                self.assertEqual(db.execute("SELECT * FROM events").fetchall(), [("legacy", 1, 1, "legacy", "legacy")])
                self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
                self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))


@unittest.skipUnless(os.name == "posix", "POSIX service")
class Ledger(unittest.TestCase):
    def setUp(self):
        from types import SimpleNamespace
        from meadeo_mcp.server.store import V1, V2, V3, V4, V5, V6_DETAILS
        from meadeo_mcp.server.drains import TABLES
        from meadeo_mcp.server.workspace_roots import TABLE
        from meadeo_mcp.server.oauth import Principal
        from meadeo_mcp.server.resources import ResourceRef, Scope
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        for statement in (*V1, *V2, *V3, V6_DETAILS, V4[1], *V5, TABLE, *TABLES):
            self.db.execute(statement)
        self.service = SimpleNamespace(instance="instance", settings=SimpleNamespace(
            issuer="issuer", origin="origin", resource="mcp", admin_audience="admin"))
        self.actor = Principal("issuer", "owner", "mcp", frozenset({"devices:read", "calls:read"}), 9999999999)
        device = str(uuid.uuid4())
        self.db.execute("INSERT INTO instance VALUES(1,'instance','origin',zeroblob(32),'revoked')")
        self.db.execute("INSERT INTO pairings VALUES('grant',zeroblob(32),'issuer','manager','owner','Mac','instance','origin',0,'consumed')")
        self.db.execute("INSERT INTO devices VALUES(?,'owner')", (device,))
        self.db.execute("INSERT INTO device_channels VALUES(?,'grant',zeroblob(32),0,1)", (device,))
        self.arguments = {"deviceId": device, "async": True}
        self.ref = ResourceRef.bind(self.service, self.actor, Scope.DEVICE, self.arguments)

    def accept(self):
        from meadeo_mcp.server.calls import accept
        return accept(self.db, self.service, self.ref, self.actor, "req", 7, self.arguments)

    def test_call_and_first_event_atomic(self):
        from meadeo_mcp.server.store import transaction
        from meadeo_mcp.server.calls import transition
        from meadeo_mcp.security import SafetyError
        self.db.execute("CREATE TRIGGER interrupt_event BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(sqlite3.IntegrityError), transaction(self.db, True):
            self.accept()
        for table in ("calls", "call_details", "events", "call_event_details"):
            self.assertEqual(self.db.execute("SELECT count(*) FROM " + table).fetchone()[0], 0)
        self.db.execute("DROP TRIGGER interrupt_event")
        with transaction(self.db, True):
            row = self.accept()
        self.assertEqual(uuid.UUID(row["call_id"]).version, 4)
        self.assertIsNone(row["workspace_id"])
        with self.assertRaises(SafetyError), transaction(self.db, True):
            transition(self.db, row["call_id"], "succeeded")
        self.assertEqual(self.db.execute("SELECT revision FROM calls").fetchone()[0], 1)
        self.assertEqual(self.db.execute("SELECT seq,revision,type FROM events").fetchall()[0][:], (1, 1, "queued"))
        self.assertEqual(self.db.execute("SELECT count(*) FROM events").fetchone()[0], 1)

    def test_event_cursor_and_reader_boundaries(self):
        from dataclasses import replace
        from meadeo_mcp.server.calls import read, event_page, transition
        from meadeo_mcp.server.oauth import Refusal
        from meadeo_mcp.server.resources import DeviceError
        from meadeo_mcp.server.store import transaction
        admin = replace(self.actor, subject="manager", audience="admin", scopes={"admin:manage", "calls:read"})
        with transaction(self.db, True):
            cid = self.accept()["call_id"]
            transition(self.db, cid, "failed", error="device_offline")
            from meadeo_mcp.server.calls import accept
            other_call = accept(self.db, self.service, self.ref, self.actor, "second-request", 9, self.arguments)
        for actor, management, error in ((replace(self.actor, subject="other"), False, Refusal),
                                           (replace(admin, subject="other-manager"), True, Refusal),
                                           (replace(self.actor, scopes={"devices:read"}), False, Refusal),
                                           (self.actor, True, DeviceError), (admin, False, DeviceError)):
            with self.subTest(management=management), self.assertRaises(error):
                read(self.db, self.service, actor, cid, admin=management)
        self.assertEqual(read(self.db, self.service, replace(self.actor, subject="other"))["calls"], [])
        def page(after):
            return event_page(self.db, self.service, admin, cid, after, 1)
        self.assertTrue(page(0)["truncated"])
        self.assertEqual(page(1), page(1))
        self.assertEqual([e["seq"] for e in page(1)["events"]], [2])
        self.assertEqual(page(2)["events"], [])
        second = event_page(self.db, self.service, admin, other_call["call_id"], 0, 10)
        self.assertEqual([(e["seq"], e["revision"], e["call_id"]) for e in second["events"]],
                         [(1, 1, other_call["call_id"])])
        self.db.execute("DELETE FROM call_event_details WHERE call_id=? AND seq=2", (cid,))
        from meadeo_mcp.security import SafetyError
        with self.assertRaisesRegex(SafetyError, "Incomplete call event history"):
            page(1)
        self.db.execute("DELETE FROM call_event_details WHERE seq=1")
        self.db.execute("DELETE FROM events WHERE seq=1")
        with self.assertRaises(Refusal) as expired:
            page(0)
        self.assertEqual((expired.exception.status, expired.exception.details["earliestSeq"]), (410, 2))
        self.db.execute("UPDATE device_channels SET revoked=1")
        with self.assertRaises(Refusal):
            page(1)

    def test_competing_writers_observe_one_transition(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        from meadeo_mcp.server.calls import transition
        from meadeo_mcp.server.store import transaction
        from meadeo_mcp.security import SafetyError
        with transaction(self.db, True):
            cid = self.accept()["call_id"]
        gate = Barrier(4)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture.sqlite3"
            with closing(sqlite3.connect(path)) as dest:
                self.db.backup(dest)

            def compete(_):
                with closing(sqlite3.connect(path, isolation_level=None)) as db:
                    db.row_factory = sqlite3.Row
                    gate.wait(5)
                    try:
                        with transaction(db, True):
                            transition(db, cid, "failed", error="device_offline")
                    except SafetyError as exc:
                        self.assertEqual(str(exc), "Invalid call transition")
                        return False
                return True

            with ThreadPoolExecutor(4) as pool:
                self.assertEqual(sum(pool.map(compete, range(4))), 1)
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT seq,revision,type FROM events ORDER BY seq").fetchall(),
                                 [(1, 1, "queued"), (2, 1, "failed")])

    def test_wait_deadline_and_observer_cancellation_leave_job_alive(self):
        import asyncio
        from contextlib import contextmanager
        from types import SimpleNamespace
        from unittest.mock import AsyncMock
        from meadeo_mcp.server import calls
        from meadeo_mcp.server.channels import Channels
        from meadeo_mcp.server.store import transaction

        @contextmanager
        def session(write=False):
            with transaction(self.db, write):
                yield self.db, None

        async def run():
            self.service.session = session
            channels = Channels(self.service)
            grant = SimpleNamespace(actor=self.actor, recheck=AsyncMock())
            for disconnect in (False, True):
                started, release = asyncio.Event(), asyncio.Event()

                async def delayed(*args):
                    started.set()
                    await release.wait()

                channels.run_call = delayed
                request = asyncio.create_task(channels.submit(grant, self.ref, str(disconnect), 7,
                                                              {"deviceId": self.ref.device}))
                await started.wait()
                job, = channels.jobs
                if disconnect:
                    request.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await request
                else:
                    observation = await asyncio.wait_for(request, 2)
                    self.assertEqual(observation["state"], "queued")
                    self.assertEqual(calls.record(self.db, observation["call_id"])["revision"], 1)
                self.assertFalse(job.done())
                release.set()
                await job
        asyncio.run(run())

    def test_async_dispatch_rechecks_event_time_on_a_replacement_channel(self):
        import asyncio
        from contextlib import contextmanager
        import time
        from types import SimpleNamespace
        from unittest.mock import AsyncMock
        from starlette.datastructures import Headers
        from meadeo_mcp.agent_protocol import EVENT_TIME_HEADER
        from meadeo_mcp.server.channels import Channels, Peer
        from meadeo_mcp.server.calls import record
        from meadeo_mcp.server.store import transaction

        @contextmanager
        def session(write=False):
            with transaction(self.db, write):
                yield self.db, None

        async def replace_before_dispatch():
            self.service.session = session
            channels = Channels(self.service)
            device = self.ref.device
            grant = SimpleNamespace(actor=self.actor, recheck=AsyncMock())
            def install(epoch, headers):
                socket = SimpleNamespace(headers=headers, send_json=AsyncMock())
                peer = Peer(socket, {"deviceId": device, "epoch": epoch})
                peer.last = time.monotonic()
                channels.peers[device] = peer
                return socket
            first = install(1, Headers({EVENT_TIME_HEADER: "1"}))
            accepted = await channels.submit(grant, self.ref, "fixture", 1, self.arguments)
            self.db.execute("UPDATE device_channels SET epoch=2 WHERE device_id=?", (device,))
            second = install(2, Headers())
            job, = channels.jobs
            await job
            row = record(self.db, accepted["call_id"])
            self.assertEqual((row["state"], row["error"]), ("failed", "agent_event_time_unsupported"))
            self.assertEqual([r[0] for r in self.db.execute("SELECT type FROM events ORDER BY seq")], ["queued", "failed"])
            first.send_json.assert_not_awaited()
            second.send_json.assert_not_awaited()
        asyncio.run(replace_before_dispatch())

    def test_restart_only_marks_unconfirmed_once_and_rejects_stale_receipt(self):
        from meadeo_mcp.server.calls import accept, recover_unconfirmed, record, transition
        from meadeo_mcp.server.store import transaction
        from meadeo_mcp.security import SafetyError

        binding = {"deviceId": self.ref.device, "epoch": 1}
        ids = {}
        with transaction(self.db, True):
            for state in ("queued", "dispatching", "dispatched", "failed"):
                cid = accept(self.db, self.service, self.ref, self.actor, state, 1, self.arguments)["call_id"]
                ids[state] = {"call_id": cid, "requestId": state, "revision": 1, "messageId": uuid.uuid4().hex}
                if state in ("dispatching", "dispatched"):
                    transition(self.db, cid, "dispatching", binding=binding, ids=ids[state])
                if state == "dispatched":
                    transition(self.db, cid, state, binding=binding, ids=ids[state])
                if state == "failed":
                    transition(self.db, cid, state, error="device_offline")
        sent = ids["dispatched"]
        for stale_binding, stale_ids in (({**binding, "epoch": 2}, sent), (binding, {**sent, "revision": 2}),
                                         (binding, {**sent, "messageId": uuid.uuid4().hex})):
            with self.assertRaises(SafetyError), transaction(self.db, True):
                transition(self.db, sent["call_id"], "acknowledged", ids=stale_ids, binding=stale_binding)
        for _ in range(2):
            with transaction(self.db, True):
                recover_unconfirmed(self.db)
            self.assertEqual(self.db.execute("SELECT count(*) FROM events WHERE type='reconciling'").fetchone()[0], 2)
            for original, correlation in ids.items():
                row = record(self.db, correlation["call_id"])
                expected = "failed" if original in ("queued", "failed") else "reconciling"
                self.assertEqual((row["state"], row["revision"], row["result"]), (expected, 1, None))
                if original == "queued":
                    self.assertEqual(row["error"], "restart_before_first_dispatch")
                    self.assertEqual([tuple(e) for e in self.db.execute(
                        "SELECT seq,revision,type FROM events WHERE call_id=? ORDER BY seq", (row["call_id"],))],
                        [(1, 1, "queued"), (2, 1, "failed")])
        with self.assertRaises(SafetyError), transaction(self.db, True):
            transition(self.db, sent["call_id"], "acknowledged", ids=sent, binding=binding)

    def test_restart_rejects_inconsistent_queued_binding_or_history(self):
        from meadeo_mcp.security import SafetyError
        from meadeo_mcp.server.calls import recover_unconfirmed
        from meadeo_mcp.server.store import transaction
        with transaction(self.db, True):
            cid = self.accept()["call_id"]
        for damage in ("UPDATE call_details SET wire_revision=1 WHERE call_id=?",
                       "DELETE FROM call_event_details WHERE call_id=?",
                       "UPDATE events SET type='dispatching' WHERE call_id=?"):
            with self.subTest(damage=damage), self.assertRaises(SafetyError), transaction(self.db, True):
                self.db.execute(damage, (cid,))
                recover_unconfirmed(self.db)
            self.assertEqual(self.db.execute("SELECT state FROM call_details").fetchone()[0], "queued")


@unittest.skipUnless(os.name == "posix", "Local issuer policy")
class PolicyUpgrade(unittest.TestCase):
    def test_only_bound_resource_rules_change(self):
        import copy
        import importlib.util
        from types import SimpleNamespace
        from unittest.mock import patch
        import sys
        from meadeo_mcp.security import SafetyError

        directory = Path(__file__).resolve().parents[1] / "deploy" / "m3-issuer"
        spec = importlib.util.spec_from_file_location("issuer_provision", directory / "provision.py")
        module = importlib.util.module_from_spec(spec)
        with patch.object(sys, "path", [str(directory), *sys.path]):
            spec.loader.exec_module(module)
        settings = SimpleNamespace(issuer="issuer", resource="mcp", admin_audience="api")
        policy = {"issuer": "issuer", "validator": {"id": "v", "secret": "fixture"},
                  "accounts": [module.account("fixture", "fixture", ["meadeo-rpc"])],
                  "clients": [{"id": "meadeo-rpc", "resources": [{"uri": "mcp", "scopes": ["devices:read"], "ttl": 42},
                                                                  {"uri": "other", "scopes": ["files:read"]}]},
                              {"id": "meadeo-ctl", "resources": [{"uri": "api", "scopes": ["admin:manage"]}]},
                              {"id": "separate", "resources": [{"uri": "mcp", "scopes": ["devices:read"]}]}]}
        expected = copy.deepcopy(policy)
        for client in expected["clients"][:2]:
            client["resources"][0]["scopes"].append("calls:read")
        for defect in ("duplicate client", "wrong audience", "missing base scope", "duplicate rule", "bad account"):
            bad = copy.deepcopy(policy)
            target = bad["clients"][1]["resources"][0]
            if defect == "duplicate client":
                bad["clients"].append(bad["clients"][0])
            elif defect == "wrong audience":
                target["uri"] = "other"
            elif defect == "missing base scope":
                target["scopes"] = []
            elif defect == "duplicate rule":
                bad["clients"][1]["resources"].append(target.copy())
            else:
                bad["accounts"][0]["clients"].append("unknown-client")
            before = copy.deepcopy(bad)
            with self.subTest(defect=defect), self.assertRaises(SafetyError):
                module.upgrade_policy(bad, settings)
            self.assertEqual(before, bad)
        self.assertEqual(len(module.upgrade_policy(policy, settings)), 2)
        self.assertEqual(policy, expected)
        self.assertEqual(module.upgrade_policy(policy, settings), [])
        self.assertEqual(policy, expected)
