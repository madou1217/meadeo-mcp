"""Isolated ACL, registration state-machine and migration fixtures."""
from contextlib import closing, contextmanager
import asyncio
from dataclasses import replace
import os
from pathlib import Path
import sqlite3
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock
import uuid


@unittest.skipUnless(os.name == "posix", "Server uses POSIX role storage")
class WorkspaceFixtures(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        from meadeo_mcp.server.oauth import Principal
        from meadeo_mcp.server.store import V1, V2, V3, V6_DETAILS, transaction
        from meadeo_mcp.server.drains import TABLES
        from meadeo_mcp.server.workspace_roots import TABLE
        from meadeo_mcp.server.workspaces import register

        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        for ddl in (*V1,*V2,*V3,V6_DETAILS,TABLE,*TABLES):
            self.db.execute(ddl)

        @contextmanager
        def session(write=False):
            with transaction(self.db, write):
                yield self.db, None

        settings = SimpleNamespace(origin="http://127.0.0.1:8901", issuer="fixture-issuer", resource="mcp",
                                   admin_audience="admin")
        self.service = SimpleNamespace(instance=str(uuid.uuid4()), settings=settings, session=session,
                                       channels=SimpleNamespace(forget_workspace=AsyncMock()))
        self.db.execute("INSERT INTO instance VALUES(1,?,?,zeroblob(32),'revoked')", (self.service.instance,settings.origin))
        expiry = int(time.time()) + 60
        self.user = Principal(settings.issuer, "fixture-owner", "mcp", frozenset({"devices:read","files:read","files:write","process:exec"}), expiry)
        self.admin = Principal(settings.issuer, "fixture-manager", "admin", frozenset({"admin:manage"}), expiry)
        self.grant = SimpleNamespace(actor=self.admin)
        self.devices = []
        for _ in range(2):
            dev, grant = str(uuid.uuid4()), str(uuid.uuid4())
            self.db.execute("""INSERT INTO pairings VALUES(?,randomblob(32),?,?,?,'fixture',?,?,0,'consumed')""",
                            (grant,settings.issuer,self.admin.subject,self.user.subject,self.service.instance,settings.origin))
            self.db.execute("INSERT INTO devices VALUES(?,?)",(dev,self.user.subject))
            self.db.execute("INSERT INTO device_channels VALUES(?,?,randomblob(32),0,1)",(dev,grant))
            self.devices.append(dev)
        self.row = register(self.db,self.service,self.admin,self.devices[0],"/fixture","duplicate",["read"],"registration")
        self.wid = self.row["workspace_id"]

    def ref(self, perm="read"):
        from meadeo_mcp.server.resources import ResourceRef, Scope
        return ResourceRef.bind(self.service,self.user,Scope.WORKSPACE,
                                {"deviceId":self.devices[0],"workspaceId":self.wid},perm)

    def activate(self):
        from meadeo_mcp.server.workspaces import transition
        return transition(self.db, self.row, "active", "fixture-confirmation", root="/fixture")

    async def test_dispatch_and_result_recheck_saved_resource(self):
        from meadeo_mcp.server.resources import DeviceError
        from meadeo_mcp.server.workspaces import management
        ref = self.ref()
        with self.assertRaisesRegex(DeviceError,"workspace_forbidden"):
            ref.authorize(self.db,self.service,self.user)
        self.activate()
        self.assertEqual(ref.authorize(self.db,self.service,self.user)["device_id"], self.devices[0])
        for wrong in (replace(ref, device=self.devices[1]), replace(ref, workspace=None),
                      replace(ref, workspace="duplicate"), replace(ref,permission="write"),replace(ref,permission="exec"),
                      replace(ref,instance="another"),replace(ref,device=None)):
            with self.subTest(wrong=wrong), self.assertRaises(DeviceError):
                wrong.authorize(self.db,self.service,self.user)
        for reader in (replace(self.user,subject="other"), replace(self.user,audience="admin"),
                       replace(self.user,issuer="other"), replace(self.user,scopes=frozenset({"devices:read"}))):
            with self.subTest(reader=reader), self.assertRaises(DeviceError):
                ref.authorize(self.db,self.service,reader)
        await management(self.service,self.grant,"DELETE",self.wid,None,{},"revoke")
        with self.assertRaisesRegex(DeviceError,"workspace_forbidden"):
            ref.authorize(self.db,self.service,self.user)

    async def test_late_registration_reply_after_revoke(self):
        from meadeo_mcp.server.workspaces import RegistrationRefused, confirm, management, workspace

        async def late(actor, row, rid):
            await management(self.service,actor,"DELETE",self.wid,None,{},"revoke")
            return {"confirmation":{"canonicalRoot":"/fixture"}}
        self.service.channels.confirm = late
        with self.assertRaises(RegistrationRefused) as error:
            await confirm(self.service,self.grant,self.row,"original")
        self.assertEqual(error.exception.message,"registration_superseded")
        self.assertEqual(workspace(self.db,self.wid)["status"],"revoked")
        self.assertIsNone(workspace(self.db,self.wid)["canonical_root"])

    async def test_reconfirmation_cannot_rebind_root(self):
        from meadeo_mcp.server.resources import DeviceError
        from meadeo_mcp.server.workspaces import RegistrationRefused, management, workspace
        self.activate()
        async def moved(actor,row,rid):
            with self.assertRaisesRegex(DeviceError,"workspace_forbidden"):
                self.ref().authorize(self.db,self.service,self.user)
            return {"epoch":1, "confirmation":{"canonicalRoot":"/different"}}
        self.service.channels.confirm = moved
        with self.assertRaises(RegistrationRefused) as error:
            await management(self.service,self.grant,"PATCH",self.wid,None,{"permissions":["exec"]},"correction")
        self.assertEqual(error.exception.message,"canonical_root_changed")
        row = workspace(self.db,self.wid)
        self.assertEqual((row["status"],row["canonical_root"]),("rejected","/fixture"))
        with self.assertRaisesRegex(DeviceError,"workspace_forbidden"):
            self.ref("exec").authorize(self.db,self.service,self.user)

    def test_restart_and_revoked_device(self):
        from meadeo_mcp.server.workspaces import reject_unfinished, workspace
        from meadeo_mcp.server.resources import DeviceError
        self.activate()
        self.db.execute("UPDATE device_channels SET revoked=1")
        with self.assertRaisesRegex(DeviceError,"device_not_found"):
            self.ref().authorize(self.db,self.service,self.user)
        self.db.execute("UPDATE workspaces SET status='pending'")
        reject_unfinished(self.db)
        self.assertEqual(workspace(self.db,self.wid)["status"],"rejected")
        self.assertEqual(self.db.execute("SELECT reason FROM workspace_events ORDER BY seq DESC").fetchone()[0],
                         "server_restarted")

    async def test_paging_and_management_visibility(self):
        from meadeo_mcp.server.oauth import Refusal
        from meadeo_mcp.server.workspaces import management, register
        ids = {self.wid}
        for _ in range(34):
            row = register(self.db,self.service,self.admin,self.devices[0],"/fixture","duplicate",["read"],"fixture")
            ids.add(row["workspace_id"])
        args = self.service,self.grant,"GET",None,self.devices[0],{},"list"
        first = await management(*args)
        second = await management(*args,after=first["nextCursor"])
        self.assertNotIn("nextCursor",second)
        records = first["workspaces"] + second["workspaces"]
        self.assertEqual([r["workspaceId"] for r in records], sorted(ids))
        with self.assertRaises(Refusal) as error:
            await management(self.service,SimpleNamespace(actor=replace(self.admin,subject="second-admin")),"GET",self.wid,None,{},"lookup")
        self.assertEqual(error.exception.status,404)

    def test_confirmation_frame_bound_to_request(self):
        from meadeo_mcp.agent_protocol import valid_confirmation
        from meadeo_mcp.server.workspaces import registration
        request = registration(self.row)
        reply = {"registration":request,"canonicalRoot":"/canonical"}
        self.assertTrue(valid_confirmation(reply,request))
        for field,value in (("owner","other"),("subject","other"),("workspaceId",str(uuid.uuid4())),
                            ("permissions",["exec"]),("requestedPath","/other")):
            with self.subTest(field=field):
                self.assertFalse(valid_confirmation({**reply,"registration":{**request,field:value}},request))
        for root in ("relative","/../x","//double","/x/"):
            self.assertFalse(valid_confirmation({**reply,"canonicalRoot":root},request))

    async def test_send_after_write_lock_wait_rechecks_authorization_and_epoch(self):
        from starlette.datastructures import Headers
        from meadeo_mcp.server.channels import Channels, Peer
        from meadeo_mcp.server.oauth import Refusal, RequestGrant
        from meadeo_mcp.server.resources import DeviceError, ResourceRef, Scope

        device = self.devices[0]
        channels = Channels(self.service)
        socket = SimpleNamespace(headers=Headers(), send_json=AsyncMock())
        peer = Peer(socket, {"deviceId": device, "epoch": 1})
        peer.last = time.monotonic()
        channels.peers[device] = peer
        ref = ResourceRef.bind(self.service, self.user, Scope.DEVICE, {"deviceId": device})
        for change in ("revoked", "changed subject", "epoch", "changed owner"):
            with self.subTest(change=change):
                self.db.execute("UPDATE device_channels SET epoch=1 WHERE device_id=?", (device,))
                self.db.execute("UPDATE devices SET owner=? WHERE device_id=?", (self.user.subject, device))
                state = []

                def validate(_headers, admin):
                    self.assertFalse(admin)
                    if state == ["revoked"]:
                        raise Refusal(401, "Invalid access token")
                    if state == ["changed subject"]:
                        return replace(self.user, subject="other")
                    return self.user

                grant = RequestGrant(self.user, SimpleNamespace(check=validate), Headers())
                async with peer.write:
                    task = asyncio.create_task(channels.device_info(grant, ref, "fixture"))
                    await asyncio.sleep(0)
                    self.assertEqual(len(peer.pending), 1)
                    state.append(change)
                    if change == "epoch":
                        self.db.execute("UPDATE device_channels SET epoch=2 WHERE device_id=?", (device,))
                    if change == "changed owner":
                        self.db.execute("UPDATE devices SET owner='other' WHERE device_id=?", (device,))
                with self.assertRaises((DeviceError, Refusal)):
                    await task
                self.assertFalse(peer.pending)
                socket.send_json.assert_not_awaited()


@unittest.skipUnless(os.name == "posix", "Server uses POSIX role storage")
class UpgradeFixture(unittest.TestCase):
    def test_v2_migration_preserves_pairing_and_is_atomic(self):
        from meadeo_mcp.server.config import DEFAULT_ORIGIN
        from meadeo_mcp.server.state import open_home
        from meadeo_mcp.server.store import V1, V2, migrate
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            config = root/"server.json"
            config.touch(mode=0o600)
            config.write_text('{"schemaVersion":1}')
            path = root/"server.sqlite3"
            path.touch(mode=0o600)
            instance, device, grant = [str(uuid.uuid4()) for _ in range(3)]
            with closing(sqlite3.connect(path)) as db, db:
                for ddl in (*V1,*V2):
                    db.execute(ddl)
                db.execute("INSERT INTO instance VALUES(1,?,?,zeroblob(32),'revoked')",(instance,DEFAULT_ORIGIN))
                db.execute("INSERT INTO config VALUES('logLevel','debug')")
                db.execute("INSERT INTO pairings VALUES(?,randomblob(32),'issuer','admin','member','Mac',?,?,0,'consumed')",
                           (grant,instance,DEFAULT_ORIGIN))
                db.execute("INSERT INTO devices VALUES(?,'member')",(device,))
                db.execute("INSERT INTO device_channels VALUES(?,?,randomblob(32),1,5)",(device,grant))
                db.execute("CREATE TABLE workspace_events(conflicting TEXT)")
                db.execute("PRAGMA user_version=2")
                before = db.execute("SELECT * FROM device_channels JOIN pairings USING(grant_id)").fetchall()
            with open_home(root,"server") as home, home.lock():
                with self.assertRaises(sqlite3.Error):
                    migrate(home)
                with closing(sqlite3.connect(path)) as db, db:
                    self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(2,))
                    self.assertIsNone(db.execute("SELECT 1 FROM sqlite_schema WHERE name='workspaces'").fetchone())
                    db.execute("DROP TABLE workspace_events")
                self.assertEqual(migrate(home)["migration"],"upgraded")
                self.assertEqual(migrate(home)["migration"],"verified")
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT * FROM device_channels JOIN pairings USING(grant_id)").fetchall(),before)
                self.assertEqual(db.execute("SELECT count(*) FROM workspaces").fetchone(),(0,))
                self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(),("ok",))
