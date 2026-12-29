"""File format and window tests. Real device acceptance uses the authenticated MCP endpoint."""
import json
import os
import sys
import unittest
from unittest.mock import patch, MagicMock
from meadeo_mcp import file_tools as files


class ReadContract(unittest.TestCase):
    def test_path_components(self):
        for path in ("/tmp/foo", "a/../b", "a//b", "a/", "../x", "a\0b", "x"*1025):
            with self.subTest(path=path), self.assertRaises(files.FileError):
                files.parts(path)
        self.assertEqual(files.parts("."), [])
        self.assertEqual(files.parts("a/b"), ["a", "b"])

    def window(self, data, offset, length, **kwargs):
        st = MagicMock(st_mode=0o100600)
        with patch.object(files, "descend", return_value=MagicMock()), patch.object(files.os, "fstat"), \
                patch.object(files.os, "stat", return_value=st), patch.object(files, "load_at", return_value=(st, data)):
            return files.file_result(0, "sample", offset, length, **kwargs)

    def test_windows(self):
        data = "a你b".encode()
        first = self.window(data, 0, 2)
        self.assertEqual((first["content"], first["nextOffset"], first["hasMore"]), ("a", 1, True))
        self.assertEqual(self.window(data, 1, 4)["content"], "你b")
        with self.assertRaisesRegex(files.FileError, "invalid_character_offset"):
            self.window(data, 2, 3)
        self.assertEqual(self.window(b"\xff\x00", 0, 1)["content"], "/w==")
        self.assertEqual(self.window(b"", 0, 1)["hasMore"], False)

    def test_shared_budget_at_character_boundary(self):
        data = "汉字".encode()
        for length in (0, 1, 2):
            with self.subTest(length=length):
                entry = self.window(data, 0, length, shared_budget=True)
                self.assertEqual((entry["content"], entry["returnedBytes"], entry["size"],
                                  entry["hasMore"], entry["nextOffset"]), ("", 0, len(data), True, 0))
        with self.assertRaisesRegex(files.FileError, "length_below_character_size"):
            self.window(data, 0, 1)


@unittest.skipUnless(os.name == "posix", "POSIX device")
class PublicationFault(unittest.TestCase):
    def test_created_directory_metadata_and_moved_file_sync_are_postpublication(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            original_stat = os.stat

            def stat(path, *args, **kwargs):
                if path == "directory" and kwargs.get("dir_fd") is not None:
                    raise OSError("injected metadata error")
                return original_stat(path, *args, **kwargs)

            args = {"path": "directory"}
            with patch.object(files.os, "stat", stat):
                created = files.execute(str(root), "create_directory", args)
            self.assertTrue((root / "directory").is_dir())
            self.assertEqual(created["code"], "publication_unconfirmed")
            self.assertNotIn("mode", created)
            self.assertTrue(files.valid_result("create_directory", args, created))
            (root / "source").write_bytes(b"fixture")
            args = {"source": "source", "destination": "directory/dest"}
            with patch.object(files.os, "fsync", side_effect=OSError("injected sync error")):
                moved = files.execute(str(root), "move_file", args)
            self.assertFalse((root / "source").exists())
            self.assertEqual((root / args["destination"]).read_bytes(), b"fixture")
            self.assertEqual(moved["code"], "publication_unconfirmed")
            self.assertTrue(files.valid_result("move_file", args, moved))

    def test_publication_receipt_survives_guard_exit(self):
        from contextlib import contextmanager

        @contextmanager
        def guard(*args):
            yield
            raise files.FileError("staging_cleanup_unconfirmed")

        receipt = files.change("file", b"old", b"new", "rewrite")
        with patch.object(files, "publish_at", side_effect=lambda *args: args[-1]()):
            with self.assertRaisesRegex(files.FileError, "publication_unconfirmed") as error:
                files.publish("root", 0, 0, "file", "file", None, b"new", guard, receipt=receipt)
        self.assertEqual(error.exception.details, receipt)
        with patch.object(files, "publish_at", side_effect=OSError("pre-publication")):
            with self.assertRaisesRegex(OSError, "pre-publication"):
                files.publish("root", 0, 0, "file", "file", None, b"new", guard, receipt=receipt)

    def test_failed_replace_preserves_original(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            original = root / "original"
            original.write_bytes(b"fixture")
            with files.root_handle(str(root)) as fd, patch.object(files.os, "replace", side_effect=OSError("fault")):
                with self.assertRaisesRegex(OSError, "fault"):
                    files.publish(str(root), fd, fd, original.name, original.name, original.stat(), b"new")
            self.assertEqual(original.read_bytes(), b"fixture")
            self.assertEqual(list(root.iterdir()), [original])


class MutationOrdering(unittest.TestCase):
    """Controlled ordering fixtures. Product acceptance runs on a paired agent."""
    def setUp(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from meadeo_mcp.agent import WorkspaceBindings
        from uuid import uuid4

        self.home = TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        self.root = Path(self.home.name).resolve()
        self.registry = WorkspaceBindings()
        self.wid = str(uuid4())
        reg = {"workspaceId": self.wid, "owner": "owner", "subject": "owner",
               "requestedPath": str(self.root), "permissions": ["read", "write"]}
        st = self.root.stat()
        result = self.registry.bind(reg, 1, {"canonicalRoot": str(self.root), "rootIdentity": [st.st_dev, st.st_ino]})
        self.assertIn("canonicalRoot", result)
        self.task = {"workspaceId": self.wid, "subject": "owner", "workspaceRevision": 1,
                     "tool": "write_file", "arguments": {"path": "new", "mode": "rewrite", "content": "fixture"}}

    def test_failed_stage_removal_withholds_drain_proof(self):
        with patch.object(files, "rename_exclusive", side_effect=OSError("publish fault")), patch.object(
                files.os, "unlink", side_effect=PermissionError("cleanup fault")):
            self.assertEqual(self.registry.execute(self.task), {"code": "staging_cleanup_unconfirmed"})
        self.assertFalse(self.registry.forget(self.wid))
        self.assertFalse(self.registry.forget())
        self.assertEqual(len(list(self.root.glob(".meadeo-*"))), 1)

    def test_revoked_while_queued_never_stages(self):
        from concurrent.futures import ThreadPoolExecutor
        from contextlib import contextmanager
        from threading import Event

        queued, resume = Event(), Event()
        @contextmanager
        def queue():
            queued.set()
            self.assertTrue(resume.wait(3))
            yield

        with patch.object(files, "MUTATION_LOCK", queue()), patch.object(files, "mutate") as mutate:
            with ThreadPoolExecutor(1) as worker:
                future = worker.submit(self.registry.execute, self.task)
                self.assertTrue(queued.wait(3))
                self.registry.forget(self.wid)
                resume.set()
                self.assertEqual(future.result(3), {"code": "workspace_registration_changed"})
            mutate.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_forget_waits_through_failed_stage_cleanup(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event

        self.assertEqual(self.registry.execute(self.task)["afterBytes"], 7)
        before = (self.root / "new").stat()
        self.task["arguments"].update(content="replacement", expected_sha256=files.digest(b"fixture"))
        cleaning, resume, revoking = Event(), Event(), Event()
        unlink = os.unlink

        def cleanup(name, **kw):
            self.assertTrue(name.startswith(".meadeo-"))
            self.assertEqual((self.root / name).read_bytes(), b"replacement")
            cleaning.set()
            self.assertTrue(resume.wait(3))
            unlink(name, **kw)

        def forget():
            revoking.set()
            self.registry.forget(self.wid)
            return sorted(p.name for p in self.root.iterdir())

        with patch.object(files.os, "replace", side_effect=OSError("publication fault")), patch.object(files.os, "unlink", cleanup):
            with ThreadPoolExecutor(2) as pool:
                writing = pool.submit(self.registry.execute, self.task)
                self.assertTrue(cleaning.wait(3))
                forgetting = pool.submit(forget)
                try:
                    self.assertTrue(revoking.wait(3))
                    self.assertTrue(self.registry.lock.locked())
                    self.assertFalse(forgetting.done())
                finally:
                    resume.set()
                self.assertEqual(writing.result(3), {"code": "file_unavailable"})
                self.assertEqual(forgetting.result(3), ["new"])
        self.assertEqual(self.registry.execute(self.task), {"code": "workspace_registration_changed"})
        self.assertTrue(os.path.samestat(before, (self.root / "new").stat()))
        self.assertEqual((self.root / "new").read_bytes(), b"fixture")


class DrainRecovery(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "darwin", "Agent private journals require Darwin ACL checks")
    def test_pending_stage_requires_observed_absence_before_finishing(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from meadeo_mcp.agent_drain import SessionJournal

        with TemporaryDirectory() as home, TemporaryDirectory() as workspace:
            path = Path(workspace).resolve()
            tmp = ".meadeo-" + "7"*32
            with files.root_handle(str(Path(home).resolve())) as private, files.root_handle(str(path)) as root:
                journal = SessionJournal(private, dict(deviceId="fixture", instanceId="fixture", origin="local"), 1, "fixture")
                with self.assertRaisesRegex(files.FileError, "staging_cleanup_unconfirmed"):
                    with journal.staging(str(path), root, "ordinary", root, tmp):
                        (path/tmp).touch()
                self.assertFalse(journal.clear_if_absent())
                self.assertFalse(journal.finish())
                self.assertTrue((path/tmp).exists())
                (path/tmp).unlink()
                self.assertTrue(journal.clear_if_absent())
                self.assertTrue(journal.finish())

    @unittest.skipUnless(sys.platform == "darwin", "Agent private receipts require Darwin ACL checks")
    def test_incomplete_private_preparation_has_no_deliverable_outcome(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from meadeo_mcp import agent_drain

        with TemporaryDirectory() as home:
            path = Path(home).resolve()
            name = ".preparing-file-result-" + "a"*32 + ".json"
            with files.root_handle(str(path)) as private:
                with os.fdopen(os.open(name, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600, dir_fd=private), "wb") as stream:
                    stream.write(b'{"body":')
                with patch.object(agent_drain, "send_result") as transport:
                    agent_drain.replay_results(private, {})
                    transport.assert_not_called()
                self.assertEqual([item.name for item in path.iterdir()], [name])

    @unittest.skipUnless(sys.platform == "darwin", "Agent private receipts require Darwin ACL checks")
    def test_legacy_outbox_keeps_unidentified_files_and_acknowledges_bound_copies_together(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from uuid import uuid4
        from meadeo_mcp import agent_drain as drain
        from meadeo_mcp.oauth import EndpointRefused

        cred = dict(deviceId=str(uuid4()), instanceId=str(uuid4()), origin="http://127.0.0.1:1")
        body = dict(call_id="1"*32, requestId="2"*32, messageId="3"*32, revision=1, epoch=2,
                    tool="create_directory", workspaceId=str(uuid4()), workspaceRevision=1, taskSha256="0"*64,
                    ackTime="2026-12-03T05:00:00+00:00", agentTime="2026-12-03T05:00:01+00:00",
                    result=dict(path="ordinary", operation="create_directory", type="directory", mode=448),
                    deviceId=cred["deviceId"], instanceId=cred["instanceId"])
        entry = dict(body=body, ticket="mc_" + "x"*43, origin=cred["origin"])
        with TemporaryDirectory() as home, files.root_handle(str(Path(home).resolve())) as private:
            root = Path(home)
            def old_name(index, record):
                p = root / (".publish-" + format(index, "024x"))
                with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
                    json.dump(record, stream)
                    stream.write("\n")
                return p

            unknown = [old_name(1, {"privateFixture":True}),
                       old_name(2, {**entry, "body":{**body, "deviceId":str(uuid4())}}),
                       old_name(3, {**entry, "body":{**body, "extra":"privateFixture"}}),
                       old_name(4, {**entry, "body":{**body, "result":{**body["result"], "extra":True}}}),
                       old_name(5, entry)]
            unknown[-1].write_bytes(unknown[-1].read_bytes()[:-1])
            snapshots = {p:p.read_bytes() for p in unknown}
            unreadable = old_name(9, {"privateFixture":True})
            unreadable.chmod(0)
            final = root / ("file-result-" + body["call_id"] + ".json")
            valid = old_name(6, entry)
            os.link(valid, final)
            copy = old_name(7, entry)
            conflict = old_name(8, {**entry, "body":{**body, "result":{"code":"file_unavailable"}}})
            with patch.object(drain, "send_result") as send:
                drain.replay_results(private, cred)
                send.assert_not_called()
                self.assertTrue(all(p.exists() for p in (valid, final, conflict, copy)))
                conflict.unlink()  # resolve only this synthetic contradiction
                send.side_effect = EndpointRefused(409)
                drain.replay_results(private, cred)
                send.assert_called_once_with(cred["origin"], entry["ticket"], body)
                self.assertEqual(final.stat().st_nlink, 2)
                self.assertTrue(copy.exists())
                send.reset_mock(side_effect=True)
                drain.replay_results(private, cred)
                drain.replay_results(private, cred)
                send.assert_called_once_with(cred["origin"], entry["ticket"], body)
                self.assertEqual(set(root.iterdir()), {*unknown, unreadable})
                self.assertEqual(unreadable.stat().st_mode & 0o777, 0)
                self.assertEqual({p:p.read_bytes() for p in unknown}, snapshots)

    def test_recovery_needs_absent_stage_and_same_directories(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from meadeo_mcp.agent_drain import directory_id, verify_absence
        from meadeo_mcp.security import SafetyError

        with TemporaryDirectory() as fixture:
            path = Path(fixture).resolve()
            with files.root_handle(str(path)) as root:
                stage = {"root": str(path), "rootId": directory_id(root), "parentId": directory_id(root),
                         "path": "ordinary", "temp": ".meadeo-" + "1"*32}
            verify_absence(stage)
            candidate = path / stage["temp"]
            candidate.touch()
            with self.assertRaises(SafetyError):
                verify_absence(stage)
            self.assertTrue(candidate.exists())
            with self.assertRaises(SafetyError):
                verify_absence({**stage, "parentId": [0, 0]})

    def test_other_session_proof_cannot_complete_old_obligation(self):
        import sqlite3
        from contextlib import contextmanager, closing
        from types import SimpleNamespace
        from uuid import uuid4
        from meadeo_mcp.server import drains
        from meadeo_mcp.server.store import transaction

        device = str(uuid4())
        with closing(sqlite3.connect(":memory:", isolation_level=None)) as db:
            for ddl in drains.TABLES:
                db.execute(ddl)
            @contextmanager
            def session(write=False):
                with transaction(db, write):
                    yield db, None
            service = SimpleNamespace(session=session, instance=str(uuid4()))
            with transaction(db, True):
                first, second = (drains.issue(db, {"deviceId":device, "epoch":epoch}) for epoch in (1, 2))
                db.execute("INSERT INTO workspace_drains VALUES('workspace',3,?,1,'first',NULL)", (device,))
            for epoch, ticket, remains in ((2, second, True), (1, first, False), (1, first, False)):
                drains.confirm_session(service, ticket, {"deviceId":device, "epoch":epoch, "instanceId":service.instance})
                self.assertEqual(bool(drains.waiting(db, device)), remains)


class ExactEdit(unittest.TestCase):
    def test_existing_file_requires_write_before_reading_or_reporting_size(self):
        import errno
        import stat
        from types import SimpleNamespace
        source = SimpleNamespace(st_mode=stat.S_IFREG | 0o400, st_dev=3, st_nlink=1,
                                 st_size=files.MAX_FILE+1)
        with patch.object(os, "stat", return_value=source), patch.object(os, "open",
                side_effect=PermissionError(errno.EACCES, "fixture")) as opening, patch.object(os, "fdopen") as reading:
            with self.assertRaises(PermissionError):
                files.load_at(7, "ordinary", 3, mutation="edit_block")
            self.assertEqual(opening.call_args.args[1] & os.O_ACCMODE, os.O_RDWR)
            reading.assert_not_called()

    def test_unconfirmed_edit_has_the_complete_validated_change(self):
        args = {"file_path": "a", "old_string": "beta", "new_string": "gamma", "expected_replacements": 1}
        before = b"alpha\nbeta\n"
        after, details = files.edit("a", before, "beta", "gamma", 1)
        receipt = {**files.change("a", before, after, "edit_block"), **details, "code": "publication_unconfirmed"}
        self.assertTrue(files.valid_result("edit_block", args, receipt))
        for key in ("diff", "matchCount", "afterBytes", "beforeSha256"):
            self.assertFalse(files.valid_result("edit_block", args, {k:v for k,v in receipt.items() if k != key}))
        self.assertFalse(files.valid_result("read_file", {"path":"a"}, receipt))

    def test_edit_and_diff(self):
        after, evidence = files.edit("a", b"alpha\nbeta\n", "beta", "gamma", 1)
        self.assertEqual(after, b"alpha\ngamma\n")
        self.assertIn("@@ -2,1 +2,1 @@\n-beta\n+gamma\n", evidence["diff"])
        self.assertEqual(evidence["matchCount"], 1)
        self.assertIn("No newline", files.edit("a", b"x", "x", "y", 1)[1]["diff"])

    def test_ambiguous_and_missing(self):
        for text, expected in ((b"aaa", 2), (b"b", 0)):
            with self.assertRaises(files.FileError) as caught:
                files.edit("a", text, "aa", "z", 1)
            self.assertEqual(caught.exception.details["matchCount"], expected)

    def test_diff_limit(self):
        with self.assertRaisesRegex(files.FileError, "diff_too_large"):
            files.edit("a", b"x" + b"a"*8192, "x", "y", 1)


@unittest.skipUnless(os.name == "posix", "Local V5 store")
class SchemaUpgrade(unittest.TestCase):
    def test_file_call_migration_is_atomic(self):
        import sqlite3
        from contextlib import closing
        from meadeo_mcp.server.store import V1, V2, V3, V4, V5, transaction, upgrade_file_calls
        from meadeo_mcp.security import SafetyError

        with closing(sqlite3.connect(":memory:", isolation_level=None)) as db:
            for sql in (*V1, *V2, *V3, *V4, *V5):
                db.execute(sql)
            db.execute("PRAGMA user_version=5")
            db.execute("ALTER TABLE call_details ADD COLUMN unexpected INT")
            with self.assertRaisesRegex(SafetyError, "Incomplete V5"), transaction(db, write=True):
                upgrade_file_calls(db)
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 5)
            self.assertEqual(db.execute("SELECT name FROM sqlite_schema WHERE name='previous_call_details'").fetchall(), [])


class ProtocolContract(unittest.TestCase):
    def test_tool_rules_exclude_extra_authority(self):
        for bad in ({"path": ".", "root": "/"}, {"path": ".", "length": True},
                    {"path": "汉"*500}, {"path": ".", "offset": -1}):
            self.assertFalse(files.valid_args("read_file", bad))
        self.assertFalse(files.valid_args("edit_block", {"file_path":"a", "old_string":"x",
                                                       "new_string":"y", "expected_replacements":2}))
        self.assertFalse(files.valid_result("write_file", {"path":"a", "mode":"append"},
                                            {"code":"not_found", "extra":"data"}))


class ResultVisibility(unittest.TestCase):
    def test_project_legacy_edit_at_read_time(self):
        import sqlite3
        from types import SimpleNamespace
        from contextlib import closing
        from meadeo_mcp.server import calls

        result = {"operation": "edit_block", "diff": "-private line\n+new line\n", "matchCount": 1}
        row = dict(workspace_id="w", permission="write", workspace_revision=1, call_id="c",
                   actor="owner", tool="edit_block", device_id="d", request_id="r", rpc_id="1",
                   state="succeeded", revision=1, message_id="m", epoch=1, result=calls.encode(result), error=None)
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("CREATE TABLE workspaces(workspace_id, status, subject, permissions)")
            db.execute("INSERT INTO workspaces VALUES ('w','active','owner','read,write')")
            for scope, permissions, full in (({"files:write"}, "read,write", False),
                                             ({"files:read","files:write"}, "read,write", True),
                                             ({"files:read","files:write"}, "write", False)):
                db.execute("UPDATE workspaces SET permissions=?", (permissions,))
                projected = calls.visible_snapshot(db, SimpleNamespace(subject="owner", scopes=scope), row)
                self.assertEqual("diff" in projected["result"], full)
                self.assertEqual(projected["resultSha256"], calls.digest(projected["result"]))
                if not full:
                    self.assertEqual(projected["receiptSha256"], calls.digest(result))
                    self.assertTrue(projected["result"]["contentRedacted"])


class LocalRegistration(unittest.TestCase):
    def test_scope_version_connection_and_identity(self):
        from types import SimpleNamespace
        from meadeo_mcp import agent
        registration = {"workspaceId": "w", "owner": "o", "subject": "o", "permissions": ["read"]}
        reply = {"registration": registration, "canonicalRoot": "/fixture", "rootIdentity": [1, 2]}
        task = {"workspaceId": "w", "subject": "o", "workspaceRevision": 4, "tool": "read_file",
                "arguments": {"path": "a"}}
        registry = agent.WorkspaceBindings()

        def check(root, tool, args, permit):
            with permit(7):
                self.assertEqual(root, "/fixture")
                return {"verified": True}

        refused = {"code": "workspace_registration_changed"}
        with patch.object(agent, "confirm_workspace", return_value=reply), patch.object(files, "execute", side_effect=check) as run:
            self.assertEqual(registry.execute(task), refused)
            registry.bind(registration, 4, {"canonicalRoot": "/fixture", "rootIdentity": [1, 2]})
            binding = registry.entries["w"]
            registry.bind(registration, 4, {"canonicalRoot": "/fixture", "rootIdentity": [1, 2]})
            self.assertIs(registry.entries["w"], binding)
            for fields in ({"subject": "other"}, {"workspaceRevision": 3}, {"tool": "edit_block"}):
                self.assertEqual(registry.execute({**task, **fields}), refused)
            run.assert_not_called()
            with patch.object(os, "fstat", return_value=SimpleNamespace(st_dev=1, st_ino=2)):
                self.assertEqual(registry.execute(task), {"verified": True})
            with patch.object(os, "fstat", return_value=SimpleNamespace(st_dev=1, st_ino=3)), self.assertRaises(files.FileError):
                registry.execute(task)
            registry.forget()
            self.assertEqual(registry.execute(task), refused)
            self.assertEqual(agent.WorkspaceBindings().execute(task), refused)


class TrustedDirectory(unittest.TestCase):
    def test_rebinding_requires_exact_prior_identity_without_file_changes(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        import uuid
        from meadeo_mcp.agent import WorkspaceBindings

        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            wid = str(uuid.uuid4())
            registration = {"workspaceId": wid, "owner": "owner", "subject": "owner",
                            "requestedPath": str(root), "permissions": ["write"]}
            st = root.stat()
            registry = WorkspaceBindings()
            for previous in (None, [True, st.st_ino], [st.st_dev, st.st_ino + 1]):
                result = registry.bind(registration, 1, {"canonicalRoot": str(root), "rootIdentity": previous})
                self.assertEqual(result["reason"], "root_unavailable")
                self.assertNotIn(wid, registry.entries)
                self.assertEqual(list(root.iterdir()), [])

    def test_migration_trusts_only_the_initial_management_confirmation(self):
        import json
        import uuid
        from meadeo_mcp.server.workspace_roots import migrated_binding

        row = dict(workspace_id=str(uuid.uuid4()), owner="owner", subject="owner", device_id=str(uuid.uuid4()),
                   requested_path="/fixture", canonical_root="/fixture", permissions="write", revision=2)
        def pair(revision, permission, identity):
            base = dict(revision=revision, request_id=str(uuid.uuid4()), permissions=permission)
            reg = dict(workspaceId=row["workspace_id"], owner="owner", subject="owner", requestedPath="/fixture",
                       permissions=[permission])
            receipt = dict(canonicalRoot="/fixture", registration=reg)
            if identity is not None:
                receipt["rootIdentity"] = identity
            proof = dict(confirmation=receipt, deviceId=row["device_id"], requestId=base["request_id"], revision=revision)
            return [dict(base, seq=2*revision-1, status="pending", reason="management_approved",
                         canonical_root="/fixture" if revision>1 else None),
                    dict(base, seq=2*revision, status="active", reason="agent_confirmed", canonical_root="/fixture",
                         confirmation=json.dumps(proof))]

        a, b = [1, 100], [1, 101]
        self.assertEqual(migrated_binding(row, pair(1,"read",a)+pair(2,"write",a)), ("confirmed",a,2))
        self.assertEqual(migrated_binding(row, pair(1,"read",None)+pair(2,"write",a)), ("needs_confirmation",None,2))
        for history in (pair(1,"read",a)+pair(2,"write",b), pair(1,"read",a)+pair(2,"write",None),
                        pair(1,"read",a)[1:]+pair(2,"write",a)):
            with self.assertRaises(ValueError):
                migrated_binding(row, history)

    def test_schema_conflict_rolls_back_migration(self):
        import sqlite3
        from contextlib import closing
        from meadeo_mcp.server import workspace_roots
        from meadeo_mcp.server.store import transaction
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("PRAGMA user_version=6")
            db.execute("CREATE TABLE workspace_roots(sentinel TEXT)")
            with self.assertRaises(sqlite3.OperationalError), transaction(db, write=True):
                workspace_roots.migrate(db)
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (6,))
            self.assertEqual(db.execute("SELECT sql FROM sqlite_schema WHERE name='workspace_roots'").fetchone(),
                             ("CREATE TABLE workspace_roots(sentinel TEXT)",))

    def test_missing_and_inconsistent_store_rows_are_not_enrollable(self):
        from contextlib import closing
        import json
        import sqlite3
        import uuid
        from meadeo_mcp.server import workspace_roots as roots
        from meadeo_mcp.server.store import V3
        wid = str(uuid.uuid4())
        with closing(sqlite3.connect(":memory:")) as db:
            db.row_factory = sqlite3.Row
            for ddl in (*V3, roots.TABLE):
                db.execute(ddl)
            db.execute("""INSERT INTO workspaces VALUES(?, 'instance','issuer','device','owner','owner','manager',
                '/fixture','/fixture','label','read','active',1,'t','t')""", (wid,))
            row = db.execute("SELECT * FROM workspaces").fetchone()
            reg = dict(workspaceId=wid, requestedPath="/fixture", owner="owner", subject="owner", permissions=["read"])
            reply = dict(deviceId="device", requestId="id", revision=1,
                         confirmation=dict(registration=reg, canonicalRoot="/fixture", rootIdentity=[1,2]))
            seq = db.execute("""INSERT INTO workspace_events(workspace_id,revision,status,at,reason,request_id,
                label,permissions,canonical_root,confirmation) VALUES(?,1,'active','t','agent_confirmed','id',
                'label','read','/fixture',?)""", (wid,json.dumps(reply))).lastrowid
            self.assertEqual(roots.binding(db,wid), ("invalid",None))
            roots.insert(db,row,"confirmed",[1,2],seq)
            self.assertEqual(roots.binding(db,wid), ("confirmed",[1,2]))
            db.execute("UPDATE workspace_roots SET state='needs_confirmation',root_identity=NULL")
            self.assertEqual(roots.binding(db,wid), ("invalid",None))
            db.execute("UPDATE workspace_roots SET state='confirmed',root_identity='[1,3]'")
            self.assertEqual(roots.binding(db,wid), ("invalid",None))
