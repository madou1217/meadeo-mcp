"""Offline recovery on the original paired Mac for pre-ticket write obligations."""
from datetime import datetime
import hmac
import json
import os
import re
import subprocess
import sys
import time
from types import SimpleNamespace

from starlette.datastructures import Headers

from .. import agent, agent_drain
from ..agent_protocol import identifier
from ..file_tools import FileError, root_handle
from ..oauth_client import access_token, run as oauth_command
from ..security import SafetyError
from . import drains, workspace_roots, workspaces
from .config import Settings
from .identity import digest
from .oauth import Refusal, Validator
from .resources import manage_device
from .state import checked_file, open_home, read_json
from .store import database, identity, transaction


def stopped_epochs(db, device, pending, log):
    # Bind exit to the actual issuing epoch, independently of the selected
    # home. A selected copy with an unlocked inode cannot retire a live PID.
    epochs = {wait["epoch"] for wait in pending}
    ended = {}
    boot = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.boottime"], capture_output=True,
                          text=True, timeout=3, check=True)
    seconds = re.search(r"\bsec = (\d+),", boot.stdout)
    for epoch in epochs:
        latest = db.execute("""SELECT MAX(e.server_time) FROM calls c JOIN call_details d USING(call_id)
            JOIN events e USING(call_id) WHERE c.device_id=? AND d.epoch=? AND e.type IN ('dispatching','dispatched')""",
            (device, epoch)).fetchone()[0]
        if latest and seconds and datetime.fromisoformat(latest).timestamp() < int(seconds[1]):
            ended[epoch] = {"proof": "host_reboot", "bootSeconds": int(seconds[1])}
    if epochs == ended.keys():
        return ended
    if not log:
        raise SafetyError("Original agent exit unconfirmed; provide its private log or verify after host restart")
    try:
        with root_handle(str(log.absolute().parent)) as parent, os.fdopen(
                checked_file(parent, log.name, strict=True), "rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            if size > 8 * 1024 * 1024:
                raise SafetyError("Original agent log exceeds recovery limit")
            remaining = size
            while remaining:
                line = stream.readline(min(remaining, 8192))
                if not line or not line.endswith(b"\n"):
                    raise SafetyError("Incomplete or oversized agent log record")
                remaining -= len(line)
                if not line.startswith(b"{"):
                    continue
                rec = json.loads(line)
                if not isinstance(rec, dict):
                    continue
                epoch, pid = rec.get("epoch"), rec.get("pid")
                if (rec.get("event") != "agent.result" or rec.get("deviceId") != device or type(epoch) is not int
                        or epoch not in epochs or type(pid) is not int or not 0 < pid < 2**31):
                    continue
                observed = db.execute("""SELECT 1 FROM calls c JOIN call_details d USING(call_id)
                    JOIN events e USING(call_id) JOIN call_event_details x USING(call_id,seq)
                    WHERE c.device_id=? AND d.epoch=? AND c.call_id=? AND d.request_id=? AND d.message_id=?
                    AND e.revision=? AND e.type='succeeded' AND json_extract(x.detail,'$.agentTime')=?""",
                    (device, epoch, rec.get("call_id"), rec.get("requestId"), rec.get("messageId"),
                     rec.get("revision"), rec.get("agentTime"))).fetchone()
                if not observed:
                    continue
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    ended[epoch] = {"proof": "original_pid_exited", "pid": pid, "corroboratingCall": rec["call_id"]}
                else:
                    raise SafetyError("Original agent PID still present; cleanup unconfirmed")
    except (OSError, FileError, ValueError) as exc:
        raise SafetyError("Original agent log unavailable or invalid") from exc
    if epochs != ended.keys():
        raise SafetyError("No corroborated exit for the old epoch; cleanup unconfirmed")
    return ended


def recover(server, args):
    # The caller holds the server-home flock. V7 agent run also holds its role
    # flock through asyncio.run(), including shutdown of worker threads.
    if not identifier(args.workspace_id):
        raise SafetyError("Invalid workspace ID")
    settings = Settings.parse(read_json(server.fd, "server.json"))
    if not settings.issuer:
        raise SafetyError("Legacy cleanup requires formal OAuth")
    with database(server) as db, open_home(args.admin_home, "admin") as admin:
        instance = identity(db, settings.origin)
        service = SimpleNamespace(instance=instance["instance_id"], settings=settings)
        validator = Validator(server, settings, instance["digest"])
        headers = Headers({"authorization": "Bearer " + access_token(admin, settings.origin)})
        try:
            actor = validator.check(headers, admin=True)
            row = workspaces.managed(db, service, actor, args.workspace_id)
            did = row["device_id"]
            device = manage_device(db, service, actor, did, include_revoked=True)
            with open_home(args.original_agent_home, "agent") as home, home.lock():
                cred = agent.identity(home)
                if (cred["origin"] != settings.origin or cred["instanceId"] != service.instance
                        or cred["deviceId"] != did or not hmac.compare_digest(digest(cred["token"]), device["credential_digest"])):
                    raise SafetyError("Original paired agent home required")
                with transaction(db, write=True):
                    pending = drains.waiting(db, did, args.workspace_id)
                    keys = []
                    exits = {}
                    inspection = None
                    if pending:
                        state, root_id = workspace_roots.binding(db, args.workspace_id)
                        if state != "confirmed":
                            raise SafetyError("Trusted workspace root required; cleanup unconfirmed")
                        # V7 did not record the home inode. In addition to the local
                        # operator identifying the original home, reject credentials
                        # copied or republished since the approved registration.
                        cutoff = datetime.fromisoformat(row["registered_at"]).timestamp()
                        with home.private() as private:
                            stamp = os.stat(agent.SECRET, dir_fd=private, follow_symlinks=False)
                        if stamp.st_ctime > cutoff:
                            raise SafetyError("Pairing file postdates registration; original home unconfirmed")
                        for wait in pending:
                            ticket = db.execute("SELECT 1 FROM session_drains WHERE device_id=? AND epoch=?",
                                                (did, wait["epoch"])).fetchone()
                            if ticket or wait["epoch"] > device["epoch"]:
                                raise SafetyError("Ticketed or unknown epoch requires its own cleanup receipt")
                            keys.append({"epoch": wait["epoch"], "generation": wait["generation"],
                                         "messageId": wait["message_id"]})
                        exits = stopped_epochs(db, did, pending, args.original_agent_log)
                        def progress(entries, directories):
                            print(json.dumps({"workspaceId": args.workspace_id, "entriesChecked": entries,
                                              "directoriesChecked": directories}), file=sys.stderr, flush=True)

                        inspection = agent_drain.verify_legacy_staging(row["canonical_root"], root_id, progress)
                        # Both role locks and the database write transaction span the scan.
                        # Obtain current authority for the proof, including across natural expiry.
                        with admin.lock():
                            try:
                                renewed_token = access_token(admin, settings.origin)
                                if ("Bearer " + renewed_token == headers["authorization"]
                                        and actor.expires_at <= time.time()):
                                    raise SafetyError("Original authorization expired")
                            except SafetyError:
                                oauth_command(admin, SimpleNamespace(action="refresh", url=settings.origin))
                                renewed_token = access_token(admin, settings.origin)
                            current = validator.check(Headers({"authorization": "Bearer " + renewed_token}), admin=True)
                            if (current.issuer, current.subject, current.audience) != (actor.issuer, actor.subject, actor.audience):
                                raise SafetyError("Management authorization changed")
                            workspaces.managed(db, service, current, args.workspace_id)
                            manage_device(db, service, current, did, include_revoked=True)
                            current.require_live()
                            for key in keys:
                                changed = db.execute("""UPDATE workspace_drains SET proof='workspace'
                                    WHERE workspace_id=? AND device_id=? AND generation=? AND epoch=?
                                    AND message_id=? AND proof IS NULL""",
                                    (args.workspace_id, did, key["generation"], key["epoch"], key["messageId"]))
                                if changed.rowcount != 1:
                                    raise SafetyError("Cleanup obligation changed")
                            current.require_live()
                    return {"workspaceId": args.workspace_id, "deviceId": did, "instanceId": service.instance,
                            "inspection": inspection, "confirmedLegacyWrites": keys, "epochExitEvidence": exits, "status": row["status"]}
        except Refusal as exc:
            raise SafetyError(f"Legacy cleanup refused (HTTP {exc.status}): {exc.message}") from None
