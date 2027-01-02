"""Evidence owned by the exclusive agent home for one authenticated channel."""
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timedelta
import json
import os
import re
import stat
import threading
import time

from .agent_protocol import (CORRELATION, DRAIN_PATH, FILE_FRAME_LIMIT, RECEIPT_PATH, audit,
                             correlation, identifier, secret)
from .file_tools import FileError, READ_TOOLS, SCHEMAS, parts, root_handle, target, rename_exclusive, valid_result
from .oauth import EndpointRefused, document
from . import redaction
from .security import SafetyError
from .server.state import checked_file, exists, object_pairs, publish, read_json
from . import win_platform as _win

RECEIPT = "drained-session.json"
RESULT_NAME = r"file-result-[a-f0-9]{32}\.json"


LEGACY_TEMP = r"\.publish-[a-f0-9]{24}"
BODY_FIELDS = CORRELATION | {"instanceId", "deviceId", "epoch", "tool", "workspaceId", "workspaceRevision",
                             "taskSha256", "ackTime", "agentTime", "result"}


def _path_at(parent, name):
    return os.path.join(_win.fd_path(parent), name)


def _stat_at(parent, name):
    if _win.IS_WINDOWS:
        return os.stat(_path_at(parent, name), follow_symlinks=False)
    return os.stat(name, dir_fd=parent, follow_symlinks=False)


def _unlink_at(parent, name):
    if _win.IS_WINDOWS:
        os.unlink(_path_at(parent, name))
    else:
        os.unlink(name, dir_fd=parent)


def _scandir_at(fd):
    if _win.IS_WINDOWS:
        return os.scandir(_win.fd_path(fd))
    return os.scandir(fd)


def _sync_dir(fd):
    if _win.IS_WINDOWS:
        _win.sync_dir(fd)
    else:
        os.fsync(fd)


def _owner_ok(st, *, links=(1,)):
    if _win.IS_WINDOWS:
        return stat.S_ISREG(st.st_mode) and st.st_nlink in links
    return (stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600
            and st.st_uid == os.getuid() and st.st_nlink in links)


def directory_id(fd):
    st = os.fstat(fd)
    return [st.st_dev, st.st_ino]


class SessionJournal:
    def __init__(self, private, cred, epoch, ticket):
        self.private = private
        self.record = {"deviceId": cred["deviceId"], "instanceId": cred["instanceId"], "origin": cred["origin"],
                       "epoch": epoch, "ticket": ticket, "privateDirectory": directory_id(private),
                       "stage": None, "drained": False}
        # The foreground agent exclusively owns this home and drains before reconnect.
        if exists(private, RECEIPT):
            raise SafetyError("Previous session still pending")
        self.save()

    def save(self):
        publish(self.private, RECEIPT, self.record, strict=True, replace=True)

    @contextmanager
    def staging(self, root_path, root, path, parent, temp, *, call_id=None):
        # The write lock serializes this journal. Commit the exact candidate
        # name and both directory identities before creating the temp inode.
        if self.record["stage"] is not None:
            raise FileError("staging_cleanup_unconfirmed")
        self.record["stage"] = {"root": root_path, "rootId": directory_id(root), "path": path,
                                "parentId": directory_id(parent), "temp": temp}
        stage = self.record["stage"]
        stage["call_id"] = call_id
        try:
            self.save()
        except (SafetyError, OSError) as exc:
            raise FileError("staging_cleanup_unconfirmed") from exc
        try:
            yield
        finally:
            try:
                try:
                    _stat_at(parent, temp)
                except FileNotFoundError:
                    _sync_dir(parent)
                else:
                    raise FileError("staging_cleanup_unconfirmed")
                self.record["stage"] = None
                self.save()
            except (SafetyError, OSError) as exc:
                # The clear may have failed on either side of its own rename.
                # Keep the old obligation in memory until managed recovery.
                self.record["stage"] = stage
                raise FileError("staging_cleanup_unconfirmed") from exc

    def finish(self):
        if self.record["stage"] is None:
            self.record["drained"] = True
            self.save()
            return True
        return False

    def clear_if_absent(self):
        stage = self.record["stage"]
        if stage is not None:
            try:
                verify_absence(stage)
                self.record["stage"] = None
                self.save()
            except (FileError, SafetyError, OSError):
                self.record["stage"] = stage
                return False
        return True


def result_digest(value):
    import hashlib
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def send_result(origin, ticket, body, *, timeout=3):
    confirmed = document(origin + RECEIPT_PATH, timeout=timeout,
                         body=json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode(),
                         headers={"Content-Type": "application/json", "Authorization": "Bearer " + ticket})
    if confirmed != {"call_id": body["call_id"], "receiptSha256": result_digest(body["result"])}:
        raise SafetyError("File result unconfirmed")


def save_result(private, name, entry):
    # One prepared name per call. Even before rename a complete, synced record
    # can be recovered. A torn record cannot authenticate its own checksum.
    pending = ".preparing-" + name
    data = {**entry, "entrySha256": result_digest(entry)}
    fd = checked_file(private, pending, os.O_CREAT | os.O_EXCL | os.O_WRONLY, strict=True)
    with os.fdopen(fd, "w") as stream:
        json.dump(data, stream)
        stream.flush()
        os.fsync(fd)
    _sync_dir(private)
    rename_exclusive(private, pending, private, name)
    _sync_dir(private)


def validate_entry(entry, cred, name, *, prepared=False):
    if not isinstance(entry, dict):
        raise SafetyError("Invalid saved mutation receipt")
    fields = {"body", "ticket", "origin"}
    if "entrySha256" in entry:
        fields.add("entrySha256")
        if entry["entrySha256"] != result_digest({k:v for k,v in entry.items() if k != "entrySha256"}):
            raise SafetyError("Invalid mutation receipt checksum")
    elif prepared:
        raise SafetyError("Incomplete prepared receipt")
    body = entry.get("body")
    if (set(entry) != fields or not isinstance(body, dict) or entry["origin"] != cred["origin"]
            or body.get("instanceId") != cred["instanceId"] or body.get("deviceId") != cred["deviceId"]
            or name != f"file-result-{body.get('call_id')}.json" or not secret(entry["ticket"], "mc_")):
        raise SafetyError("Invalid saved mutation receipt")


def deliver_result(private, cred, name, *, timeout=3):
    entry = read_json(private, name, strict=True, limit=6 * FILE_FRAME_LIMIT)
    validate_entry(entry, cred, name)
    body = entry["body"]
    send_result(cred["origin"], entry["ticket"], body, timeout=timeout)
    _unlink_at(private, name)
    _sync_dir(private)


def finish_legacy_link(private, name):
    if _win.IS_WINDOWS:
        return
    # The old non-replacing publisher linked a private .publish-* inode to
    # its final name before unlinking the first name. Repair only that pair.
    st = os.stat(name, dir_fd=private, follow_symlinks=False)
    if (st.st_nlink != 2 or not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
            or stat.S_IMODE(st.st_mode) != 0o600):
        return
    with _scandir_at(private) as entries:
        for entry in entries:
            if re.fullmatch(r"\.publish-[a-f0-9]{24}", entry.name) and os.path.samestat(
                    st, entry.stat(follow_symlinks=False)):
                os.unlink(entry.name, dir_fd=private)
                os.fsync(private)
                return


def read_outbox(private, names, cred):
    # A two-link inode is admitted only for the exact R10 temp/final pair
    # found under this exclusively locked home. Other role files stay private.
    name = names[0]
    legacy = re.fullmatch(LEGACY_TEMP, name)
    if len(names) > 1 and not (len(names) == 2 and legacy and re.fullmatch(RESULT_NAME, names[1])):
        raise SafetyError("Ambiguous private receipt links")
    with os.fdopen(checked_file(private, name, strict=True, links=len(names)), "rb") as stream:
        limit = 6 * FILE_FRAME_LIMIT
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise SafetyError("Oversize private receipt")
    entry = json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs)
    # R10 publish wrote json.dump followed by a newline. Require the complete
    # encoding before inferring a destination from an anonymous private file.
    if legacy and (not isinstance(entry, dict) or set(entry) != {"body", "origin", "ticket"}
                   or raw != (json.dumps(entry) + "\n").encode()):
        raise SafetyError("Unidentified legacy publication")
    body = entry.get("body") if isinstance(entry, dict) else None
    if not isinstance(body, dict) or set(body) != BODY_FIELDS:
        raise SafetyError("Incomplete receipt binding")
    correlation(body)
    final = f"file-result-{body['call_id']}.json"
    if (not legacy and name.removeprefix(".preparing-") != final) or (len(names) == 2 and names[1] != final):
        raise SafetyError("Conflicting receipt name")
    validate_entry(entry, cred, final, prepared=name.startswith(".preparing-"))
    tool, result = body["tool"], body["result"]
    if (not identifier(body["workspaceId"]) or type(body["epoch"]) is not int or body["epoch"] < 1
            or type(body["workspaceRevision"]) is not int or body["workspaceRevision"] < 1
            or not re.fullmatch("[0-9a-f]{64}", body["taskSha256"])
            or any(datetime.fromisoformat(body[k]).utcoffset() != timedelta(0) for k in ("ackTime", "agentTime"))
            or tool not in SCHEMAS or tool in READ_TOOLS or not isinstance(result, dict)):
        raise SafetyError("Invalid receipt binding")
    result = redaction.redact_result(tool, result)
    entry["body"]["result"] = body["result"] = result
    # Check the closed result schema before sending anything. The service
    # independently checks the original arguments and every dispatch binding.
    args = {k: result[k] for k in ("path", "source") if k in result}
    for path in args.values():
        if not parts(path):
            raise SafetyError("Invalid receipt path")
    if tool == "write_file" and "operation" in result:
        if result["operation"] not in ("append", "rewrite"):
            raise SafetyError("Invalid receipt operation")
        args["mode"] = result["operation"]
    if not valid_result(tool, args, result):
        raise SafetyError("Invalid receipt result")
    return {k: entry[k] for k in ("body", "ticket", "origin")}


# This process exclusively owns the agent home. Live publishers hold only
# their own call, never a network-wide delivery lock.
_publishing = set()
_claim_lock = threading.Lock()

@contextmanager
def live_result(cid):
    with _claim_lock:
        if cid in _publishing:
            raise SafetyError('Duplicate live mutation')
        _publishing.add(cid)
    try:
        yield
    finally:
        with _claim_lock:
            _publishing.discard(cid)

def replay_results(private, cred, retry=None, stop=None):
    retry = {} if retry is None else retry
    # Index only small names and fingerprints. Payloads are read one at a
    # time. Inspect all candidates for conflicting outcomes before delivery.
    inodes = defaultdict(list)
    count = 0
    with os.scandir(private) as entries:
        for item in entries:
            if not (re.fullmatch(LEGACY_TEMP, item.name) or re.fullmatch(RESULT_NAME, item.name.removeprefix(".preparing-"))):
                continue
            try:
                st = item.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            if (not _owner_ok(st, links=(1, 2)) or st.st_size > 6 * FILE_FRAME_LIMIT):
                continue
            count += 1
            if count > 4096:
                raise SafetyError("Private receipt recovery limit exceeded")
            inodes[st.st_dev, st.st_ino].append(item.name)
    calls = defaultdict(list)
    for names in inodes.values():
        if stop and stop.is_set():
            return
        names.sort()  # R10 .publish- sorts before its linked final name
        try:
            entry = read_outbox(private, names, cred)
        except (SafetyError, FileError, ValueError, TypeError, RecursionError, OSError):
            audit("agent.result_unidentified")
            continue
        calls[entry["body"]["call_id"]].append((result_digest(entry), names))
    for cid in retry.keys() - calls.keys():
        retry.pop(cid)
    for cid, records in calls.items():
        if stop and stop.is_set():
            break
        with _claim_lock:
            if cid in _publishing:
                continue
        due, delay = retry.get(cid, (0, .5))
        if time.monotonic() < due:
            continue
        fingerprint, first = records[0]
        if any(key != fingerprint for key, _ in records):
            audit('agent.result_conflict', call_id=cid)
            continue
        try:
            entry = read_outbox(private, first, cred)
            if result_digest(entry) != fingerprint:
                raise SafetyError('Private receipt changed')
            send_result(cred['origin'], entry['ticket'], entry['body'], timeout=1)
            for _, names in records:
                for name in names:
                    _unlink_at(private, name)
            _sync_dir(private)
            retry.pop(cid, None)
            audit('agent.result_recovered', call_id=cid, epoch=entry['body']['epoch'])
        except (FileError, OSError, ValueError, TypeError, RecursionError) as exc:
            status = exc.status if isinstance(exc, EndpointRefused) else None
            audit('agent.result_unconfirmed', call_id=cid, status=status)
            retry[cid] = (time.monotonic() + delay, min(30, delay * 2))


def recover_results(private, cred, stop):
    retry = {}
    while not stop.is_set():
        try:
            replay_results(private, cred, retry, stop)
        except (FileError, SafetyError, OSError) as exc:
            audit('agent.result_recovery_pending', reason=type(exc).__name__)
        stop.wait(.5)


def verify_absence(stage):
    if not re.fullmatch(r"\.meadeo-[0-9a-f]{32}", stage["temp"]):
        raise SafetyError("Invalid pending staging name")
    with root_handle(stage["root"]) as root, target(root, stage["path"]) as (parent, _):
        if directory_id(root) != stage["rootId"] or directory_id(parent) != stage["parentId"]:
            raise SafetyError("Pending staging directory changed")
        try:
            _stat_at(parent, stage["temp"])
        except FileNotFoundError:
            _sync_dir(parent)
            return
        raise SafetyError("Pending staging file requires local reconciliation")


@contextmanager
def search_fence(private, *, verify=False):
    """The worker and rg inherit a shared lock until the OS closes both FDs."""
    try:
        import fcntl
    except ImportError:
        if verify and private is not None and exists(private, "search-workers.lock"):
            raise SafetyError("Search cleanup unconfirmed")
        yield ()
        return
    name = "search-workers.lock"
    if private is None or (verify and not exists(private,name)):
        yield ()
        return
    fd = checked_file(private,name,os.O_RDWR | (0 if verify else os.O_CREAT),strict=True)
    try:
        try:
            fcntl.flock(fd,(fcntl.LOCK_EX if verify else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SafetyError("Search cleanup unconfirmed") from None
        yield (fd,)
    finally:
        os.close(fd)


def deliver(private, cred):
    # Called only from the exclusive reconnect loop, before opening a socket.
    # The previous connection has invalidated its bindings and joined its jobs.
    finish_legacy_link(private, RECEIPT)
    with _scandir_at(private) as entries:
        if any(e.name.startswith('process-obligation-') for e in entries):
            raise SafetyError('Process cleanup unconfirmed; do not signal persisted PIDs')
    receipt = read_json(private, RECEIPT, strict=True)
    binding = {key: receipt[key] for key in ("instanceId", "deviceId", "epoch")}
    if (binding["deviceId"] != cred["deviceId"] or binding["instanceId"] != cred["instanceId"]
            or receipt["origin"] != cred["origin"] or not secret(receipt.get("ticket"), "mc_")
            or receipt["privateDirectory"] != directory_id(private)):
        raise SafetyError("Invalid cleanup receipt")
    with search_fence(private,verify=True):
        if receipt["stage"] is not None:
            verify_absence(receipt["stage"])
    reply = document(cred["origin"] + DRAIN_PATH, body=json.dumps(binding).encode(),
                     headers={"Content-Type": "application/json", "Authorization": "Bearer " + receipt["ticket"]})
    if reply != {**binding, "drained": True}:
        raise SafetyError("Cleanup receipt unconfirmed")
    _unlink_at(private, RECEIPT)
    _sync_dir(private)
    audit("agent.drain_delivered", managedRecovery=not receipt["drained"], **binding)


def verify_legacy_staging(path, expected, progress=None):
    """Scan under both role locks. Keep only one directory open, including for deep trees."""
    from contextlib import closing
    import sqlite3
    import stat
    from .file_tools import descend

    scanned = directories = 0
    try:
        # SQLite's unnamed temporary database spills the directory worklist to
        # disk and disappears on close/crash. A retry starts with fresh evidence.
        with root_handle(path) as root, closing(sqlite3.connect("")) as work:
            if directory_id(root) != expected:
                raise SafetyError("Legacy workspace root identity mismatch")
            work.execute("PRAGMA cache_size=-256")
            work.execute("CREATE TABLE dirs(path BLOB, inode TEXT, stamp INTEGER)")
            work.execute("INSERT INTO dirs VALUES(?,?,?)", (b"", str(expected[1]), os.fstat(root).st_ctime_ns))
            for check_only in (False, True):
                pos = 0
                while (row := work.execute("SELECT rowid,* FROM dirs WHERE rowid>? ORDER BY rowid LIMIT 1",
                                           (pos,)).fetchone()) is not None:
                    pos, relative, inode, stamp = row
                    components = relative.split(b"/") if relative else ()
                    with descend(root, components, expected[0]) as fd:
                        st = os.fstat(fd)
                        if str(st.st_ino) != inode or st.st_ctime_ns != stamp:
                            raise SafetyError("Legacy staging directory changed")
                        if check_only:
                            continue
                        directories += 1
                        with (os.scandir(_win.fd_path(fd)) if _win.IS_WINDOWS else os.scandir(fd)) as entries:
                            for entry in entries:
                                if re.fullmatch(r"\.meadeo-[0-9a-f]{32}", entry.name):
                                    raise SafetyError("Unreconciled staging name; cleanup unconfirmed")
                                st = entry.stat(follow_symlinks=False)
                                if stat.S_ISDIR(st.st_mode) and st.st_dev == expected[0]:
                                    child = os.path.join(relative, os.fsencode(entry.name))
                                    work.execute("INSERT INTO dirs VALUES(?,?,?)", (child, str(st.st_ino), st.st_ctime_ns))
                                scanned += 1
                                if progress and scanned % 1024 == 0:
                                    progress(scanned, directories)
                        if stamp != os.fstat(fd).st_ctime_ns:
                            raise SafetyError("Legacy staging directory changed")
            with root_handle(path) as current:
                if directory_id(current) != expected:
                    raise SafetyError("Legacy workspace root identity changed")
        return {"entriesChecked": scanned, "directoriesChecked": directories}
    except (FileError, OSError, sqlite3.Error) as exc:
        raise SafetyError("Could not verify legacy workspace staging") from exc
