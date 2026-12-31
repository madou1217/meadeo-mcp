"""Durable device information calls. Mutations share the caller's write transaction."""
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import uuid

from ..agent_protocol import CORRELATION, correlation, valid_info
from ..workspace_tools import SCHEMAS, READ_TOOLS, permission, valid_result
from ..security import SafetyError
from .. import redaction
from . import info_history, m16
from .resources import ACTIVE_GRANTS, Scope, canonical_tenant

RECORD = """SELECT c.actor, c.device_id, c.revision, d.*
    FROM calls c JOIN call_details d ON d.call_id=c.call_id"""
TRANSITIONS = {
    "queued": {"dispatching", "failed"},
    "dispatching": {"dispatched", "reconciling", "failed"},
    "dispatched": {"acknowledged", "reconciling"},
    "acknowledged": {"succeeded", "failed", "reconciling"},
    "reconciling": {"unknown"},
}


def encode(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True)


def digest(obj):
    return hashlib.sha256(encode(obj).encode()).hexdigest()


def record(db, cid):
    return db.execute(RECORD + " WHERE c.call_id=?", (cid,)).fetchone()


INFO_CONFLICT = info_history.CONFLICT


def note_info_conflict(db, row, receipt_sha, lookup_epoch):
    if not db.in_transaction or row['tool'] != 'get_device_info' or row['state'] not in ('unknown','reconciling'):
        raise SafetyError('Invalid info receipt conflict')
    if row['error'] != INFO_CONFLICT:
        db.execute("UPDATE call_details SET state='reconciling',error=? WHERE call_id=?", (INFO_CONFLICT,row['call_id']))
        event(db,row['call_id'],row['revision'],'reconciling',
              {'error':INFO_CONFLICT,'lookupEpoch':lookup_epoch,
               **({'receiptSha256':receipt_sha} if receipt_sha else {'conflict':'dispatch_binding'})})


def migrate_v4_revisions(db):
    """Recognize only histories emitted by the V4 writer. Leave M1 placeholder rows alone."""
    def check(ok):
        if not ok:
            raise SafetyError("Cannot establish execution revision of V4 call")

    check(not db.execute("""SELECT 1 FROM call_event_details x LEFT JOIN call_details d USING(call_id)
                            WHERE d.call_id IS NULL LIMIT 1""").fetchone())
    for (cid,) in db.execute("SELECT call_id FROM call_details"):
        row = record(db, cid)
        check(row is not None)
        history = db.execute("""SELECT e.*, x.detail FROM events e LEFT JOIN call_event_details x USING(call_id,seq)
                                WHERE e.call_id=? ORDER BY e.seq""", (cid,))
        state, seq, bound = None, 0, False
        for seq, item in enumerate(history, 1):
            check(item["seq"] == item["revision"] == seq and item["detail"] is not None)
            detail = json.loads(item["detail"])
            action = item["type"]
            check(isinstance(detail, dict))
            if state is None:
                check(action == "queued" and detail == {"requestId": row["request_id"]})
            else:
                check(action in TRANSITIONS.get(state, ()) and (action != "failed" or state == "queued"))
            if action in ("dispatching", "dispatched", "acknowledged", "succeeded"):
                bound = True
                check(row["epoch"] and row["message_id"] and row["wire_revision"] == 1)
                check((detail.get("epoch"), detail.get("messageId"), detail.get("wireRevision"))
                      == (row["epoch"], row["message_id"], 1))
            if action == "succeeded":
                check(isinstance(row["result"], str))
                result = json.loads(row["result"])
                check(valid_info(result) and digest(result) == detail.get("resultSha256"))
            state = action
        check(seq > 0 and seq == row["revision"] and state == row["state"])
        check(bound or all(row[key] is None for key in ("epoch", "message_id", "wire_revision")))
        db.execute("""INSERT INTO call_v4_revisions
                      SELECT call_id,seq,4,?,revision FROM events WHERE call_id=?""", (row["revision"], cid))
        db.execute("UPDATE events SET revision=1 WHERE call_id=?", (cid,))
        db.execute("UPDATE calls SET revision=1 WHERE call_id=?", (cid,))


def event(db, cid, revision, action, detail):
    if not db.in_transaction:
        raise SafetyError("Call event requires a transaction")
    seq = db.execute("SELECT coalesce(max(seq),0)+1 FROM events WHERE call_id=?", (cid,)).fetchone()[0]
    db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
               (cid, seq, revision, action, datetime.now(timezone.utc).isoformat(timespec="microseconds")))
    db.execute("INSERT INTO call_event_details VALUES(?,?,?)", (cid, seq, encode(detail)))
    from .observability import call_event
    call_event(db, cid, seq, action)


def process_final(db, service, binding, result, stamp):
    """Only an existing route on the original, still-authorized registration can accept metadata."""
    from .resources import DEVICES, service_key
    cid = result['start_call_id']
    row = record(db, cid)
    if (not row or row['tool'] != 'start_process' or row['permission'] != 'exec'
            or row['device_id'] != binding['deviceId'] or row['epoch'] != binding['epoch']
            or not row['result'] or row['instance_id'] != service.instance or row['issuer'] != service.settings.issuer):
        return False
    device = db.execute(DEVICES + ' AND p.tenant=? AND d.device_id=? AND c.epoch=? AND d.owner=?',
                        (*service_key(service), row['tenant'], row['device_id'], row['epoch'], row['actor'])).fetchone()
    if not device or not db.execute(f"""SELECT 1 FROM ({ACTIVE_GRANTS}) WHERE workspace_id=? AND generation=?
        AND device_id=? AND instance_id=? AND issuer=? AND owner=? AND subject=? AND manager=?
        AND instr(','||permissions||',', ',exec,')>0""", (row['workspace_id'], row['workspace_revision'],
        row['device_id'], service.instance, row['issuer'], device['owner'], row['actor'], device['issued_by'])).fetchone():
        return False
    keys = ('session_id', 'pid', 'pgid', 'uid', 'started_at')
    route = db.execute('SELECT * FROM process_routes WHERE start_call=?', (cid,)).fetchone()
    if not route or any(route[k] != result[k] for k in keys):
        raise SafetyError('Process identity differs from the start route')
    from .start_receipts import final_fact
    final_fact(db,row,result,stamp,validate_only=False)
    from . import m9
    m9.observe_process_final(db, row, result, stamp)
    return True


def accept(db, service, ref, actor, rid, rpc_id, arguments, tool="get_device_info", call_id=None):
    if not db.in_transaction or ref.scope not in (Scope.DEVICE, Scope.WORKSPACE):
        raise SafetyError("Device call requires a transaction and a device binding")
    from .oauth import Refusal
    from .maintenance import admit
    admit(db)
    if db.execute("SELECT 1 FROM config WHERE key='diagnostic_capacity' AND value='exhausted'").fetchone():
        raise Refusal(503, "diagnostic_capacity_exhausted")
    if getattr(getattr(service, "observability", None), "errors", 0):
        raise Refusal(503, "diagnostic_persistence_unavailable")
    ref.authorize(db, service, actor)
    cid = call_id or uuid.uuid4().hex
    if not isinstance(cid, str) or len(cid) != 32:
        raise SafetyError("Invalid call identifier")
    tenant = canonical_tenant(actor)
    db.execute("INSERT INTO calls(call_id,actor,device_id,revision,tenant) VALUES(?,?,?,1,?)",
               (cid, actor.subject, ref.device, tenant))
    if ref.scope == Scope.DEVICE:
        if tool != "get_device_info":
            raise SafetyError("Invalid device tool")
        db.execute("""INSERT INTO call_details(call_id,instance_id,issuer,tool,state,request_id,rpc_id,
                   request_digest,tenant) VALUES(?,?,?,?,'queued',?,?,?,?)""",
                   (cid, service.instance, ref.issuer, tool, rid, encode(rpc_id), digest(arguments), tenant))
    else:
        if tool not in SCHEMAS or ref.permission != permission(tool):
            raise SafetyError("Invalid workspace tool binding")
        db.execute("""INSERT INTO call_details(call_id,instance_id,issuer,tool,state,request_id,rpc_id,request_digest,
                   workspace_id,permission,workspace_revision,tenant) VALUES(?,?,?,?,'queued',?,?,?,?,?,?,?)""",
                   (cid, service.instance, ref.issuer, tool, rid, encode(rpc_id), digest(arguments),
                    ref.workspace, ref.permission, ref.workspace_revision, tenant))
    event(db, cid, 1, "queued", {"requestId": rid})
    return record(db, cid)


def transition(db, cid, state, *, binding=None, ids=None, result=None, error=None, agent_time=None, receipt_binding=None, receipt_digest=None, stdin_ack=None, start_ack=None, create_route=True, info_receipt=None, confirmation_required=False, delivery=None):
    """Append an observation of the current execution under the writer lock."""
    if not db.in_transaction:
        raise SafetyError("Call transition requires a transaction")
    previous = record(db, cid)
    if isinstance(result, dict) and previous is not None:
        result = redaction.redact_result(previous["tool"], result)
    late = (receipt_digest is not None and previous and previous["permission"] == "write"
            and previous["state"] == "reconciling" and state in ("succeeded", "failed", "reconciling"))
    if info_receipt is not None:
        if (not previous or previous["tool"] != "get_device_info" or previous["state"] not in ("reconciling", "unknown")
                or state != "succeeded" or receipt_digest is not None):
            raise SafetyError("Invalid reconciliation transition")
        late = True
    if start_ack is not None:
        if (not previous or previous['tool']!='start_process' or previous['permission']!='exec'
                or not agent_time or not isinstance(result,dict) or state not in ('succeeded','failed')
                or previous['result'] is not None):
            raise SafetyError('Invalid start settlement')
        late = previous['state']=='reconciling'
    if stdin_ack is not None:
        if (not previous or previous['tool'] != 'interact_with_process' or previous['permission'] != 'exec'
                or not agent_time or not isinstance(result, dict) or 'writtenBytes' not in result
                or state not in ('succeeded','failed') or previous['result'] is not None):
            raise SafetyError('Invalid stdin settlement')
        late = previous['state'] == 'reconciling'
    if not previous or (not late and state not in TRANSITIONS.get(previous["state"], ())):
        raise SafetyError("Invalid call transition")
    if previous["error"] == "publication_unconfirmed":
        raise SafetyError("Cannot discard an observed publication")
    if previous["state"] == "queued":
        from . import offline
        entry = offline.entry(db, cid)
        if entry:
            if state == "dispatching" and entry[0] <= datetime.now(timezone.utc).timestamp():
                from .resources import DeviceError
                raise DeviceError("offline_expired")
            db.execute("DELETE FROM offline_calls WHERE call_id=?", (cid,))
    wire = {}
    if confirmation_required:
        if state not in ('dispatching', 'succeeded') or previous['tool'] != 'get_device_info':
            raise SafetyError('Invalid info confirmation requirement')
        wire['infoConfirmationRequired'] = True
    if receipt_binding is not None:
        if state != "dispatching" or previous["permission"] != "write":
            raise SafetyError("Invalid recoverable dispatch")
        wire["receiptBinding"] = receipt_binding
    partial = state == "reconciling" and result is not None
    if (error == "publication_unconfirmed") != partial:
        raise SafetyError("Publication evidence required")
    if partial and ((not late and previous["state"] != "acknowledged") or previous["permission"] != "write"
                    or error != "publication_unconfirmed"):
        raise SafetyError("Invalid publication receipt")
    receipt_error = partial or (state == "failed" and (late or previous["state"] == "acknowledged"))
    if delivery is not None:
        if delivery != "not_sent" or state != "failed" or not error:
            raise SafetyError("Invalid delivery disposition")
        if binding is not None or ids is not None:
            if (not binding or not ids or previous["state"] != "dispatching"
                    or previous["message_id"] != ids.get("messageId")
                    or previous["epoch"] != binding.get("epoch") or previous["wire_revision"] != ids.get("revision")
                    or ids.get("call_id") != cid or ids.get("requestId") != previous["request_id"]
                    or binding.get("deviceId") != previous["device_id"]):
                raise SafetyError("Invalid unsent call binding")
            wire.update(delivery="not_sent", messageId=ids["messageId"], epoch=binding["epoch"],
                        requestId=ids["requestId"])
        else:
            if previous["state"] != "queued" or previous["message_id"] is not None:
                raise SafetyError("Invalid unsent delivery binding")
            wire.update(delivery="not_sent", requestId=previous["request_id"])
    if receipt_error or state in ("dispatching", "dispatched", "acknowledged", "succeeded"):
        if (not binding or not ids or binding["deviceId"] != previous["device_id"] or ids["call_id"] != cid
                or ids["requestId"] != previous["request_id"] or ids["revision"] != previous["revision"]):
            raise SafetyError("Invalid call binding")
        wire.update(messageId=ids["messageId"], epoch=binding["epoch"])
        if state == "dispatching":
            db.execute("UPDATE call_details SET message_id=?, epoch=?, wire_revision=? WHERE call_id=?",
                       (wire["messageId"], wire["epoch"], ids["revision"], cid))
        elif (wire["messageId"], wire["epoch"], ids["revision"]) != (
                previous["message_id"], previous["epoch"], previous["wire_revision"]):
            raise SafetyError("Device receipt differs from dispatch")
    if state == "succeeded" or receipt_error:
        if previous["tool"] == "get_device_info" and (receipt_error or not valid_info(result)):
            raise SafetyError("Invalid device result")
        if previous["workspace_id"] and (not isinstance(result, dict) or receipt_error != ("code" in result)
                                         or result.get("code") != error):
            raise SafetyError("Invalid file receipt")
        if previous["workspace_id"]:
            wire.update({k: result[k] for k in ("beforeSha256", "afterSha256", "beforeBytes", "afterBytes",
                                                "operation", "matchCount") if k in result})
        if result is None:
            raise SafetyError("Invalid device result")
        wire["resultSha256"] = digest(result)
    elif result is not None:
        raise SafetyError("Unexpected call result")
    if error:
        wire["error"] = error
    if receipt_digest is not None:
        wire["fileReceiptSha256"] = receipt_digest
    if info_receipt is not None:
        wire["reconciliation"] = info_receipt
    if stdin_ack is not None:
        wire['stdinAckTime'] = stdin_ack
    if agent_time is not None:
        wire["agentTime"] = agent_time
    # V6+ reserves call_details.result for terminal receipts. The authenticated
    # observation belongs to the reconciling event, in this same transaction.
    if partial:
        wire["publicationReceipt"] = result
        result = None
    if previous['permission']=='exec' and result is not None:
        result = {k:v for k,v in result.items() if k not in ('stdout','stderr')}
        wire['resultSha256'] = digest(result)
        wire.update({k:result[k] for k in ('session_id','process_state','exit_code','signal','group_gone') if k in result})
        if previous['tool']=='start_process' and 'session_id' in result and create_route:
            if result['start_call_id']!=cid:
                raise SafetyError('Process start correlation mismatch')
            db.execute('INSERT INTO process_routes VALUES(?,?,?,?,?,?)',
                       (result['session_id'],cid,result['pid'],result['pgid'],result['uid'],result['started_at']))
    db.execute("UPDATE call_details SET state=?,result=?,error=? WHERE call_id=?",
               (state, encode(result) if result is not None else None, error, cid))
    if previous["tool"] == "start_search" and state == "succeeded":
        db.execute("INSERT INTO search_routes VALUES(?,?)", (result["search_id"], cid))
    event(db, cid, previous["revision"], state, wire)
    if previous["tool"] in ("start_process", "interact_with_process", "kill_process"):
        from . import m9
        m9.observe_process_result(db, cid, previous["tool"], state, result, error)
    m16.after_call_transition(db, cid, state, error=error, result=result, tool=previous["tool"])
    from .observability import refresh_side_effect
    refresh_side_effect(db,cid)
    return record(db, cid)


def checked_file_receipt(db, instance, ticket, body):
    """Authenticate an observation without mutating its call or the grant."""
    from .identity import digest as ticket_digest
    from .oauth import Refusal
    from . import workspace_roots

    fields = {"instanceId", "deviceId", "epoch", "tool", "workspaceId", "workspaceRevision",
              "taskSha256", "ackTime", "agentTime", "result"}
    if set(body) != fields | CORRELATION or not isinstance(body["call_id"], str):
        raise Refusal(400, "invalid_receipt")
    row = record(db, body["call_id"])
    event_row = db.execute("""SELECT x.detail FROM events e JOIN call_event_details x USING(call_id,seq)
        WHERE e.call_id=? AND e.type='dispatching' AND e.revision=?""", (body["call_id"], row["revision"] if row else 0)).fetchone()
    authority = json.loads(event_row[0]).get("receiptBinding") if event_row else None
    if not authority or row["error"] == "dispatch_not_sent" or not hmac.compare_digest(authority["ticketSha256"], ticket_digest(ticket).hex()):
        raise Refusal(401, "invalid_receipt_ticket")
    ids = correlation(body)
    expected = {"instanceId": instance, "deviceId": row["device_id"], "epoch": row["epoch"],
                "tool": row["tool"], "workspaceId": row["workspace_id"], "workspaceRevision": row["workspace_revision"],
                "taskSha256": authority["taskSha256"], "messageId": row["message_id"],
                "revision": row["wire_revision"], "requestId": row["request_id"]}
    result = body["result"]
    result = redaction.redact_result(row["tool"], result) if row is not None else result
    if (row["instance_id"] != instance or row["permission"] != "write"
            or any(body[k] != v or type(body[k]) is not type(v) for k, v in expected.items())
            or not valid_result(row["tool"], authority["arguments"], result)):
        raise Refusal(409, "receipt_binding_mismatch")
    try:
        for key in ("ackTime", "agentTime"):
            if datetime.fromisoformat(body[key]).utcoffset() != timedelta(0):
                raise ValueError
    except (TypeError, ValueError):
        raise Refusal(400, "invalid_receipt_time") from None
    return row, ids, result


def receipt_generation(db, service, row):
    """A replay may settle its call but cannot retire a different grant."""
    from .resources import DEVICES, service_key
    device = db.execute(DEVICES + ' AND p.tenant=? AND d.device_id=? AND c.epoch=? AND d.owner=?',
                        (*service_key(service), row['tenant'], row['device_id'],row['epoch'],row['actor'])).fetchone()
    return device and db.execute(f"""SELECT 1 FROM ({ACTIVE_GRANTS}) WHERE workspace_id=? AND generation=?
        AND instance_id=? AND issuer=? AND owner=? AND subject=? AND device_id=? AND manager=?
        AND instr(','||permissions||',', ',write,')>0""", (row['workspace_id'],row['workspace_revision'],
        service.instance,service.settings.issuer,row['actor'],row['actor'],row['device_id'],device['issued_by'])).fetchone()


def accept_file_receipt(db, service, ticket, body):
    from .oauth import Refusal
    from . import workspace_roots
    row, ids, result = checked_file_receipt(db, service.instance, ticket, body)
    error = result.get("code")
    state = ("reconciling" if error == "publication_unconfirmed" else "failed") if error else "succeeded"
    cid = ids["call_id"]
    binding = {"deviceId": body["deviceId"], "epoch": body["epoch"]}
    if row["state"] in ("succeeded", "failed") or row["error"] == "publication_unconfirmed":
        last, = db.execute("SELECT detail FROM call_event_details WHERE call_id=? ORDER BY seq DESC LIMIT 1",
                           (cid,)).fetchone()
        detail = json.loads(last)
        if (row["state"] != state or detail.get("resultSha256") != digest(result)
                or detail.get("fileReceiptSha256") != digest(body)):
            raise Refusal(409, "conflicting_receipt")
        return False
    if row["state"] == "dispatching":
        transition(db, cid, "dispatched", binding=binding, ids=ids, agent_time=body["ackTime"])
    if row["state"] in ("dispatching", "dispatched"):
        transition(db, cid, "acknowledged", binding=binding, ids=ids, agent_time=body["ackTime"])
    transition(db, cid, state, binding=binding, ids=ids, result=result, error=error,
               agent_time=body["agentTime"], receipt_digest=digest(body))
    if error == "workspace_reregistration_required":
        # An older epoch can settle the original write but cannot certify the
        # current directory. Leave its unique crash guard until a live rebind
        # proves the same generation (or management retires that authority).
        if not receipt_generation(db, service, row):
            return True
        workspace_roots.invalidate(db, row['workspace_id'])
    db.execute('DELETE FROM observation_guards WHERE workspace_id=? AND generation=? AND device_id=? '
               'AND epoch=? AND message_id=? AND request_id=?', (row['workspace_id'],row['workspace_revision'],
               row['device_id'],row['epoch'],'write:'+ids['messageId'],ids['requestId']))
    return True


def snapshot(row, *, with_result=True):
    result = json.loads(row["result"]) if with_result and row["result"] is not None else None
    if result is not None:
        result = redaction.redact_result(row["tool"], result)
    binding = ({"workspaceId": row["workspace_id"], "permission": row["permission"],
                "workspaceRevision": row["workspace_revision"]} if row["workspace_id"] else {})
    return {**binding, "call_id": row["call_id"], "tool": row["tool"], "deviceId": row["device_id"],
            "requestId": row["request_id"], "rpcId": json.loads(row["rpc_id"]),
            "state": row["state"], "revision": row["revision"], "messageId": row["message_id"],
            "epoch": row["epoch"], "result": result,
            "resultSha256": digest(result) if result is not None else None, "error": row["error"]}


def visible_snapshot(db, actor, row):
    item = _visible_snapshot(db, actor, row)
    from . import m9
    return m9.project_call(db, row, item)


def _visible_snapshot(db, actor, row):
    """Project at read time, including receipts persisted by previous versions."""
    if row['tool'] == 'get_device_info':
        reason = (INFO_CONFLICT if row['error'] == INFO_CONFLICT else
                  info_history.check(db, row) if row['state'] == 'succeeded' else None)
        if reason:
            return {**snapshot(row, with_result=False), 'state':'reconciling', 'error':reason,
                    'nextAction':'manual_review_no_replay'}
    item = snapshot(row)
    if row['tool']=='start_process' and row['permission']=='exec':
        stored=item['result'] or {}
        if 'session_id' in stored and not db.execute('SELECT 1 FROM process_routes WHERE start_call=? AND session_id=?',
                                                    (row['call_id'],stored['session_id'])).fetchone():
            # An old dispatch settled internally without a usable original
            # route. Do not project its identity, either here or in event pages.
            item.update(result=None,resultSha256=None,error='process_session_lost',terminalObservation='unconfirmed')
            return item
        final=db.execute("""SELECT x.detail FROM events e JOIN call_event_details x USING(call_id,seq)
            WHERE e.call_id=? AND e.type='process_final'""",(row['call_id'],)).fetchone()
        if final:
            item['processFinal']=redaction.redact_result("start_process", json.loads(final[0]))
            item['terminalObservation'] = 'confirmed'
        elif (item['result'] or {}).get('process_state') == 'running':
            # This is the original start receipt, not a current liveness assertion.
            item['terminalObservation'] = 'unconfirmed'
    if row["state"] == "reconciling" and row["error"] == "publication_unconfirmed":
        evidence = db.execute("""SELECT x.detail FROM events e JOIN call_event_details x USING(call_id,seq)
            WHERE e.call_id=? AND e.revision=? AND e.type='reconciling' ORDER BY e.seq DESC LIMIT 1""",
            (row["call_id"], row["revision"])).fetchone()
        detail = json.loads(evidence[0]) if evidence else {}
        receipt = detail.get("publicationReceipt")
        if (not isinstance(receipt, dict) or receipt.get("code") != row["error"]
                or digest(receipt) != detail.get("resultSha256")
                or (detail.get("messageId"), detail.get("epoch")) != (row["message_id"], row["epoch"])):
            raise SafetyError("Missing or inconsistent publication evidence")
        item.update(result=receipt, resultSha256=detail["resultSha256"])
    if row["state"] in ("reconciling", "unknown"):
        item["nextAction"] = "manual_review_no_replay"
    result = item["result"]
    if not row["workspace_id"] or result is None:
        return item
    if row['tool'] == 'interact_with_process' and (actor.subject != row['actor'] or 'process:exec' not in actor.scopes):
        item.update(result=None, resultSha256=None, error='process_effect_redacted' if item['error'] else None)
        return item
    if row["permission"] == "exec":
        # Shell output is never made available merely by holding files:read.
        return item
    if actor.subject == row["actor"] and "files:read" in actor.scopes:
        readable = db.execute("""SELECT 1 FROM workspaces WHERE workspace_id=? AND status='active'
            AND subject=? AND instr(','||permissions||',', ',read,')>0""",
            (row["workspace_id"], actor.subject)).fetchone()
        if readable:
            return item
    if row["permission"] == "write" and "code" in result:
        code = result["code"] if result["code"] in ("permission_denied", "publication_unconfirmed") else "file_change_refused"
        projected = {"code": code}
        item.update(result=projected, resultSha256=digest(projected), error=code)
        return item
    allowed = {"code", "path", "source", "operation", "beforeBytes", "afterBytes",
               "beforeSha256", "afterSha256", "matchCount"}
    if result.keys() <= allowed:
        return item
    projected = {k: v for k, v in result.items() if k in allowed}
    projected["contentRedacted"] = True
    item.update(result=projected, receiptSha256=item["resultSha256"], resultSha256=digest(projected))
    return item


def recover_unconfirmed(db):
    # The service owns the instance lock. A restarted M4 channel cannot replay an authenticated result.
    queued = db.execute(RECORD + " WHERE d.state='queued'").fetchall()
    for row in queued:
        cid = row["call_id"]
        if db.execute("SELECT 1 FROM call_queue WHERE call_id=? AND state='queued'", (cid,)).fetchone():
            # M16 queued calls were never dispatched. They stay queued across a
            # restart and are re-validated by the queue worker and lease reconcile.
            continue
        history = db.execute("""SELECT e.seq,e.revision,e.type,x.detail FROM events e
                                LEFT JOIN call_event_details x USING(call_id,seq)
                                WHERE e.call_id=? ORDER BY e.seq LIMIT 2""", (cid,)).fetchall()
        if (any(row[key] is not None for key in ("epoch", "message_id", "wire_revision", "result", "error"))
                or len(history) != 1 or tuple(history[0]) != (
                    1, row["revision"], "queued", encode({"requestId": row["request_id"]}))):
            raise SafetyError("Cannot establish that queued call was never dispatched")
        from . import offline
        if not offline.entry(db, cid):
            transition(db, cid, "failed", error="restart_before_first_dispatch")
    from . import offline
    offline.expire(db)
    pending = db.execute("""SELECT call_id FROM call_details
                            WHERE state IN ('dispatching','dispatched','acknowledged')""").fetchall()
    for (cid,) in pending:
        transition(db, cid, "reconciling", error="restart_without_confirmed_result")


def read(db, service, actor, cid=None, *, admin=False, after="", limit=100, blocked=None, depend=None, context=None, management=False, workspace=None):
    from .resources import principal, service_key
    from .oauth import Refusal
    from ..oauth import CALL_SCOPE,ADMIN_SCOPE
    required_scope=ADMIN_SCOPE if admin and actor and ADMIN_SCOPE in actor.scopes else CALL_SCOPE
    if actor and required_scope not in actor.scopes:
        refusal = Refusal(403, "Insufficient scope")
        refusal.required_scope = required_scope
        raise refusal
    principal(service, actor, required_scope, admin or management)
    if blocked is None:
        blocked = service.channels.disclosure_blocked
    sql = RECORD + f""" JOIN devices v ON v.device_id=c.device_id
        JOIN device_channels ch ON ch.device_id=v.device_id JOIN pairings p ON p.grant_id=ch.grant_id
        WHERE ch.revoked=0 AND p.status='consumed' AND d.instance_id=p.instance_id AND d.issuer=p.issuer
        AND p.instance_id=? AND p.origin=? AND p.issuer=? AND v.owner=p.owner AND c.actor=v.owner
        AND p.tenant=? AND c.tenant=? AND d.tenant=?
        AND ((d.workspace_id IS NULL AND d.tool='get_device_info') OR EXISTS (
            SELECT 1 FROM ({ACTIVE_GRANTS}) w WHERE w.workspace_id=d.workspace_id
            AND w.instance_id=d.instance_id AND w.issuer=d.issuer AND w.device_id=c.device_id
            AND w.owner=c.actor AND w.subject=c.actor AND w.manager=p.issued_by
            AND d.workspace_revision BETWEEN w.generation AND w.revision
            AND instr(','||w.permissions||',', ','||d.permission||',')>0))"""
    sql += " AND p.issued_by=?" if admin else " AND c.actor=?"
    tenant = canonical_tenant(actor)
    args = (*service_key(service), tenant, tenant, tenant, actor.subject)
    if workspace is not None:
        sql += " AND d.workspace_id=?"
        args += (workspace,)
    if not admin and not management:
        sql += " AND (d.workspace_id IS NULL OR d.permission IN (?,?,?))"
        args += ("read" if "files:read" in actor.scopes else "", "write" if "files:write" in actor.scopes else "",
                 "exec" if "process:exec" in actor.scopes else "")
    if context is not None:
        ctx, target = context
        if management:
            try:target=m16.context_target(db,ctx,actor)
            except m16.ContextError:raise Refusal(404,'call_not_found') from None
        if target is None:
            raise Refusal(403, "target_not_confirmed")
        # Cross-conversation calls with a valid identity are indistinguishable
        # from absent calls; target authorization failures are explicit 403s.
        if cid is not None:
            state, detail = m16.call_scope(db, service, ctx, target, actor, cid, management_read=management)
            if state == "missing":
                raise Refusal(404, "call_not_found")
            if state == "resource_forbidden":
                raise Refusal(403, detail or "target_authorization_changed")
        filter_sql, filter_args = m16.context_filter_sql(ctx, target)
        sql += " AND " + filter_sql
        args += tuple(filter_args)
    def disclose(row):
        if depend is not None:
            depend(row["device_id"])
            if row["workspace_id"] is not None:
                depend(row["workspace_id"])
                depend((row["workspace_id"], row["workspace_revision"]))
        return visible_snapshot(db, actor, row)

    if cid is not None:
        row = db.execute(sql + " AND c.call_id=?", (*args, cid)).fetchone()
        if not row or blocked(row["workspace_id"], row["workspace_revision"]):
            raise Refusal(404, "call_not_found")
        return disclose(row)
    # Filter before LIMIT: a page of hidden calls must not end the history
    # of another, still-authorized workspace. Never emit a hidden ID as cursor.
    db.create_function("disclosure_blocked", 2, blocked)
    rows = db.execute(sql + " AND c.call_id>? AND NOT disclosure_blocked(d.workspace_id,d.workspace_revision)"
                      " ORDER BY c.call_id LIMIT ?", (*args, after, limit+1))
    page, size = [], 0
    for row in rows:
        if blocked(row["workspace_id"], row["workspace_revision"]):
            continue
        item = disclose(row)
        # RPC encodes both structuredContent and its escaped text representation.
        size += len(encode(encode(item)))
        if len(page) == limit or size > 768 * 1024:
            return {"calls": page, "nextCursor": page[-1]["call_id"], "hasMore": True}
        page.append(item)
    return {"calls": page, "nextCursor": None, "hasMore": False}


def event_page(db, service, actor, cid, after, limit, *, blocked=None, depend=None, context=None, admin=True):
    from .oauth import Refusal
    visible = read(db, service, actor, cid, admin=admin, blocked=blocked, depend=depend, context=context, management=True)
    first, last = db.execute("SELECT min(seq),max(seq) FROM events WHERE call_id=?", (cid,)).fetchone()
    if first is None:
        raise SafetyError("Durable call is missing its history")
    if after < first - 1:
        refusal = Refusal(410, "event_history_truncated")
        refusal.details = {"call_id": cid, "earliestSeq": first, "after": after, "truncated": True}
        raise refusal
    rows = db.execute("""SELECT e.seq,e.revision,e.type,e.server_time,x.detail FROM events e
                         JOIN call_event_details x USING(call_id,seq)
                         WHERE e.call_id=? AND e.seq>? ORDER BY e.seq LIMIT ?""", (cid, after, limit)).fetchall()
    events = []
    withheld = visible['tool'] == 'get_device_info' and visible['error'] in (INFO_CONFLICT,info_history.INCOMPLETE,info_history.PENDING)
    for r in rows:
        state = 'reconciling' if withheld and r['type'] in ('succeeded', 'info_confirmation') else r['type']
        detail = ({'error':visible['error']} if state == 'reconciling' else {}) if withheld else json.loads(r['detail'])
        kind = state
        if r['type'] == 'info_confirmation':
            kind = 'info_confirmation'
            if not withheld and visible['state'] == 'succeeded' and detail.get('outcome') == 'confirmed':
                state, detail = 'succeeded', {'outcome': 'confirmed'}
            else:
                state = 'reconciling'
                detail = {'error': visible['error']} if visible['error'] else {}
        item = {'call_id':cid, 'seq':r['seq'], 'revision':r['revision'], 'type':kind, 'state':state,
                'serverTime':r['server_time'], 'detail':detail}
        events.append(item)
        if visible.get("workspaceId"):
            # Historical event details may only carry correlation and change metadata.
            allowed = {"requestId", "messageId", "epoch", "wireRevision", "agentTime", "resultSha256",
                       "beforeBytes", "afterBytes", "beforeSha256", "afterSha256", "operation", "matchCount", "error"}
            if visible['permission']=='exec':
                allowed.update(('session_id','pid','pgid','uid','process_state','exit_code','signal','group_gone','code'))
                allowed.update(('controlId','action','expectedRevision','taskRevision','lineageId','executionId',
                                'callId','newRevision','newCallId','initiator','conversation','targetVersion',
                                'capability','outcome','reason','requestedAt','ackedAt','confirmedAt','state',
                                'groupState','signals','unrecoverableReason','replacedCallIds','preservedCallIds',
                                'redoScope','outputBoundary','outputSnapshots','receiptOutcome','receiptCode',
                                'blocker','blockerReason'))
            item["detail"] = {k: v for k, v in item["detail"].items() if k in allowed}
            if (visible['tool'] in ('interact_with_process','start_process') and visible['result'] is None
                    and not item['type'].startswith('control.') and item['type'] != 'revision.bound'):
                item['detail'] = {k:v for k,v in item['detail'].items() if k in ('requestId','messageId','epoch','agentTime')}
            if (item["state"] in ("failed", "reconciling") and "resultSha256" in item["detail"]
                    and visible["permission"] == "write" and visible["result"] is not None):
                # Management event readers see the same projected failure as
                # the management result API, including for pre-upgrade events.
                for key in ("beforeBytes", "afterBytes", "beforeSha256", "afterSha256", "matchCount", "operation"):
                    if key not in visible["result"]:
                        item["detail"].pop(key, None)
                item["detail"].update(error=visible["error"], resultSha256=visible["resultSha256"])
            if "receiptSha256" in visible and "resultSha256" in item["detail"]:
                item["detail"]["receiptSha256"] = item["detail"].pop("resultSha256")
        if item["type"] in ("acknowledged", "succeeded") or "agentTime" in item["detail"]:
            item["source"] = "agent" if item["detail"].get("agentTime") else "server_observed_receipt"
        else:
            item["source"] = "server"
    cursor = events[-1]["seq"] if events else after
    if [event["seq"] for event in events] != list(range(after + 1, min(after + limit, last) + 1)):
        raise SafetyError("Incomplete call event history")
    more = cursor < last
    return {"call_id": cid, "after": after, "events": events, "nextAfter": cursor, "earliestSeq": first,
            "latestSeq": last, "hasMore": more, "truncated": more, "reason": "limit" if more else None}
