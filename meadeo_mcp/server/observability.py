"""Private diagnostic projections of committed execution; never a recovery ledger.

Calls/events/receipts remain authoritative. Retention only deletes this module's
projections. Diagnostic identifiers are keyed, domain-separated pseudonyms.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import stat
import threading
import time

from ..redaction import redact_text
from ..security import SafetyError

DEFAULTS = dict(logDays=7, logBytes=64*1024*1024, segmentBytes=8*1024*1024,
                eventDays=7, eventBytes=64*1024*1024, outputDays=7,
                outputBytes=64*1024*1024, callOutputBytes=1024*1024,
                accessDays=30, accessBytes=64*1024*1024, errorWindowSeconds=300, logRetentionSeconds=7*86400, eventRetentionSeconds=7*86400)
TABLES = (
    "CREATE TABLE diagnostic_key (singleton INTEGER PRIMARY KEY CHECK(singleton=1), key BLOB NOT NULL CHECK(length(key)=32))",
    "CREATE TABLE diagnostic_records (seq INTEGER PRIMARY KEY, call_id TEXT, source_seq INTEGER, tenant_ref TEXT NOT NULL, manager_ref TEXT NOT NULL, at REAL NOT NULL, envelope TEXT NOT NULL, UNIQUE(call_id,source_seq))",
    "CREATE TABLE diagnostic_access (seq INTEGER PRIMARY KEY, at REAL NOT NULL, tenant_ref TEXT NOT NULL, manager_ref TEXT NOT NULL, envelope TEXT NOT NULL)",
    "CREATE TABLE diagnostic_outputs (call_id TEXT PRIMARY KEY REFERENCES calls, at REAL NOT NULL, original_bytes INTEGER NOT NULL, retained_bytes INTEGER NOT NULL, content TEXT NOT NULL, reason TEXT)",
    "CREATE TABLE diagnostic_watermarks (call_id TEXT PRIMARY KEY REFERENCES calls, through_seq INTEGER NOT NULL, dropped_bytes INTEGER NOT NULL, reason TEXT NOT NULL)",
    "CREATE TABLE diagnostic_counters (tenant_ref TEXT NOT NULL, manager_ref TEXT NOT NULL, name TEXT NOT NULL, value INTEGER NOT NULL CHECK(value>=0), PRIMARY KEY(tenant_ref,manager_ref,name))",
)
INDEXES = ("CREATE INDEX diagnostic_records_scope ON diagnostic_records(tenant_ref,manager_ref,seq)",
           "CREATE INDEX diagnostic_access_scope ON diagnostic_access(tenant_ref,manager_ref,seq)")
FIELDS = ('requestId','callId','deviceId','workspaceId','revision','targetVersion',
          'taskGeneration','leaseEpoch','actorDiagId','conversationDiagId',
          'errorCategory','errorCode','nextAction','sideEffectState','contextReason','operation')
SAFE_CODE = re.compile(r'^[a-zA-Z0-9_.:-]{1,96}$')


def encode(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True, ensure_ascii=True)


def settings(value=None):
    if value is None:
        return dict(DEFAULTS)
    if not isinstance(value, dict) or value.keys() - DEFAULTS.keys():
        raise SafetyError('Invalid observability settings')
    cfg = {**DEFAULTS, **value}
    if any(type(v) is not int or v < 1 or v > 2**40 for v in cfg.values()):
        raise SafetyError('Invalid observability quota')
    if cfg['segmentBytes'] > cfg['logBytes'] or cfg['callOutputBytes'] > cfg['outputBytes']:
        raise SafetyError('Inconsistent observability quotas')
    return cfg


def migrate(db):
    for ddl in (*TABLES, *INDEXES):
        db.execute(ddl)
    db.execute('INSERT INTO diagnostic_key VALUES(1,?)', (secrets.token_bytes(32),))
    db.execute('PRAGMA user_version=21')


def diag(db, domain, value):
    if value is None:
        return None
    key = db.execute('SELECT key FROM diagnostic_key WHERE singleton=1').fetchone()[0]
    return hmac.new(key, (domain+'\0'+encode(value)).encode(), hashlib.sha256).hexdigest()[:32]


def scope_refs(db, actor):
    from .resources import canonical_tenant
    return diag(db, 'tenant', canonical_tenant(actor)), diag(db, 'actor', [actor.issuer, actor.subject])


def category(code):
    if not code:
        return None
    if any(x in code for x in ('auth', 'scope', 'forbidden', 'token')):
        return 'authorization'
    if any(x in code for x in ('capacity', 'quota', 'full')):
        return 'capacity'
    if any(x in code for x in ('timeout', 'deadline', 'expired')):
        return 'timeout'
    if any(x in code for x in ('offline', 'disconnect', 'lease', 'restart')):
        return 'connectivity'
    return 'execution'


def advice(code, state=None):
    kind = category(code)
    if state in ('unknown', 'reconciling'):
        return 'Inspect original receipt and side effects; manual_review_no_replay until confirmed.'
    return {'authorization':'Renew the correct resource grant and confirmed conversation target.',
            'capacity':'Wait for active calls to finish; inspect queue and storage capacity.',
            'timeout':'Inspect dispatch and original receipt before deciding whether to retry.',
            'connectivity':'Restore the registered agent connection and inspect lease history.',
            'execution':'Inspect the operation and public error; correct the input before retrying.'}.get(kind, 'Observe the next committed execution event.')


def envelope(action, **values):
    # Arbitrary inputs, headers, URLs and identity attributes never enter a log.
    out = dict(schemaVersion=1, at=time.time(), level='error' if values.get('errorCode') else 'info',
               event=action if SAFE_CODE.fullmatch(action) else 'diagnostic.action', action=action)
    out.update({k: values.get(k) for k in FIELDS})
    for k, v in list(out.items()):
        if isinstance(v, str):
            out[k] = redact_text(v)[:512]
    return out


def count(db, tenant, manager, name):
    db.execute('INSERT INTO diagnostic_counters VALUES(?,?,?,1) ON CONFLICT DO UPDATE SET value=value+1',
               (tenant, manager, name))


def call_event(db, cid, seq, action, code_override=None):
    # Older standalone migration helpers also use calls.event before V21 exists.
    if db.execute('PRAGMA user_version').fetchone()[0] < 21:
        return
    row = db.execute('''SELECT c.actor,c.device_id,c.revision,d.* FROM calls c
        JOIN call_details d USING(call_id) WHERE c.call_id=?''', (cid,)).fetchone()
    if row is None:
        return
    ctx = db.execute('SELECT * FROM m16_calls WHERE call_id=?', (cid,)).fetchone()
    pairing = db.execute('''SELECT p.issued_by FROM pairings p JOIN device_channels ch USING(grant_id)
        WHERE ch.device_id=?''', (row['device_id'],)).fetchone()
    tenant = diag(db, 'tenant', row['tenant'])
    manager = diag(db, 'actor', [row['issuer'], pairing[0]]) if pairing else ''
    code = code_override or row['error']
    code = code if isinstance(code, str) and SAFE_CODE.fullmatch(code) else ('operation_failed' if code else None)
    receipt = db.execute('SELECT receipt_state FROM call_side_effects WHERE call_id=?', (cid,)).fetchone()
    item = envelope('call.'+action, operation=row['tool'], requestId=row['request_id'], callId=cid, deviceId=row['device_id'],
        workspaceId=row['workspace_id'], revision=row['revision'], targetVersion=ctx['target_version'] if ctx else None,
        taskGeneration=row['revision'], leaseEpoch=row['epoch'],
        actorDiagId=diag(db, 'actor', [row['issuer'], row['actor']]),
        conversationDiagId=diag(db, 'conversation', ctx['context_id']) if ctx else None,
        contextReason=None if ctx else 'no_committed_conversation_binding', errorCategory=category(code),
        errorCode=code, nextAction=advice(code,row['state']),
        sideEffectState=receipt[0] if receipt else ('not_applicable' if row['permission'] in (None,'read') else 'unknown'))
    inserted = db.execute('INSERT OR IGNORE INTO diagnostic_records(seq,call_id,source_seq,tenant_ref,manager_ref,at,envelope) VALUES(?,?,?,?,?,?,?)',
                         (db.execute("SELECT coalesce(sum(value),0)+1 FROM diagnostic_counters WHERE name='events'").fetchone()[0],cid,seq,tenant,manager,item['at'],encode(item)))
    if action in ('succeeded','failed') and row['result']:
        original=len(row['result'].encode())
        db.execute('INSERT INTO diagnostic_outputs VALUES(?,?,?,?,?,?) ON CONFLICT DO UPDATE SET at=excluded.at,original_bytes=excluded.original_bytes,retained_bytes=0,content=excluded.content,reason=excluded.reason',
                   (cid,time.time(),original,0,'','user_output_withheld_metadata_only'))
    if inserted.rowcount:
        count(db,tenant,manager,'events')
        if code=='lease_fenced':count(db,tenant,manager,'lease_fenced')
        if action in ('queued','dispatched','succeeded','failed','reconciling'):
            count(db,tenant,manager,action)


def bound_call(db, cid):
    """Fill the initial event after M16 binds the admitted call in the same transaction."""
    if db.execute('PRAGMA user_version').fetchone()[0] < 21:
        return
    for r in db.execute('SELECT seq FROM events WHERE call_id=? ORDER BY seq', (cid,)).fetchall():
        item = db.execute('SELECT envelope FROM diagnostic_records WHERE call_id=? AND source_seq=?',(cid,r[0])).fetchone()
        if item:
            data=json.loads(item[0]);ctx=db.execute('SELECT * FROM m16_calls WHERE call_id=?',(cid,)).fetchone()
            if ctx:
                data.update(targetVersion=ctx['target_version'], conversationDiagId=diag(db,'conversation',ctx['context_id']),contextReason=None)
                db.execute('UPDATE diagnostic_records SET envelope=? WHERE call_id=? AND source_seq=?',(encode(data),cid,r[0]))


def refresh_side_effect(db,cid):
    if db.execute('PRAGMA user_version').fetchone()[0]<21:return
    effect=db.execute('SELECT receipt_state FROM call_side_effects WHERE call_id=?',(cid,)).fetchone()
    if effect:
        db.execute("UPDATE diagnostic_records SET envelope=json_set(envelope,'$.sideEffectState',?) WHERE seq=(SELECT max(seq) FROM diagnostic_records WHERE call_id=?)",(effect[0],cid))


def access(db, actor, action, outcome, *, cid=None, request_id=None):
    tenant, manager = scope_refs(db,actor) if actor else ('unattributed','unattributed')
    item = envelope(action, requestId=request_id, callId=cid, actorDiagId=manager if actor else None,
                    errorCode=None if outcome=='allowed' else outcome, errorCategory=None if outcome=='allowed' else 'authorization',
                    nextAction='Inspect this management access using its requestId.', contextReason='privileged_management_access')
    item['outcome']=outcome
    db.execute('INSERT INTO diagnostic_access(at,tenant_ref,manager_ref,envelope) VALUES(?,?,?,?)',
               (item['at'],tenant,manager,encode(item)))
    if action=='request.refused' and outcome=='authorization_rejected':
        count(db,tenant,manager,'authorization_rejected')
    return item


def mcp_refusal(db,service,actor,context,target,code,request_id,operation):
    from .resources import canonical_tenant
    tenant_name=canonical_tenant(actor)
    tenant=diag(db,'tenant',tenant_name)
    manager='unattributed'
    if target is not None:
        owner=db.execute("SELECT p.issued_by FROM pairings p JOIN device_channels ch USING(grant_id) JOIN devices d USING(device_id) WHERE ch.device_id=? AND p.tenant=? AND p.issuer=? AND d.owner=? AND ch.revoked=0",(target['device_id'],tenant_name,actor.issuer,actor.subject)).fetchone()
        if owner:manager=diag(db,'actor',[actor.issuer,owner[0]])
    item=envelope('tool.refused',requestId=request_id,actorDiagId=diag(db,'actor',[actor.issuer,actor.subject]),
        conversationDiagId=diag(db,'conversation',context['context_id']) if context else None,
        deviceId=target['device_id'] if target is not None else None,workspaceId=target['workspace_id'] if target is not None else None,
        targetVersion=target['version'] if target is not None else None,errorCode=code if SAFE_CODE.fullmatch(code) else 'tool_rejected',
        errorCategory=category(code),nextAction=advice(code),operation=operation,sideEffectState='not_admitted',contextReason='verified_mcp_refusal')
    db.execute('INSERT INTO diagnostic_access(at,tenant_ref,manager_ref,envelope) VALUES(?,?,?,?)',(item['at'],tenant,manager,encode(item)))
    count(db,tenant,manager,'admission_rejected' if code=='capacity_exhausted' else 'tool_rejected')


def scope_sql(actor, alias='p'):
    from .resources import canonical_tenant
    return f'{alias}.tenant=? AND {alias}.issuer=? AND {alias}.issued_by=?', (canonical_tenant(actor),actor.issuer,actor.subject)


def status(db, service, actor, cursors=None):
    where,args=scope_sql(actor)
    devices=[dict(r) for r in db.execute(f'''SELECT ch.device_id AS deviceId,ch.epoch AS leaseEpoch,
        l.last_heartbeat AS lastHeartbeat,l.ended_at AS endedAt FROM pairings p
        JOIN device_channels ch USING(grant_id) LEFT JOIN device_leases l ON l.device_id=ch.device_id AND l.epoch=ch.epoch
        WHERE {where} AND ch.revoked=0 AND p.status='consumed' ORDER BY ch.device_id''',args)]
    now=time.time()
    for d in devices:
        stamp=datetime.fromisoformat(d['lastHeartbeat']).timestamp() if d['lastHeartbeat'] else 0
        d['online']=d['endedAt'] is None and now-stamp <= 6
    rows=[dict(r) for r in db.execute(f'''SELECT d.call_id AS callId,d.state,d.error,d.request_id AS requestId,
        q.state AS queueState,q.blocked_on AS blockedOn FROM call_details d JOIN calls c USING(call_id)
        JOIN device_channels ch ON ch.device_id=c.device_id JOIN pairings p USING(grant_id)
        LEFT JOIN call_queue q USING(call_id) WHERE {where} ORDER BY d.call_id''',args)]
    active=[r for r in rows if r['state'] in ('dispatching','dispatched','acknowledged') or r['queueState']=='active']
    unknown=[r for r in rows if r['state'] in ('unknown','reconciling')]
    queued=[r for r in rows if r['queueState']=='queued' or (r['state']=='queued' and r['queueState'] is None)]
    waiting=[r for r in queued if r['blockedOn']]
    tenant,manager=scope_refs(db,actor)
    error_window=service.observability.cfg['errorWindowSeconds']
    recent=[json.loads(r[0]) for r in db.execute('''SELECT envelope FROM diagnostic_records WHERE tenant_ref=?
        AND manager_ref=? AND at>=? AND json_extract(envelope,'$.errorCode') IS NOT NULL ORDER BY seq DESC LIMIT 20''',
        (tenant,manager,now-error_window))]
    recent.extend(json.loads(r[0]) for r in db.execute("SELECT envelope FROM diagnostic_access WHERE tenant_ref=? AND manager_ref=? AND at>=? AND json_extract(envelope,'$.event')='tool.refused' ORDER BY seq DESC LIMIT 20",(tenant,manager,now-error_window)))
    from .m16 import LIMITS
    context_peak=db.execute(f"SELECT coalesce(max(n),0) FROM (SELECT count(*) AS n FROM call_queue q JOIN device_channels ch ON ch.device_id=q.device_id JOIN pairings p USING(grant_id) WHERE {where} AND q.state='queued' GROUP BY q.context_id)",args).fetchone()[0]
    context_warning=max(1,math.ceil(.8*LIMITS['context_queue']))
    alerts=[]
    if unknown: alerts.append('unconfirmed_side_effects')
    if any(not d['online'] for d in devices): alerts.append('registered_device_offline')
    if len(queued)>=int(0.8*512) or context_peak>=context_warning: alerts.append('queue_capacity_80_percent')
    if recent: alerts.append('recent_call_errors')
    observer=getattr(service,'observability',None)
    if observer and observer.errors: alerts.append('diagnostic_persistence_unavailable')
    if db.execute("SELECT 1 FROM config WHERE key='diagnostic_capacity' AND value='exhausted'").fetchone(): alerts.append('diagnostic_capacity_exhausted')
    def page(items,name):
        cursor=(cursors or {}).get(name+'After','')
        visible=[r for r in items if r['callId']>cursor]
        return dict(items=visible[:100],total=len(items),hasMore=len(visible)>100,nextCursor=visible[99]['callId'] if len(visible)>100 else None)
    return dict(schemaVersion=1,observedAt=now,scope='authorized_tenant_and_device_manager',source='committed_database_and_lease_heartbeat',
        devices=devices,queueDepth=len(queued),active=page(active,'active'),unknown=page(unknown,'unknown'),lockWaiting=page(waiting,'lockWaiting'),
        recentErrors=recent,alerts=alerts,nextAction=advice('device_disconnected' if 'registered_device_offline' in alerts else 'capacity_exhausted' if any(a in alerts for a in ('queue_capacity_80_percent','diagnostic_capacity_exhausted','diagnostic_persistence_unavailable')) else None,'reconciling' if unknown else None),
        thresholds=dict(recentErrorWindowSeconds=error_window,queueWarningRatio=.8,contextQueueWarningCount=context_warning,deviceHeartbeatMaxAgeSeconds=6),
        detailsLimit=100,retention=[json.loads(r[0]) for r in db.execute("SELECT value FROM config WHERE key='diagnostic_log_retention'")])


def histogram(values):
    return dict(count=len(values),sumSeconds=sum(values),buckets={str(b):sum(x<=b for x in values) for b in (.01,.1,1,10,60,300)})


def metrics(db,service,actor):
    snapshot=status(db,service,actor)
    tenant,manager=scope_refs(db,actor)
    counters={r[0]:r[1] for r in db.execute('SELECT name,value FROM diagnostic_counters WHERE tenant_ref=? AND manager_ref=?',(tenant,manager))}
    where,args=scope_sql(actor)
    counters['authorization_rejected']=db.execute("SELECT coalesce(sum(value),0) FROM diagnostic_counters WHERE name='authorization_rejected' AND (tenant_ref=? AND manager_ref=? OR tenant_ref='unattributed')",(tenant,manager)).fetchone()[0]
    leases=db.execute(f'''SELECT count(*),coalesce(sum(CASE WHEN l.epoch>1 THEN 1 ELSE 0 END),0) FROM device_leases l
        JOIN device_channels ch USING(device_id) JOIN pairings p USING(grant_id) WHERE {where}''',args).fetchone()
    timing=db.execute(f'''SELECT q.enqueued_at,q.started_at,q.finished_at FROM call_queue q
        JOIN device_channels ch ON ch.device_id=q.device_id JOIN pairings p USING(grant_id) WHERE {where}''',args).fetchall()
    waits=[max(0,r[1]-r[0]) for r in timing if r[1] is not None]
    runs=[max(0,r[2]-r[1]) for r in timing if r[1] is not None and r[2] is not None]
    return dict(schemaVersion=1,observedAt=time.time(),scope=snapshot['scope'],window='since_schema21_migration',sourceWindows={'counters':'since_schema21_migration','latency':'retained_call_queue_history','connections':'retained_lease_history'},
        counters={**{k:0 for k in ('queued','dispatched','succeeded','failed','reconciling','events','authorization_rejected','lease_fenced','admission_rejected','tool_rejected')},**counters,
                  'connections':leases[0],'reconnections':leases[1]},
        gauges=dict(queueDepth=snapshot['queueDepth'],active=snapshot['active']['total'],unknown=snapshot['unknown']['total'],lockWaiting=snapshot['lockWaiting']['total']),
        latency=dict(queue=histogram(waits),execution=histogram(runs)),alerts=snapshot['alerts'],labels=[],preAuthenticationCounterScope='instance_public_category_only')


def export_call(db,service,actor,cid,cfg):
    from . import calls
    # Performs current tenant, manager, registration and workspace authorization.
    row=calls.read(db,service,actor,cid,admin=True)
    original=calls.record(db,cid)
    context=db.execute('SELECT context_id,target_version FROM m16_calls WHERE call_id=?',(cid,)).fetchone()
    effect=db.execute('SELECT receipt_state FROM call_side_effects WHERE call_id=?',(cid,)).fetchone()
    source_count=db.execute('SELECT count(*) FROM events WHERE call_id=?',(cid,)).fetchone()[0]
    retained_count=db.execute('SELECT count(*) FROM diagnostic_records WHERE call_id=? AND source_seq IS NOT NULL',(cid,)).fetchone()[0]
    records=[json.loads(r[0]) for r in db.execute('SELECT envelope FROM diagnostic_records WHERE call_id=? ORDER BY seq',(cid,))]
    retained=db.execute('SELECT * FROM diagnostic_outputs WHERE call_id=?',(cid,)).fetchone()
    if retained:
        output=dict(originalBytes=retained['original_bytes'],retainedBytes=retained['retained_bytes'],
                    droppedBytes=retained['original_bytes']-retained['retained_bytes'],
                    truncated=retained['reason'] is not None,reason=retained['reason'],content=retained['content'])
    else:
        # Output is intentionally withheld: arbitrary output can contain secrets
        # not recognizable by a token pattern. Do not export raw tool results.
        original_bytes=len((original['result'] or '').encode())
        output=dict(originalBytes=original_bytes,retainedBytes=0,droppedBytes=original_bytes,truncated=True,reason='output_not_captured_or_expired',content='')
    water=db.execute('SELECT * FROM diagnostic_watermarks WHERE call_id=?',(cid,)).fetchone()
    data=dict(schemaVersion=1,callId=cid,requestId=row['requestId'],revision=row['revision'],state=row['state'],
        disclosure='diagnostic_metadata_only; raw identities, arguments and user output withheld',
        events=records,eventsTruncated=water is not None or retained_count<source_count,eventWatermark=dict(water) if water else None,
        sourceEventCount=source_count,retainedSourceEventCount=retained_count,historyStart='schema21_migration',
        actorDiagId=diag(db,'actor',[original['issuer'],original['actor']]),
        conversationDiagId=diag(db,'conversation',context['context_id']) if context else None,
        targetVersion=context['target_version'] if context else None,taskGeneration=original['revision'],
        sideEffectState=effect[0] if effect else 'not_applicable' if original['permission'] in (None,'read') else 'unknown',
        output=output,integrity=dict(algorithm='sha256',projectionSha256=hashlib.sha256(encode(records).encode()).hexdigest()),
        recoveryEvidenceRetained=True)
    return data


class Observer:
    def __init__(self,service):
        self.service=service;self.cfg=settings(service.settings.observability);self.lock=threading.Lock();self.errors=0;self.last_errno=None
        self.emitted=0;self.segment=0;self.last_cleanup=0
        self.fd=os.open('diagnostics',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=service.home.fd) if self._exists() else self._mkdir()
        from .state import validate
        validate(os.fstat(self.fd),directory=True)
        self.recover_needed=True
        self.wake=threading.Event();self.stopping=threading.Event()
        self.worker=threading.Thread(target=self.run,name='server-diagnostics',daemon=True)
        self.worker.start()

    def _exists(self):
        try:os.stat('diagnostics',dir_fd=self.service.home.fd,follow_symlinks=False);return True
        except FileNotFoundError:return False

    def _mkdir(self):
        os.mkdir('diagnostics',0o700,dir_fd=self.service.home.fd)
        return os.open('diagnostics',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=self.service.home.fd)

    def signal(self):self.wake.set()

    def run(self):
        while not self.stopping.is_set():
            self.wake.wait(60);self.wake.clear()
            if not self.stopping.is_set():self.flush()

    def close(self):
        self.stopping.set();self.wake.set();self.worker.join(10)
        if self.worker.is_alive():raise SafetyError('Diagnostic drain unconfirmed')
        self.flush();os.close(self.fd)

    def _open_log(self,name,flags,mode=0o600):
        fd=os.open(name,flags|os.O_NOFOLLOW,mode,dir_fd=self.fd)
        try:
            st=os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_nlink!=1
                    or stat.S_IMODE(st.st_mode)!=0o600 or st.st_uid!=os.getuid()):
                raise SafetyError('Unsafe diagnostic file')
            return fd
        except BaseException:
            os.close(fd);raise

    def _checkpoint(self,offset):
        # The log and its directory entry reach disk before the cursor does.
        os.fsync(self.fd)
        name='.cursor-'+secrets.token_hex(12)
        fd=self._open_log(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
        try:
            with os.fdopen(fd,'wb') as stream:
                stream.write((encode(dict(version=1,emitted=self.emitted,
                    segment=self.segment,offset=offset))+'\n').encode())
                stream.flush();os.fsync(stream.fileno())
            os.replace(name,'cursor.json',src_dir_fd=self.fd,dst_dir_fd=self.fd)
            os.fsync(self.fd)
        finally:
            try:os.unlink(name,dir_fd=self.fd)
            except FileNotFoundError:pass

    def _recover(self):
        from .store import database,transaction
        try:
            with os.fdopen(self._open_log('cursor.json',os.O_RDONLY),'r') as stream:
                cursor=json.load(stream)
            if (cursor.get('version')!=1 or any(type(cursor.get(k)) is not int or cursor[k]<0
                    for k in ('emitted','segment','offset'))):
                raise SafetyError('Invalid diagnostic cursor')
            self.emitted=cursor['emitted'];self.segment=cursor['segment']
        except FileNotFoundError:pass
        names=sorted(n for n in os.listdir(self.fd) if re.fullmatch(r'diagnostic-[0-9]{8}\.jsonl',n))
        dropped=0;unmatched=0;seen=set();offset=0
        with database(self.service.home) as db,transaction(db,write=True):
            # Migrate old log envelopes using stable committed identifiers, not
            # mutable side-effect projections. Never invent a source sequence.
            legacy={}
            for row in db.execute('SELECT seq,envelope FROM diagnostic_records'):
                item=json.loads(row['envelope'])
                key=tuple(item.get(k) for k in ('callId','event','at','revision'))
                legacy[key]=row['seq'] if key not in legacy else None
            for name in names:
                number=int(name[11:19]);self.segment=max(self.segment,number)
                with os.fdopen(self._open_log(name,os.O_RDWR),'r+b') as stream:
                    valid=0
                    while True:
                        raw=stream.readline(self.cfg['segmentBytes']+1)
                        if not raw:break
                        # Only an incomplete final line can be repaired. Complete
                        # corrupt records fail closed and surface in readiness.
                        if not raw.endswith(b'\n'):
                            if stream.read(1):raise SafetyError('Oversize diagnostic record')
                            dropped+=len(raw);stream.truncate(valid);stream.flush();os.fsync(stream.fileno());break
                        try:item=json.loads(raw)
                        except (ValueError,UnicodeError):raise SafetyError('Invalid diagnostic log record') from None
                        seq=item.get('diagnosticSeq')
                        if seq is None:
                            seq=legacy.get(tuple(item.get(k) for k in ('callId','event','at','revision')))
                            if seq is None:unmatched+=1
                        if seq is not None:
                            if type(seq) is not int or seq<1 or seq in seen:
                                raise SafetyError('Invalid or repeated diagnostic sequence')
                            seen.add(seq);self.emitted=max(self.emitted,seq)
                        valid+=len(raw)
                    if number==self.segment:offset=valid
            if dropped or unmatched:
                prior=db.execute("SELECT value FROM config WHERE key='diagnostic_log_retention'").fetchone()
                total=sum(os.stat(n,dir_fd=self.fd,follow_symlinks=False).st_size for n in names)
                old=json.loads(prior[0]) if prior else {}
                discarded=old.get('droppedBytes',0)+dropped
                marker=dict(truncated=True,originalBytes=total+discarded,retainedBytes=total,
                    droppedBytes=discarded,reason='restart_tail_or_unmapped_legacy_history',
                    incompleteTailBytes=dropped,unmappedLegacyRecords=unmatched,observedAt=time.time())
                db.execute("INSERT INTO config VALUES('diagnostic_log_retention',?) ON CONFLICT DO UPDATE SET value=excluded.value",(encode(marker),))
        self._checkpoint(offset);self.recover_needed=False

    def flush(self):
        if not self.lock.acquire(blocking=False):return
        try:
            from .store import database,transaction
            if self.recover_needed:self._recover()
            with database(self.service.home) as db,transaction(db,write=True):
                for queued in db.execute("SELECT call_id,blocked_on FROM call_queue WHERE state='queued' AND blocked_on IS NOT NULL").fetchall():
                    last=db.execute("SELECT envelope FROM diagnostic_records WHERE call_id=? ORDER BY seq DESC LIMIT 1",(queued['call_id'],)).fetchone()
                    if not last or json.loads(last[0]).get('errorCode')!=queued['blocked_on']:
                        call_event(db,queued['call_id'],None,'queue_wait',queued['blocked_on'])
                records=db.execute('SELECT seq,envelope FROM diagnostic_records WHERE seq>? ORDER BY seq',(self.emitted,)).fetchall()
            for r in records:
                item=json.loads(r['envelope']);item['diagnosticSeq']=r['seq']
                raw=(encode(item)+'\n').encode()
                if len(raw)>self.cfg['segmentBytes']:
                    # Never silently drop an oversize record.
                    raise SafetyError('Diagnostic segment quota too small for envelope')
                while True:
                    name=f'diagnostic-{self.segment:08d}.jsonl'
                    fd=self._open_log(name,os.O_WRONLY|os.O_CREAT|os.O_APPEND)
                    size=os.fstat(fd).st_size
                    if size+len(raw)<=self.cfg['segmentBytes']:break
                    os.close(fd);self.segment+=1
                try:
                    remaining=memoryview(raw)
                    while remaining:
                        written=os.write(fd,remaining)
                        if written<=0:raise SafetyError('Incomplete diagnostic write')
                        remaining=remaining[written:]
                    os.fsync(fd)
                finally:os.close(fd)
                self.emitted=r['seq']
                self._checkpoint(size+len(raw))
            with database(self.service.home) as db,transaction(db,write=True):
                self.cleanup(db)
            self.errors=0
        except (OSError,sqlite3.Error,SafetyError,ValueError) as exc:
            self.errors+=1;self.last_errno=getattr(exc,'errno',None)
            self.recover_needed=True
        finally:self.lock.release()

    def cleanup(self,db):
        now=time.time();cfg=self.cfg
        names=sorted(n for n in os.listdir(self.fd) if re.fullmatch(r'diagnostic-[0-9]{8}\.jsonl',n))
        files=[(n,os.stat(n,dir_fd=self.fd,follow_symlinks=False)) for n in names]
        total=sum(s.st_size for _,s in files)
        original=total;removed=0
        for name,st in files:
            if total<=cfg['logBytes'] and st.st_mtime>=now-min(cfg['logDays']*86400,cfg['logRetentionSeconds']):continue
            if not __import__('stat').S_ISREG(st.st_mode) or st.st_nlink!=1:raise SafetyError('Unsafe log cleanup target')
            os.unlink(name,dir_fd=self.fd);total-=st.st_size;removed+=st.st_size
        if removed:
            prior=db.execute("SELECT value FROM config WHERE key='diagnostic_log_retention'").fetchone()
            dropped=(json.loads(prior[0])['droppedBytes'] if prior else 0)+removed
            marker=dict(truncated=True,originalBytes=total+dropped,retainedBytes=total,droppedBytes=dropped,reason='log_quota_or_age',observedAt=now)
            db.execute("INSERT INTO config VALUES('diagnostic_log_retention',?) ON CONFLICT DO UPDATE SET value=excluded.value",(encode(marker),))
        # Only terminal-call projections are disposable. Authoritative events,
        # leases, replay protection and receipts are never removed here.
        total=db.execute('SELECT coalesce(sum(length(CAST(envelope AS BLOB))),0) FROM diagnostic_records').fetchone()[0]
        for r in db.execute('''SELECT r.* FROM diagnostic_records r JOIN call_details d ON d.call_id=r.call_id
            WHERE d.state IN ('succeeded','failed') ORDER BY r.seq''').fetchall():
            size=len(r['envelope'].encode())
            if total<=cfg['eventBytes'] and r['at']>=now-min(cfg['eventDays']*86400,cfg['eventRetentionSeconds']):continue
            db.execute('''INSERT INTO diagnostic_watermarks VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET
                through_seq=max(through_seq,excluded.through_seq),dropped_bytes=dropped_bytes+excluded.dropped_bytes,reason=excluded.reason''',
                (r['call_id'],r['source_seq'] or 0,size,'diagnostic_retention'))
            db.execute('DELETE FROM diagnostic_records WHERE seq=?',(r['seq'],));total-=size
        exhausted=total>cfg['eventBytes']
        db.execute("INSERT INTO config VALUES('diagnostic_capacity',?) ON CONFLICT DO UPDATE SET value=excluded.value",('exhausted' if exhausted else 'available',))
        access_total=db.execute('SELECT coalesce(sum(length(CAST(envelope AS BLOB))),0) FROM diagnostic_access').fetchone()[0]
        for r in db.execute('SELECT seq,at,length(CAST(envelope AS BLOB)) FROM diagnostic_access ORDER BY seq').fetchall():
            if access_total<=cfg['accessBytes'] and r[1]>=now-cfg['accessDays']*86400:continue
            db.execute('DELETE FROM diagnostic_access WHERE seq=?',(r[0],));access_total-=r[2]
        db.execute('DELETE FROM diagnostic_outputs WHERE at<?',(now-cfg['outputDays']*86400,))
        self.last_cleanup=now


async def handle(service,request):
    import asyncio
    from .oauth import Refusal
    path=request.url.path;actor=None;rid=request.scope.get('meadeo.request_id')
    def authorize():return service.check_admin(request.headers)
    try:
        actor=await asyncio.to_thread(authorize)
        if actor is None:raise Refusal(403,'formal_management_authorization_required')
        request.scope['meadeo.principal'] = actor
    except Refusal:
        def rejected():
            with service.session(write=True) as (db,_):access(db,None,'audit.denied','management_authorization_required',request_id=rid)
        await asyncio.to_thread(rejected)
        raise
    def project():
        with service.session(write=True) as (db,_):
            if path=='/api/v1/status':data=status(db,service,actor,dict(request.query_params))
            elif path=='/api/v1/metrics':data=metrics(db,service,actor)
            else:
                cid=path.rsplit('/',1)[-1]
                if not re.fullmatch('[0-9a-f]{32}',cid):raise Refusal(404,'call_not_found')
                try:data=export_call(db,service,actor,cid,service.observability.cfg)
                except Refusal:
                    # Return a verdict so the denied access commits before raising.
                    access(db,actor,'audit.export','call_not_found',cid=None,request_id=rid)
                    return None
            access(db,actor,'audit.export' if '/audit/' in path else 'audit.observe','allowed',cid=data.get('callId'),request_id=rid)
            return data
    data=await asyncio.to_thread(project)
    if data is None:raise Refusal(404,'call_not_found')
    return data


def publish_export(path,data):
    """Atomic no-overwrite owner-private publication through a checked parent."""
    from pathlib import Path
    from .state import DIR_FLAGS
    path=Path(path).absolute()
    fd=os.open('/',DIR_FLAGS)
    temp='.m17-export-'+secrets.token_hex(12)
    try:
        for part in path.parent.parts[1:]:
            nxt=os.open(part,DIR_FLAGS,dir_fd=fd);os.close(fd);fd=nxt
        st=os.fstat(fd)
        if st.st_uid!=os.getuid() or st.st_mode&0o022:raise SafetyError('Unsafe export directory')
        out=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
        try:
            with os.fdopen(out,'wb') as stream:
                stream.write((json.dumps(data,indent=2)+'\n').encode());stream.flush();os.fsync(stream.fileno())
            os.link(temp,path.name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
            os.unlink(temp,dir_fd=fd);os.fsync(fd)
        finally:
            try:os.unlink(temp,dir_fd=fd)
            except FileNotFoundError:pass
    finally:os.close(fd)
