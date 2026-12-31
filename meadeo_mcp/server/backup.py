"""Coordinated offline three-role snapshots and atomic, quarantined recovery.

The caller drains admission and stops all three writers first. Taking their
existing directory locks proves they remain stopped for the entire snapshot.
SQLite's backup API includes committed WAL pages, never copied WAL files.
Backups contain secrets and must stay in owner-private storage.
"""
from __future__ import annotations
from contextlib import ExitStack, closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import sqlite3
import stat
import tempfile

from .. import __version__
from ..security import SafetyError
from .state import open_home, checked_file, validate

FORMAT = 1
ROLES = ('server', 'issuer', 'agent')
SIDECARS = ('-wal', '-shm', '-journal')

def require(ok, message):
    if not ok: raise SafetyError(message)

def directory(path):
    # Also checks every ancestor, its ACL and O_NOFOLLOW identity.
    from .mac_acl import trusted_directory
    p = Path(path).absolute()
    require('..' not in p.parts and p != Path('/'), 'Invalid private backup path')
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        trusted_directory(fd)
        for part in p.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd); fd = child; trusted_directory(fd)
        validate(os.fstat(fd), directory=True)
    finally: os.close(fd)
    return p

def read_bytes(path):
    # The whole tree is locked by its owner; descriptors reject link swapping.
    directory(path.parent)
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = checked_file(parent, path.name, strict=True)
        with os.fdopen(fd, 'rb') as f:
            before = os.fstat(f.fileno()); data = f.read()
            after = os.fstat(f.fileno())
            require((before.st_ino,before.st_size,before.st_mtime_ns) ==
                    (after.st_ino,after.st_size,after.st_mtime_ns), 'Backup input changed')
            return data
    finally: os.close(parent)

def write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data); f.flush(); os.fsync(f.fileno())

def encoded(value): return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()
def digest(data): return hashlib.sha256(data).hexdigest()

def files(root):
    result = []
    def visit(folder):
        directory(folder)
        for p in sorted(folder.iterdir()):
            st = p.lstat()
            if stat.S_ISDIR(st.st_mode): visit(p)
            else:
                data = read_bytes(p)
                result.append(dict(path=p.relative_to(root).as_posix(), bytes=len(data), sha256=digest(data), mode='0600'))
    visit(root)
    return sorted(result, key=lambda r:r['path'])

def db_check(path):
    # immutable avoids creating WAL/SHM during verification of the closed copy.
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro&immutable=1', uri=True)) as db:
        require(db.execute('PRAGMA integrity_check').fetchall() == [('ok',)], 'Backup database integrity failed')
        require(not db.execute('PRAGMA foreign_key_check').fetchall(), 'Backup foreign keys failed')
        return db.execute('PRAGMA user_version').fetchone()[0]

def verify(path):
    path = directory(path)
    try: manifest = json.loads(read_bytes(path/'manifest.json'))
    except (ValueError, OSError): raise SafetyError('Invalid backup manifest') from None
    require(manifest.get('format') == FORMAT and manifest.get('roles') == list(ROLES), 'Unsupported backup format')
    actual = [r for r in files(path) if r['path'] != 'manifest.json']
    require(actual == manifest.get('files') and bool(actual), 'Backup digest or file list mismatch')
    require(all(PurePosixPath(r['path']).parts[0] in ROLES for r in actual), 'Invalid backup member')
    schemas = {r['path']: db_check(path/r['path']) for r in actual if r['path'].endswith(('.sqlite3','.sqlite','.db'))}
    require(schemas == manifest.get('schemas') and schemas.get('server/server.sqlite3') == 22, 'Backup schema mismatch')
    for role, required in [('server','server.sqlite3'),('issuer','issuer-v1.json'),('issuer','issuer.sqlite3'),('agent','agent-v1.json')]:
        require(any(r['path'] == role+'/'+required for r in actual), 'Incomplete role backup')
    require(manifest.get('coordination') == 'all-three-exclusive-directory-locks', 'Uncoordinated backup')
    return manifest

def check_agent(path):
    private = path/'private'
    if not private.exists(): return
    for p in private.iterdir():
        if p.name == 'drained-session.json':
            journal = json.loads(read_bytes(p))
            require(journal.get('drained') is True and journal.get('stage') is None,
                    'Agent cleanup pending; recover on original home before backup')
        if re.match(r'(?:\.preparing-)?file-result-', p.name) or p.name.startswith('.publish-'):
            raise SafetyError('Agent receipt publication pending; keep original home for reconciliation')

def snapshot(server, issuer, agent, output, source_commit):
    require(re.fullmatch('[0-9a-f]{40}', source_commit or ''), 'Explicit source commit required')
    homes = dict(zip(ROLES, map(lambda p:Path(p).absolute(), (server,issuer,agent))))
    output = Path(output).absolute(); directory(output.parent)
    require(not output.exists() and not output.is_symlink(), 'Backup output must be new')
    require(len(set(homes.values())) == 3 and all(not output.is_relative_to(p) for p in homes.values()), 'Overlapping backup homes')
    staging = Path(tempfile.mkdtemp(prefix='.backup-', dir=output.parent))
    excluded = []
    try:
        with ExitStack() as stack:
            for role, p in homes.items():
                directory(p)
                home = stack.enter_context(open_home(p, role)); stack.enter_context(home.lock())
            check_agent(homes['agent'])
            with closing(sqlite3.connect((homes['server']/'server.sqlite3').as_uri()+'?mode=ro',uri=True)) as db:
                require(db.execute('PRAGMA user_version').fetchone()[0] == 22, 'Schema22 required')
                # An acknowledged process is still a real side effect until its
                # persisted exit metadata proves completion.
                active = db.execute("SELECT 1 FROM m9_executions WHERE state NOT IN ('terminal','unrecoverable') OR coalesce(group_gone,0)!=1 LIMIT 1").fetchone()
                require(not active, 'Active process prevents consistent backup')
            schemas = {}
            for role, src in homes.items():
                (staging/role).mkdir(mode=0o700)
                def copy(folder, relative=Path()):
                    directory(folder)
                    for p in sorted(folder.iterdir()):
                        rel = relative/p.name; name = rel.as_posix(); dst = staging/role/rel
                        # Execution proofs bind old inodes. Keep them in the
                        # original home; never rewrite them for the new home.
                        if (role == 'agent' and name not in ('agent-v1.json','private','private/device-credential.json')
                            or role == 'server' and name in ('diagnostics','logs')
                            or p.name.endswith(SIDECARS) or p.suffix in ('.log','.pid','.sock')
                            or name == 'private/diagnostics'):
                            excluded.append(role+'/'+name); continue
                        st = p.lstat()
                        if stat.S_ISDIR(st.st_mode):
                            dst.mkdir(mode=0o700); copy(p, rel); continue
                        data = read_bytes(p)
                        if data.startswith(b'SQLite format 3\x00'):
                            fd = os.open(dst, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600); os.close(fd)
                            with closing(sqlite3.connect(p.as_uri()+'?mode=ro',uri=True)) as db, closing(sqlite3.connect(dst)) as target:
                                db.backup(target); target.execute('PRAGMA journal_mode=DELETE')
                            schemas[role+'/'+name] = db_check(dst)
                        else: write(dst, data)
                copy(src)
            from .config import build_info
            manifest = dict(format=FORMAT, backupId=secrets.token_hex(16), roles=list(ROLES),
                            createdAt=datetime.now(timezone.utc).isoformat(), sourceCommit=source_commit,
                            components=dict(server=__version__, agent=__version__, issuer='oidc-provider@9.16.0'),
                            build=build_info(), coordination='all-three-exclusive-directory-locks',
                            files=files(staging), schemas=schemas, excluded=sorted(excluded),
                            restorePreconditions=['new sibling role directories in one private parent', 'all writers stopped',
                              'original OAuth logical origins and trust policy retained', 'explicit release for new admissions',
                              'old incomplete calls never replay', 'original agent home retained for inode-bound forensics'])
            write(staging/'manifest.json', encoded(manifest)); verify(staging)
            os.rename(staging, output)
            fd = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY); os.fsync(fd); os.close(fd)
        return manifest
    finally:
        if staging.exists(): shutil.rmtree(staging)

def quarantine(path, backup_id):
    from .calls import event
    with closing(sqlite3.connect(path)) as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN IMMEDIATE')
        rows = db.execute("SELECT d.call_id,c.revision,d.state FROM call_details d JOIN calls c USING(call_id) WHERE d.state NOT IN ('succeeded','failed')").fetchall()
        now = datetime.now(timezone.utc).isoformat()
        for r in rows:
            cid = r['call_id']
            db.execute("UPDATE call_details SET state='reconciling',error='restore_quarantine' WHERE call_id=?", (cid,))
            event(db, cid, r['revision'], 'restore_quarantine', dict(previousState=r['state'], backupId=backup_id, replayAllowed=False))
            db.execute("UPDATE call_queue SET state='failed',error='restore_quarantine',blocked_on=NULL WHERE call_id=? AND state IN ('queued','active')", (cid,))
            db.execute('DELETE FROM offline_calls WHERE call_id=?', (cid,))
            db.execute("UPDATE workspace_write_leases SET state='unknown' WHERE call_id=? AND state IN ('active','quarantine')", (cid,))
            db.execute("UPDATE m9_executions SET state='unknown',blocker='restore_quarantine',blocker_reason='explicit_reconciliation_required',updated_at=? WHERE root_call_id=?", (now, cid))
            db.execute("UPDATE m9_lineages SET state='unknown',blocker='restore_quarantine',blocker_reason='explicit_reconciliation_required',updated_at=? WHERE root_call_id=?", (now, cid))
        db.execute("UPDATE lifecycle_control SET draining=1,operation_id=?,changed_at=? WHERE singleton=1", ('restore:'+backup_id, now))
        db.commit(); db.execute('PRAGMA wal_checkpoint(TRUNCATE)'); db.execute('PRAGMA journal_mode=DELETE')
        return [dict(r) for r in rows]

def restore(backup, server, issuer, agent, *, server_port=None, issuer_port=None):
    backup = directory(backup); manifest = verify(backup)
    homes = dict(zip(ROLES, map(lambda p:Path(p).absolute(), (server,issuer,agent))))
    parents = {p.parent for p in homes.values()}
    require(len(parents) == 1 and len(set(homes.values())) == 3, 'Restore homes must be distinct siblings')
    parent = parents.pop(); directory(parent.parent)
    require(not backup.is_relative_to(parent), 'Restore overlaps backup')
    require(not parent.is_symlink() and (not parent.exists() or not any(parent.iterdir())), 'Restore parent must be new or empty')
    if parent.exists(): directory(parent)
    staging = Path(tempfile.mkdtemp(prefix='.restore-', dir=parent.parent))
    try:
        # Revalidate all input bytes before publishing the entire role group in
        # one rename. A failed/crashed staging tree is never a target role home.
        for role, home in homes.items():
            (staging/home.name).mkdir(mode=0o700)
            for row in manifest['files']:
                rel = PurePosixPath(row['path'])
                if rel.parts[0] != role: continue
                dst = staging/home.name/Path(*rel.parts[1:])
                dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                data = read_bytes(backup/row['path'])
                require(len(data) == row['bytes'] and digest(data) == row['sha256'], 'Backup changed during restore')
                write(dst, data)
        if server_port is not None or issuer_port is not None:
            from urllib.parse import urlsplit
            require(all(type(p) is int and 1024 <= p <= 65535 for p in (server_port,issuer_port))
                    and server_port != issuer_port, 'Two distinct explicit high TLS ports required')
            server_cfg=staging/homes['server'].name/'server.json'
            cfg=json.loads(read_bytes(server_cfg))
            require(cfg.get('transport') == 'tls' and all(urlsplit(cfg[k]).hostname != '127.0.0.1'
                    for k in ('externalOrigin','issuer')), 'Only stable TLS DNS identities support listener rebind')
            for file, delta in ((server_cfg,dict(port=server_port,issuerPort=issuer_port)),
                    (staging/homes['server'].name/'private/introspection.json',dict(resourcePort=server_port,issuerPort=issuer_port)),
                    (staging/homes['issuer'].name/'issuer-v1.json',dict(resourcePort=server_port,issuerPort=issuer_port))):
                value=json.loads(read_bytes(file));value.update(delta)
                file.unlink();write(file,encoded(value))
        pending = quarantine(staging/homes['server'].name/'server.sqlite3', manifest['backupId'])
        receipt = dict(format=FORMAT, backupId=manifest['backupId'], sourceCommit=manifest['sourceCommit'],
                       restoredAt=datetime.now(timezone.utc).isoformat(), pendingCalls=pending,
                       oldInodeProofsMigrated=False, admission='closed-until-explicit-restore-release')
        write(staging/'recovery.json', encoded(receipt))
        write(staging/homes['agent'].name/'private/recovery-state.json', encoded(dict(backupId=manifest['backupId'], oldHomeRequiredForForensics=True)))
        for p in staging.rglob('*'):
            if p.is_file() and p.suffix in ('.sqlite3','.sqlite','.db'): db_check(p)
        os.replace(staging, parent)
        fd = os.open(parent.parent, os.O_RDONLY | os.O_DIRECTORY); os.fsync(fd); os.close(fd)
        return receipt
    finally:
        if staging.exists(): shutil.rmtree(staging)

def release(server, backup_id):
    require(re.fullmatch('[0-9a-f]{32}', backup_id or ''), 'Explicit backup acknowledgement required')
    with open_home(server, 'server') as home, home.lock(), closing(sqlite3.connect(home.path/'server.sqlite3')) as db:
        with db:
            row = db.execute('SELECT operation_id FROM lifecycle_control WHERE singleton=1').fetchone()
            require(row and row[0] == 'restore:'+backup_id, 'Restore acknowledgement mismatch')
            db.execute("UPDATE lifecycle_control SET draining=0 WHERE singleton=1")
    return dict(newAdmissionsEnabled=True, oldCallsReplayAllowed=False, backupId=backup_id)

def cli(args):
    require(args.home is not None, 'Explicit --home required for recovery commands')
    if args.action == 'backup-verify': result = verify(args.from_backup)
    elif args.action == 'restore-release': return release(Path(args.home), args.acknowledge)
    elif args.action == 'backup':
        result = snapshot(Path(args.home), args.issuer_home, args.agent_home, args.output, args.source_commit)
    else: return restore(args.from_backup, Path(args.home), args.issuer_home, args.agent_home,
                         server_port=args.server_port,issuer_port=args.issuer_port)
    # CLI never prints the private manifest, filenames or credentials.
    return dict(verified=True, backupId=result['backupId'], files=len(result['files']), schemas=result['schemas'])
