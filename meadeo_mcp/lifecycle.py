"""Explicit, owner-private native installation and offline-consistent recovery.

This manager lives outside release/site; PREVIOUS need not contain this module.
No system service manager is called. The only processes it can stop are its own
recorded children whose command AND birth time still match.
"""
from __future__ import annotations
import argparse
from contextlib import contextmanager, closing
import csv
import base64
try:
    import fcntl
except ImportError:
    fcntl = None
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import plistlib
import re
import secrets
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import time
import urllib.request
import zipfile


class LifecycleError(Exception):
    def __init__(self, code, detail=''):
        self.code, self.detail = code, detail
        super().__init__(code + (': ' + detail if detail else ''))


def fail(code, detail=''):
    raise LifecycleError(code, detail)


def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1024*1024), b''): h.update(b)
    return h.hexdigest()


def redact(s):
    s = re.sub(r'(?i)(authorization|cookie|set-cookie)\s*[:=][^\n]*', r'\1: <removed>', s)
    s = re.sub(r'(?i)(bearer\s+|(?:access_token|refresh_token|client_secret|password)["\s:=]+)[^\s",}]+', r'\1<removed>', s)
    return re.sub(r'https?://[^\s"<>]*(?:interaction|auth\?|callback\?)[^\s"<>]*', '<private-url>', s)


def directory(p, create=False):
    p = Path(p).absolute()
    if '..' in p.parts or p == Path('/'): fail('unsafe_path')
    # Every ancestor must be a real directory, protected against other writers.
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in p.parts[1:]:
            try: nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                if not create: raise
                os.mkdir(part, 0o700, dir_fd=fd)
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd); fd = nxt
            if os.fstat(fd).st_mode & 0o022: fail('unsafe_parent')
        st = os.fstat(fd)
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700: fail('private_directory_required')
    finally: os.close(fd)
    return p


def read(p):
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
            fail('private_file_required')
        return json.load(f)


def write(p, value):
    p = Path(p); directory(p.parent)
    if p.exists() or p.is_symlink(): read(p)
    tmp = p.parent / ('.m18-' + secrets.token_hex(8))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(value, f, indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, p)
        fd = os.open(p.parent, os.O_RDONLY); os.fsync(fd); os.close(fd)
    finally:
        if tmp.exists(): tmp.unlink()


def tree(p):
    """No links or special files in managed packages/backups; never follow them."""
    rows = []
    for base, dirs, files in os.walk(p, followlinks=False):
        for name in dirs + files:
            f = Path(base)/name; st = f.lstat()
            if stat.S_ISDIR(st.st_mode):
                if stat.S_IMODE(st.st_mode) != 0o700: fail('private_directory_required')
            elif stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid():
                if stat.S_IMODE(st.st_mode) != 0o600: fail('private_file_required')
                rows.append(dict(path=str(f.relative_to(p)), sha256=sha(f), bytes=st.st_size))
            else: fail('unsafe_tree_entry')
    return sorted(rows, key=lambda r: r['path'])


def copytree(src, dst):
    directory(dst, True)
    for row in tree(src):
        p = Path(dst)/row['path']; directory(p.parent, True)
        shutil.copy2(Path(src)/row['path'], p)
        p.chmod(0o600)


@contextmanager
def lock(root):
    root = directory(root)
    fd = os.open(root/'.lifecycle.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.getuid() or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600: fail('unsafe_lock')
        try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError: fail('lifecycle_busy')
        yield root
    finally: os.close(fd)


def manifest(package, expected):
    package = Path(package).absolute(); m = json.loads((package/'manifest.json').read_text())
    if m['wheelSha256'] != expected or not re.fullmatch('[0-9a-f]{64}', expected): fail('package_digest_mismatch')
    for row in m['files']:
        path = PurePosixPath(row['path'])
        if path.is_absolute() or '..' in path.parts: fail('unsafe_package_path')
        f = package/str(path)
        if f.is_symlink() or not f.is_file() or sha(f) != row['sha256']: fail('package_digest_mismatch')
    wheel = package/m['wheel']
    if sha(wheel) != expected: fail('package_digest_mismatch')
    with zipfile.ZipFile(wheel) as z:
        names = z.namelist()
        if len(names) != len(set(names)): fail('duplicate_wheel_path')
        if sum(n.file_size for n in z.infolist()) > 64*1024*1024: fail('package_too_large')
        for n in z.infolist():
            p = PurePosixPath(n.filename)
            if p.is_absolute() or '..' in p.parts or stat.S_ISLNK(n.external_attr >> 16): fail('unsafe_wheel_path')
        rec = [n for n in names if n.endswith('.dist-info/RECORD')]
        if len(rec) != 1: fail('invalid_wheel_record')
        rows = list(csv.reader(io.StringIO(z.read(rec[0]).decode())))
        if {r[0] for r in rows} != {n.filename for n in z.infolist() if not n.is_dir()}: fail('incomplete_wheel_record')
        for name, digest, size in rows:
            if name == rec[0]: continue
            data = z.read(name)
            want = 'sha256=' + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()
            if digest != want or str(len(data)) != size: fail('invalid_wheel_record')
    if (platform.system(), platform.machine()) not in [('Darwin','arm64'), ('Linux','x86_64')]: fail('unsupported_platform')
    if sys.version_info[:2] != (3,13): fail('python_3_13_required')
    if m['schema'] not in (21,22) or m['version'] not in ('0.2.0a3','0.2.0a4','0.2.0a5'): fail('unsupported_release')
    return m


def runtime_check(python,node,requirements):
    code=('import sys,json,importlib.metadata as m;req=json.loads(sys.argv[1]);'
          'actual={k:m.version(k) for k in req};'
          'assert sys.version_info[:2]==(3,13) and actual==req;'
          'print(json.dumps(dict(python=sys.version.split()[0],dependencies=actual)))')
    p=subprocess.run([python,'-I','-B','-c',code,json.dumps(requirements)],capture_output=True,text=True,timeout=15)
    if p.returncode:fail('python_dependency_runtime_mismatch',redact(p.stderr)[:300])
    n=subprocess.run([node,'--version'],capture_output=True,text=True,timeout=10)
    if n.returncode or n.stdout.strip()!='v24.15.0':fail('node_24_15_0_required',redact(n.stderr)[:300])
    return {**json.loads(p.stdout), 'node':n.stdout.strip()}


def install_release(root, package, expected):
    m = manifest(package, expected); release = root/'releases'/expected
    if release.exists():
        receipt = read(release/'receipt.json')
        if receipt['files'] != [r for r in tree(release) if r['path'] != 'receipt.json']: fail('installed_release_changed')
        return m
    directory(root/'releases', True)
    stage = directory(root/'releases'/('.stage-'+secrets.token_hex(8)), True)
    try:
        site = directory(stage/'site', True)
        with zipfile.ZipFile(Path(package)/m['wheel']) as z:
            for n in z.infolist():
                if n.is_dir(): continue
                p = site/n.filename; directory(p.parent, True)
                with open(p,'xb') as f: f.write(z.read(n))
                p.chmod(0o600)
        bundle = directory(stage/'bundle', True)
        for row in m['files']:
            p = bundle/row['path']; directory(p.parent, True); shutil.copyfile(Path(package)/row['path'], p); p.chmod(0o600)
        write(stage/'manifest.json', m)
        write(stage/'receipt.json', dict(files=tree(stage)))
        os.rename(stage, release)
    finally:
        if stage.exists(): shutil.rmtree(stage)
    return m


def release(root, current=None):
    current = current or read(root/'current.json')
    digest = current['sha256']
    if not re.fullmatch('[0-9a-f]{64}', digest): fail('invalid_current')
    p = root/'releases'/digest
    receipt = read(p/'receipt.json')
    if receipt['files'] != [r for r in tree(p) if r['path'] != 'receipt.json']: fail('installed_release_changed')
    return p, read(p/'manifest.json')


def install(args):
    # Verify every input before creating installation state.
    m = manifest(args.package, args.sha256)
    runtime_check(sys.executable,args.node,m.get('dependencies',{}))
    components = ['server','agent'] if args.component == 'both' else [args.component]
    if 'server' in components and (not args.issuer_mode or not args.server_port or not args.issuer_url): fail('explicit_issuer_and_port_required')
    if args.issuer_mode == 'managed' and not args.issuer_port: fail('issuer_port_required')
    if args.server_port is not None and (args.server_port < 1024 or args.server_port in (9527,9528,18777)):fail('unsafe_listener_port')
    if args.issuer_port is not None and (args.issuer_port < 1024 or args.issuer_port in (9527,9528,18777) or args.issuer_port==args.server_port):fail('unsafe_listener_port')
    root = directory(args.root, True)
    with lock(root):
        if not (root/'install.json').exists() and any(p.name!='.lifecycle.lock' for p in root.iterdir()):
            fail('nonempty_installation_root')
        cfg = dict(component=args.component, issuerMode=args.issuer_mode if 'server' in components else None,
                   python=str(Path(sys.executable).absolute()), node=args.node,
                   serverPort=args.server_port, issuerPort=args.issuer_port, issuerUrl=args.issuer_url)
        if (root/'install.json').exists():
            if read(root/'install.json') != cfg: fail('installation_options_differ')
            current = read(root/'current.json')
            if current['sha256'] != args.sha256: fail('use_upgrade_for_different_package')
            release(root); return dict(installed=True, idempotent=True, **current)
        install_release(root, args.package, args.sha256)
        for role in components + (['issuer'] if args.issuer_mode == 'managed' and 'server' in components else []): directory(root/'data'/role, True)
        if 'server' in components:
            write(root/'data/server/server.json', dict(schemaVersion=1,host='127.0.0.1',port=args.server_port,issuer=args.issuer_url))
        for name in ('logs','backups','service-files','run'): directory(root/name, True)
        shutil.copyfile(__file__, root/'manager.py'); (root/'manager.py').chmod(0o600)
        write(root/'install.json', cfg)
        write(root/'current.json', dict(sha256=args.sha256, version=m['version'], schema=m['schema']))
        return dict(installed=True, idempotent=False, **read(root/'current.json'))


def role_argv(root, role, current=None):
    p, m = release(root, current); cfg = read(root/'install.json')
    if role == 'issuer':
        if cfg['issuerMode'] != 'managed': fail('external_issuer_not_managed')
        return [cfg['node'], str(p/'bundle/issuer/issuer.mjs'), str(root/'data/issuer/issuer-v1.json')]
    if role not in ('server','agent') or cfg['component'] not in (role,'both'): fail('component_not_installed')
    code = 'import sys;sys.path.insert(0,'+repr(str(p/'site'))+');from meadeo_mcp.cli import main;sys.exit(main())'
    return [cfg['python'], '-B','-c',code,'--home',str(root/'data'/role),role,'serve' if role=='server' else 'run']


def fingerprint(pid):
    p = subprocess.run(['ps','-ww','-p',str(pid),'-o','lstart=','-o','command='], capture_output=True, text=True)
    if p.returncode: return ''
    fields = p.stdout.strip().split(None,5)
    if len(fields)!=6:return ''
    # Homebrew Python re-execs Python.app on Darwin. Its birth time and the
    # complete managed arguments stay stable across that interpreter handoff.
    command=fields[5].split(None,1)
    return ' '.join(fields[:5])+ ' ' + (command[1] if len(command)>1 else command[0])


def running(root):
    result = {}
    for role in ('server','issuer','agent'):
        f = root/'run'/(role+'.json')
        if not f.exists(): continue
        rec = read(f); observed = fingerprint(rec['pid'])
        if observed and str(root) in observed and observed != rec['fingerprint']:
            fail('managed_process_identity_changed',role)
        if observed and '<defunct>' not in observed and observed == rec['fingerprint']: result[role] = rec
    return result


def stop(root):
    for role, rec in running(root).items():
        if str(root) not in rec['fingerprint']: fail('process_ownership_unproven')
        os.kill(rec['pid'], signal.SIGTERM)
    deadline = time.monotonic()+20
    while time.monotonic() < deadline:
        # Reap direct children when called as a library, without touching others.
        for f in (root/'run').glob('*.json'):
            try: os.waitpid(read(f)['pid'], os.WNOHANG)
            except ChildProcessError: pass
        if not running(root): return dict(stopped=True)
        time.sleep(.1)
    fail('normal_shutdown_timeout')


def spawn(root, role, current=None):
    if role in running(root): fail('managed_process_already_running',role)
    _, m = release(root,current)
    schema = db_snapshot(root)['schema']
    if schema is not None and schema != m['schema']:
        fail('schema_requires_explicit_migration_or_restore')
    argv = role_argv(root, role, current)
    log = root/'logs'/(role+'-'+secrets.token_hex(4)+'.log')
    fd = os.open(log,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:
        p = subprocess.Popen(argv, cwd=root, stdout=f, stderr=f, env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'},start_new_session=True)
    time.sleep(.15)
    rec = dict(pid=p.pid, fingerprint=fingerprint(p.pid), log=str(log))
    if not rec['fingerprint']:
        p.wait(timeout=5);fail('candidate_start_failed',redact(log.read_text())[:300])
    try: write(root/'run'/(role+'.json'),rec)
    except BaseException:
        p.terminate();p.wait(timeout=10);raise
    return p, log


def service_run(root, role):
    """Foreground service supervisor; all writers use the same child registry.

    Hold the installation lock only during spawn/registration. Stop, backup and
    apply must be able to acquire it while this supervisor waits for its child.
    """
    proc = None
    def forward(signum, frame):
        if proc is not None and proc.poll() is None: proc.send_signal(signum)
    previous = {s:signal.signal(s,forward) for s in (signal.SIGTERM,signal.SIGINT)}
    try:
        with lock(root) as root:
            proc, log = spawn(root,role)
            rec = read(root/'run'/(role+'.json'))
        status = proc.wait()
        if status not in (0,-signal.SIGTERM,-signal.SIGINT):
            fail('service_child_failed',str(status)+': '+redact(log.read_text())[:300])
        return dict(stopped=True,role=role,exit=status)
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate();proc.wait(timeout=20)
        for s,handler in previous.items():signal.signal(s,handler)
        if proc is not None:
            # Another lifecycle operation may own the lock while stopping us.
            for _ in range(250):
                try:
                    with lock(root):
                        path=root/'run'/(role+'.json')
                        if path.exists() and read(path)==rec: path.unlink()
                    break
                except LifecycleError as exc:
                    if exc.code!='lifecycle_busy':raise
                    time.sleep(.1)


def check_http(url):
    with urllib.request.urlopen(url,timeout=2) as r: return r.status,json.load(r)


def start(root, current=None):
    if running(root): fail('managed_process_already_running')
    cfg = read(root/'install.json'); p, m = release(root,current)
    schema = db_snapshot(root)['schema']
    if schema is not None and schema != m['schema']:
        fail('schema_requires_explicit_migration_or_restore')
    started=[]
    try:
        roles = (['issuer'] if cfg['issuerMode']=='managed' else []) + (['server'] if cfg['component'] in ('server','both') else [])
        if cfg['component'] in ('agent','both') and (root/'data/agent/agent-v1.json').exists(): roles.append('agent')
        for role in roles:
            proc, log = spawn(root,role,current); started.append(proc)
            if role=='agent':
                time.sleep(.5)
                if proc.poll() is not None: fail('candidate_start_failed',role+': '+redact(log.read_text())[:300])
                continue
            url = cfg['issuerUrl']+'/.well-known/openid-configuration' if role=='issuer' else 'http://127.0.0.1:'+str(cfg['serverPort'])+'/readyz'
            for _ in range(100):
                if proc.poll() is not None: fail('candidate_start_failed',role+': '+redact(log.read_text())[:300])
                try:
                    status, body = check_http(url)
                    if status == 200:
                        time.sleep(.2)
                        if proc.poll() is None: break
                except Exception: pass
                time.sleep(.1)
            else: fail('candidate_health_timeout',redact(log.read_text())[:300])
        if 'server' in roles:
            _, identity = check_http('http://127.0.0.1:'+str(cfg['serverPort'])+'/healthz')
            if identity.get('version') != m['version'] or identity.get('schemaVersion') != m['schema']:
                fail('candidate_identity_mismatch')
        return dict(started=roles,version=m['version'],sha256=current['sha256'] if current else read(root/'current.json')['sha256'])
    except BaseException:
        stop(root)
        raise


def run_command(root, argv):
    p = subprocess.run(argv,cwd=root,capture_output=True,text=True,timeout=60)
    if p.returncode: fail('role_command_failed',redact(p.stderr)[:300])
    return p


def db_snapshot(root):
    p=root/'data/server/server.sqlite3'
    if not p.exists(): return dict(schema=None,blockers=[])
    with closing(sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=2)) as db:
        db.execute('BEGIN')
        schema=db.execute('PRAGMA user_version').fetchone()[0]
        blockers=[]
        # Complete keyset walk, no LIMIT-before-filter or truncated first page.
        for table,key,condition in (
            ('call_details','call_id',"state NOT IN ('succeeded','failed')"),
            ('workspace_write_leases','lease_id',"state != 'released'"),
            ('m9_executions','execution_id',"state NOT IN ('terminal','unrecoverable') OR coalesce(group_gone,0)!=1")):
            after=''
            while True:
                rows=db.execute('SELECT '+key+',state FROM '+table+' WHERE '+key+'>? AND ('+condition+') ORDER BY '+key+' LIMIT 100',(after,)).fetchall()
                if not rows:break
                blockers.extend(dict(table=table,id=row[0],state=row[1]) for row in rows);after=rows[-1][0]
        maintenance=bool(db.execute('SELECT draining FROM lifecycle_control WHERE singleton=1').fetchone()[0]) if schema==22 else None
        return dict(schema=schema,blockers=blockers,drained=not blockers,maintenance=maintenance,
                    connectionLeases=db.execute('SELECT count(*) FROM device_leases WHERE ended_at IS NULL').fetchone()[0])


def latch(root,value,op):
    snap=db_snapshot(root)
    if snap['schema']!=22:return
    with closing(sqlite3.connect(root/'data/server/server.sqlite3',timeout=2)) as db:
        db.execute('UPDATE lifecycle_control SET draining=?,operation_id=?,changed_at=? WHERE singleton=1',(int(value),op,str(time.time())))
        db.commit()


def backup_verify(root,path):
    path=directory(path)
    # Backup locations are local to this installation; cross-instance input denied.
    if path.parent != root/'backups': fail('foreign_backup')
    index=read(path/'backup.json')
    actual=[r for r in tree(path) if r['path']!='backup.json']
    if actual!=index['files']: fail('backup_digest_mismatch')
    for row in actual:
        if row['path'].endswith('-wal') and row['bytes']:
            fail('backup_not_checkpointed')
        if row['path'].endswith(('.sqlite3','.sqlite','.db')):
            with closing(sqlite3.connect((path/row['path']).as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
                if db.execute('PRAGMA quick_check').fetchone()[0]!='ok' or db.execute('PRAGMA foreign_key_check').fetchone(): fail('backup_integrity_failed')
    cfg=read(path/'install.json')
    if cfg!=read(root/'install.json'): fail('backup_installation_mismatch')
    if index['current']!=read(path/'current.json'):fail('backup_pointer_mismatch')
    p,m=release(root,index['current'])
    dbpath=path/'data/server/server.sqlite3'
    if dbpath.exists():
        with closing(sqlite3.connect(dbpath.as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
            if db.execute('PRAGMA user_version').fetchone()[0]!=m['schema']:fail('backup_schema_mismatch')
    return index


def backup_offline(root,tag='backup'):
    if running(root):fail('offline_backup_required')
    snap=db_snapshot(root)
    if snap['blockers']:fail('tasks_not_drained')
    # Closed writers plus a successful truncate checkpoint make each main DB a
    # complete recovery image. Verification uses immutable reads so it cannot
    # create a new SHM/WAL pair and invalidate the recorded backup digest.
    for dbpath in (root/'data').rglob('*.sqlite3'):
        with closing(sqlite3.connect(dbpath)) as db:
            result=db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
            if result and result[0]:fail('backup_checkpoint_busy')
            if db.execute('PRAGMA quick_check').fetchone()[0]!='ok' or db.execute('PRAGMA foreign_key_check').fetchone():fail('backup_integrity_failed')
    path=directory(root/'backups'/(tag+'-'+str(time.time_ns())),True)
    for name in ('data','service-files'): copytree(root/name,path/name)
    for name in ('current.json','install.json'):
        shutil.copyfile(root/name,path/name);(path/name).chmod(0o600)
    write(path/'backup.json',dict(current=read(root/'current.json'),files=tree(path),createdAt=time.time(),schema=snap['schema']))
    backup_verify(root,path)
    write(root/'last-backup.json',dict(path=str(path)))
    return path


def backup_create(root):
    snap=db_snapshot(root)
    if snap['blockers']:fail('tasks_not_drained')
    was=bool(running(root));stop(root)
    try: path=backup_offline(root)
    finally:
        if was:start(root)
    return dict(verified=True,path=str(path))


def preflight(root,package,expected,minimum=0,require_backup=True):
    if minimum < 0:fail('invalid_disk_minimum')
    m=manifest(package,expected);cur=read(root/'current.json');release(root)
    cfg=read(root/'install.json');runtime=runtime_check(cfg['python'],cfg['node'],m.get('dependencies',{}))
    snap=db_snapshot(root)
    if snap['schema'] is not None and snap['schema']>m['schema']:fail('irreversible_schema_downgrade','Use rollback --root <root> --restore-backup <verified-backup>')
    if cur['version']>m['version']: fail('unsupported_version_downgrade')
    if snap['schema'] not in (None,21,22) or (snap['schema'],m['schema']) not in ((None,21),(None,22),(21,21),(21,22),(22,22)):fail('no_migration_path')
    if snap['blockers']:fail('tasks_not_drained',','.join(sorted({r['state'] for r in snap['blockers']})))
    size=sum(r['bytes'] for r in tree(root/'data'))
    need=max(1024**3,m['expandedBytes']+size+512*1024**2,minimum)
    available=shutil.disk_usage(root).free
    if available<need:fail('insufficient_disk_space')
    if require_backup:
        if not (root/'last-backup.json').exists():fail('verified_backup_required')
        backup_verify(root,Path(read(root/'last-backup.json')['path']))
    return dict(passed=True,current=cur,target=m['version'],targetSha256=expected,schema=snap['schema'],drained=True,maintenance=snap.get('maintenance'),executionBlockers=0,connectionLeases=snap.get('connectionLeases',0),requestedMinimumBytes=minimum,diskRequired=need,diskAvailable=available,offlineRecheckRequired=snap['schema']==21,runtime=runtime)


def apply(root,package,expected,timeout=30,verification=None,minimum=0):
    cfg=read(root/'install.json')
    if cfg['component'] in ('server','both'):
        if verification is None:fail('native_verification_configuration_required')
        probe=read(verification)
        if set(probe)!={'home','adminHome','device','workspace','workdir'}:fail('invalid_verification_configuration')
        directory(probe['home'])
        directory(probe['adminHome'])
    if (root/'transaction.json').exists() and read(root/'transaction.json')['state'] not in ('committed','rolled_back'): fail('recovery_required','Inspect transaction.json and explicitly restore its verified backup')
    op=secrets.token_hex(16);old=read(root/'current.json')
    prior_latch=bool(db_snapshot(root).get('maintenance'))
    latch(root,True,op)
    try:
        deadline=time.monotonic()+timeout
        while db_snapshot(root)['blockers']:
            if time.monotonic()>=deadline:fail('drain_timeout')
            time.sleep(.1)
        online=preflight(root,package,expected,minimum)
        install_release(root,package,expected)
    except BaseException:
        latch(root,prior_latch,op);raise
    was=bool(running(root));stop(root)
    try:
        # V21 has no online admission gate: the stopped database is authoritative.
        offline=preflight(root,package,expected,minimum)
        backup=backup_offline(root,'pre-upgrade')
    except BaseException:
        latch(root,prior_latch,op)
        if was:start(root)
        raise
    m=manifest(package,expected);new=dict(sha256=expected,version=m['version'],schema=m['schema'])
    tx=dict(operationId=op,state='backed_up',previous=old,target=new,backup=str(backup),startedAt=time.time(),preflights=dict(online=online,offline=offline))
    write(root/'transaction.json',tx)
    try:
        if (root/'data/server/server.sqlite3').exists():
            argv=role_argv(root,'server',new);argv[-1]='migrate';run_command(root,argv)
            latch(root,True,op)
        tx['state']='migrated';write(root/'transaction.json',tx)
        # Applying a release always verifies an actual startup, including when
        # an operator has deliberately stopped the prior instance for maintenance.
        start(root,new)
        latch(root,False,op)
        if cfg['component'] in ('server','both'):
            for _ in range(300):
                with closing(sqlite3.connect(root/'data/server/server.sqlite3')) as db:
                    online=db.execute('SELECT 1 FROM device_leases WHERE device_id=? AND ended_at IS NULL AND last_heartbeat IS NOT NULL',(probe['device'],)).fetchone()
                if online:break
                time.sleep(.1)
            else:fail('verification_device_offline')
            argv=role_argv(root,'server',new)[:-4]
            run_command(root,[*argv,'--home',probe['adminHome'],'ctl','--url','http://127.0.0.1:'+str(cfg['serverPort']),
                              'workspaces','confirm-root','--id',probe['workspace']])
            argv+=['--home',probe['home'],'verify','--url','http://127.0.0.1:'+str(cfg['serverPort']),
                   '--issuer',cfg['issuerUrl'],'--device',probe['device'],'--workspace',probe['workspace'],
                   '--workdir',probe['workdir'],'--report',str(root/'logs'/('verify-'+op+'.json'))]
            run_command(root,argv)
        tx['state']='healthy';write(root/'transaction.json',tx)
        write(root/'current.json',new)
        latch(root,False,op)
        tx['state']='committed';write(root/'transaction.json',tx)
        return dict(upgraded=True,current=new,backup=str(backup),operationId=op,preflights=tx['preflights'])
    except BaseException as exc:
        stop(root)
        tx['state']='recovery_required';tx['errorCode']=getattr(exc,'code','interrupted');tx['stderrExcerpt']=redact(str(exc))[:300];write(root/'transaction.json',tx)
        raise


def restore_tree(src,dst):
    # Keep existing directory inodes, notably agent/private's sandbox identity.
    directory(dst,True)
    for child in list(dst.iterdir()):
        other=src/child.name
        if not other.exists():
            shutil.rmtree(child) if child.is_dir() and not child.is_symlink() else child.unlink()
    for child in src.iterdir():
        out=dst/child.name
        if child.is_dir():restore_tree(child,out)
        else:
            if out.exists():
                st=out.lstat()
                if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_uid!=os.getuid():fail('unsafe_restore_target')
                if sha(out)==sha(child):continue
            shutil.copy2(child,out);out.chmod(0o600)


def rollback(root,backup=None):
    if backup is None:
        if not (root/'transaction.json').exists():fail('explicit_backup_required')
        tx=read(root/'transaction.json');_,old=release(root,tx['previous'])
        schema=db_snapshot(root)['schema']
        if schema is not None and schema>old['schema']:fail('irreversible_schema_downgrade','Use rollback --root '+str(root)+' --restore-backup '+tx['backup'])
        fail('explicit_backup_required', 'Use --restore-backup; rollback never guesses a data recovery point')
    index=backup_verify(root,backup) # Validate completely before stopping or overwriting.
    if db_snapshot(root)['blockers']: fail('tasks_not_drained')
    stop(root)
    # Preserve TARGET state even when it cannot be opened by PREVIOUS.
    safety=directory(root/'backups'/('before-restore-'+str(time.time_ns())),True)
    for name in ('data','service-files'):copytree(root/name,safety/name)
    for name in ('current.json','install.json'):
        shutil.copyfile(root/name,safety/name);(safety/name).chmod(0o600)
    write(safety/'snapshot.json',dict(files=tree(safety),purpose='forensic-target-state-not-a-downgrade-backup'))
    tx=dict(state='restoring',backup=str(backup),safetySnapshot=str(safety),previous=index['current'])
    write(root/'transaction.json',tx)
    for name in ('data','service-files'):restore_tree(Path(backup)/name,root/name)
    write(root/'current.json',index['current']);latch(root,False,'restored')
    start(root)
    tx['state']='rolled_back';write(root/'transaction.json',tx)
    return dict(rolledBack=True,current=index['current'],backup=str(backup),safetySnapshot=str(safety),recoveryPoint=index['createdAt'],postRecoveryPointRecordsRetained=False)


def enable_service(root,output,kind,run_id,dry_run=False):
    if not re.fullmatch('[a-z0-9][a-z0-9-]{0,39}',run_id):fail('invalid_service_suffix')
    cfg=read(root/'install.json');roles=(['server'] if cfg['component'] in ('server','both') else [])+(['agent'] if cfg['component'] in ('agent','both') else [])+(['issuer'] if cfg['issuerMode']=='managed' else [])
    output=Path(output).absolute()
    if not dry_run:
        # Deliberately refuse persistent service manager directories.
        if any(part in ('LaunchAgents','LaunchDaemons','systemd') for part in output.parts):fail('isolated_output_required')
        directory(output,True)
    files=[]
    for role in roles:
        name='com.meadeo.self.'+run_id+'.'+role
        argv=[cfg['python'],'-B',str(root/'manager.py'),'service','run','--root',str(root),'--role',role]
        if kind=='launchd':
            data=plistlib.dumps(dict(Label=name,ProgramArguments=argv,WorkingDirectory=str(root),RunAtLoad=False,Umask=0o077,StandardOutPath=str(root/'logs'/(role+'.log')),StandardErrorPath=str(root/'logs'/(role+'.log'))));suffix='.plist'
        else:
            def quote(x):return '"'+x.replace('\\','\\\\').replace('"','\\"').replace('%','%%').replace('$','$$')+'"'
            data=('[Unit]\nDescription=Private Meadeo '+role+'\n[Service]\nType=simple\nUMask=0077\nExecStart='+' '.join(quote(x) for x in argv)+'\nRestart=no\n[Install]\nWantedBy=default.target\n').encode();suffix='.service'
        path=output/(name+suffix)
        if not dry_run:
            if path.exists() and path.read_bytes()!=data:fail('service_file_exists')
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as f:f.write(data)
        files.append(dict(name=path.name,content=data.decode() if dry_run else None,sha256=hashlib.sha256(data).hexdigest()))
    return dict(generated=files,loaded=False)


def add_commands(subs):
    p=subs.add_parser('install',help='Install a reviewed native bundle in an explicit private root')
    p.add_argument('--root',type=Path,required=True);p.add_argument('--package',type=Path,required=True);p.add_argument('--sha256',required=True)
    p.add_argument('--component',choices=['server','agent','both'],required=True);p.add_argument('--issuer-mode',choices=['managed','external'])
    p.add_argument('--server-port',type=int);p.add_argument('--issuer-port',type=int);p.add_argument('--issuer-url');p.add_argument('--node',default='node')
    p=subs.add_parser('enable-service',help='Generate isolated service files; never load them')
    p.add_argument('--root',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--kind',choices=['launchd','systemd'],required=True);p.add_argument('--run-id',required=True);p.add_argument('--dry-run',action='store_true')
    for name,actions in [('backup',['create','verify']),('upgrade',['preflight','apply']),('service',['start','stop','run','drain','resume'])]:
        p=subs.add_parser(name);a=p.add_subparsers(dest='lifecycle_action',required=True)
        for action in actions:
            q=a.add_parser(action);q.add_argument('--root',type=Path,required=True)
            if name=='upgrade':
                q.add_argument('--package',type=Path,required=True);q.add_argument('--sha256',required=True)
                q.add_argument('--min-free-bytes',type=int,default=0);q.add_argument('--drain-timeout',type=float,default=30)
                q.add_argument('--verification-file',type=Path,help='Private native verify configuration required when applying server/both')
            if name=='backup' and action=='verify':q.add_argument('--path',type=Path,required=True)
            if name=='service' and action=='run':q.add_argument('--role',choices=['server','agent','issuer'],required=True)
    p=subs.add_parser('rollback');p.add_argument('--root',type=Path,required=True);p.add_argument('--restore-backup',type=Path)


def dispatch(args):
    os.umask(0o077)
    if args.command=='install':return install(args)
    if args.command=='service' and args.lifecycle_action=='run':
        return service_run(args.root,args.role)
    with lock(args.root) as root:
        action=getattr(args,'lifecycle_action',None)
        if args.command=='enable-service':return enable_service(root,args.output,args.kind,args.run_id,args.dry_run)
        if args.command=='backup':
            if action=='create':return backup_create(root)
            index=backup_verify(root,args.path);return dict(verified=True,schema=index['schema'])
        if args.command=='upgrade':
            if action=='preflight':return preflight(root,args.package,args.sha256,args.min_free_bytes)
            return apply(root,args.package,args.sha256,args.drain_timeout,args.verification_file,args.min_free_bytes)
        if args.command=='rollback':return rollback(root,args.restore_backup)
        if args.command=='service':
            if action=='start':return start(root)
            if action=='stop':return stop(root)
            if action in ('drain','resume'):
                if db_snapshot(root)['schema']!=22:fail('online_drain_requires_schema22')
                latch(root,action=='drain','operator-'+secrets.token_hex(8))
                return dict(draining=action=='drain',state=db_snapshot(root))
    fail('unsupported_operation')


def main(argv=None):
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='command',required=True);add_commands(sub);args=p.parse_args(argv)
    try:print(json.dumps(dispatch(args)));return 0
    except (LifecycleError,OSError,ValueError,sqlite3.Error) as exc:
        print(json.dumps(dict(error=getattr(exc,'code','lifecycle_io_error'),detail=redact(str(exc))[:300])),file=sys.stderr);return 1


if __name__=='__main__':raise SystemExit(main())
