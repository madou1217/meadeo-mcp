"""Recover a real three-role snapshot on Linux and reconnect a real Mac agent."""
from contextlib import closing
import json
import shutil
import sqlite3
import time
from urllib.parse import urlsplit
from tools.m12.run import ROOT,E,PY,SSH,save
from tools.m12.tls import RESOURCE,ISSUER,Wire,port
from tools.m12.linux import Linux
from tools.m10.acceptance import client
from meadeo_mcp.server.state import open_home

def run(h, snapshot, context_home, pending_id, revoked, completed_id):
    remote=Linux(h);report=dict(topology='linux-22008-server-issuer-with-real-Mac-agent',passed=False)
    original_live=h.live;old_query=h.db_query
    try:
        h.stop_roles();remote.setup()
        remote.send_tar([(snapshot,'snapshot'),(original_live/'test-ca.pem','test-ca.pem')])
        sp,ip=remote.ports
        args=['--home',remote.base+'/source/server','server','restore','--from',remote.base+'/snapshot',
              '--issuer-home',remote.base+'/source/issuer','--agent-home',remote.base+'/source/agent',
              '--server-port',str(sp),'--issuer-port',str(ip)]
        restored=json.loads(remote.native(args).stdout)
        # The original Mac agent writer is stopped and its directory lock is
        # held throughout this Linux three-role snapshot. The Linux agent home
        # is an offline credential/safety-state mirror; it never runs an agent.
        with open_home(h.agent_home,'agent') as local_agent,local_agent.lock():
            backup=json.loads(remote.native(['--home',remote.base+'/source/server','server','backup',
                 '--issuer-home',remote.base+'/source/issuer','--agent-home',remote.base+'/source/agent',
                 '--source-commit',__import__('tools.m12.run',fromlist=['CHECKPOINT']).CHECKPOINT,
                 '--output',remote.base+'/linux-backup']).stdout)
        recovered=remote.base+'/recovered'
        receipt=json.loads(remote.native(['--home',recovered+'/server','server','restore','--from',remote.base+'/linux-backup',
                '--issuer-home',recovered+'/issuer','--agent-home',recovered+'/agent','--server-port',str(sp),'--issuer-port',str(ip)]).stdout)
        # Independently recover the Mac's necessary agent configuration from
        # the same source backup into another new inode tree.
        local= h.original_root/'linux-client'
        p=h.cli('Mac-agent-new-home-for-Linux',local/'server','server','restore','--from',snapshot,
                '--issuer-home',local/'issuer','--agent-home',local/'agent')
        for n in ('admin','client',context_home.name,'deps'):shutil.copytree(original_live/n,local/n,symlinks=True)
        shutil.copyfile(original_live/'test-ca.pem',local/'test-ca.pem');(local/'test-ca.pem').chmod(0o600)
        h.live=local;h.agent_home=local/'agent';context_home=local/context_home.name
        h.sp,h.ip=port(),port();h.mapfile=local/'transport-map.json'
        report['localForwardPorts']=[h.sp,h.ip]
        h.mapping={urlsplit(RESOURCE).hostname:h.sp,urlsplit(ISSUER).hostname:h.ip};save(h.mapfile,h.mapping)
        h.wire=Wire(local/'test-ca.pem',{RESOURCE:h.sp,ISSUER:h.ip})
        remote.py("import json,pathlib;p=pathlib.Path("+repr(remote.base)+")/'map.json';p.write_text(json.dumps({'mcp.meadeo.com':"+str(sp)+",'issuer.mcp.meadeo.com':"+str(ip)+"}));p.chmod(0o600)")
        forward=SSH[:-1]+['-o','ExitOnForwardFailure=yes','-N','-L',f'127.0.0.1:{h.sp}:127.0.0.1:{sp}',
                         '-L',f'127.0.0.1:{h.ip}:127.0.0.1:{ip}',SSH[-1]]
        tunnel=h.start('linux-ssh-forward',forward,local/'linux-ssh-forward.log')
        time.sleep(.3);assert tunnel.poll() is None
        h.db_query=lambda sql,params=():remote.query(recovered+'/server',sql,params)
        integrity=json.loads(remote.py("import sqlite3,pathlib,json;r=pathlib.Path("+repr(recovered)+");out={};\nfor p in r.rglob('*.sqlite3'):\n d=sqlite3.connect(str(p));out[str(p.relative_to(r))]={'integrity':d.execute('PRAGMA integrity_check').fetchall(),'foreignKeys':d.execute('PRAGMA foreign_key_check').fetchall()}\nprint(json.dumps(out))").stdout)
        assert all(v['integrity']==[['ok']] and not v['foreignKeys'] for v in integrity.values())
        report.update(integrity=integrity,backup=backup,restore=receipt,sourceRestore=restored,
                      localAgentWriterLockedDuringLinuxBackup=True,LinuxAgentExecuted=False)
        env=dict(SSL_CERT_FILE=remote.base+'/test-ca.pem',M12_TRANSPORT_MAP=remote.base+'/map.json')
        def start_roles():
            issuer=remote.process('linux-issuer',[remote.node,remote.base+'/deps/issuer.mjs',recovered+'/issuer/issuer-v1.json'],extra_env=env)
            h.wait(ISSUER+'/.well-known/openid-configuration',issuer)
            server=remote.process('linux-server',[remote.python,'-B',remote.base+'/src/tools/m12/entry.py','--home',recovered+'/server','server','serve'],extra_env=env)
            h.wait(RESOURCE+'/readyz',server,allow_draining=True)
            return issuer,server
        issuer,server=start_roles()
        # Observe a complete locked startup, then explicitly release only new
        # admissions offline and restart. Pending original calls stay fenced.
        time.sleep(.4);remote.stop('linux-server');remote.stop('linux-issuer')
        release=json.loads(remote.native(['--home',recovered+'/server','server','restore-release','--acknowledge',backup['backupId']]).stdout)
        report['release']=release;issuer,server=start_roles()
        auth=h.authorize('member');status,_,valid,_=h.exchange(auth);assert status==200 and valid['scope']=='devices:read'
        assert h.introspect(revoked['access_token'])[2]['active'] is False
        status,_,error,_=h.wire.send(ISSUER+'/token',form=dict(grant_type='refresh_token',refresh_token=revoked['refresh_token'],client_id=h.clients['member'],resource=RESOURCE+'/mcp'))
        assert status==400 and error['error']=='invalid_grant'
        report['OAuth']=dict(originalClientId=h.clients['member'],exactCallback=h.callbacks['member'],scope=valid['scope'],
                            codeExchange=200,revokedAccessActive=False,revokedRefreshStatus=status)
        h.agent_proc=h.start('agent-linux-recovered',[PY,'-m','meadeo_mcp','--home',h.agent_home,'agent','run'],local/'agent-linux-recovered.log')
        with h.mapped():
            for _ in range(150):
                st=h.admin_request('POST','/api/v1/devices/show',dict(deviceId=h.device,includeLeases=False))
                if st['status']=='online':break
                time.sleep(.1)
            else:raise RuntimeError('Real Mac agent did not join recovered Linux server')
            for _ in range(100):
                p=h.cli('Linux-reconfirm-root',local/'admin','ctl','--url',h.base,'workspaces','confirm-root','--id',h.workspace,ok=False,record=False)
                if p.returncode==0:break
                time.sleep(.15)
            else:raise RuntimeError('Linux recovered root confirmation failed')
            h.cli('Linux-reopen-retained-context',context_home,'host','connect','--url',h.base)
            with client(h,context_home) as c:
                completed=c.call('get_tool_result',dict(call_id=completed_id));assert completed['state']=='succeeded'
                pending=c.call('get_tool_result',dict(call_id=pending_id),allow_error=True);assert pending['state']=='reconciling'
                read=c.settle(c.call('read_file',dict(deviceId=h.device,workspaceId=h.workspace,path='shared/restore.txt',offset=0,length=1024)))
                assert read['state']=='succeeded'
        dispatch=h.db_query("SELECT count(*) n FROM events WHERE call_id=? AND type='dispatching'",(pending_id,))[0]['n']
        assert dispatch==0 and not (h.ws/'shared/never-replay.txt').exists()
        report['calls']=dict(completed=completed_id,pending=pending_id,pendingState=pending['state'],pendingDispatches=dispatch,
                              newReadCallId=read['call_id'],sentinelAbsent=True,deviceId=h.device)
        report['wire']=h.wire.records;report['passed']=True
    finally:
        h.stop(h.agent_proc)
        remote.cleanup();h.db_query=old_query
        report['remote']=remote.report;save(E/'restore-linux.json',report)
    return report
