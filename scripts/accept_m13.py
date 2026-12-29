"""Exercise bounded search through the product MCP CLI and one disposable paired Mac."""
import argparse
import ctypes
import hashlib
import io
import tarfile
import gzip
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid
import time
from meadeo_mcp.rpc import envelope, exchange

from accept_m3 import ROOT, ready, require, running, utc
from accept_m4 import events
from accept_m5 import FileRun
from meadeo_mcp import search_protocol


class SearchRun(FileRun):
    def execute_search(self,through):
        self.results.update(requirement="req_34db71bcfa664426", revision=2)
        self.provision()
        upgrade = [sys.executable,str(ROOT/"deploy/m3-issuer/provision.py"),"--issuer-home",str(self.op),
                   "--server-home",str(self.server),"--upgrade-files"]
        proc = subprocess.run(upgrade,capture_output=True,text=True)
        require(proc.returncode == 0,"File scope upgrade")
        self.results["policyUpgrades"].append(dict(command=upgrade,exit=proc.returncode))
        agent_cmd = [sys.executable,"-m","meadeo_mcp","--home",str(self.root/"agent"),"agent","run"]
        if getattr(self, "instrumented", False):
            agent_cmd = [sys.executable, str(ROOT/"scripts/fixture_m13.py"), "agent", str(self.root)]
        with running(["node","issuer.mjs",str(self.formal)],self.deps,self.op/"issuer.log") as issuer:
            ready(issuer,self.issuer+"/.well-known/openid-configuration")
            with self.service_process() as service:
                self.service = service
                self.authorize("admin")
                self.admin_token = self.credentials("admin")["accessToken"]
                self.command("client","auth","login","--url",self.base,"--calls-read","--files-read","--files-write",
                             env=self.login_env("client","client"))
                self.device = self.pair()
                with running(agent_cmd,ROOT,self.agent_log) as agent:
                    self.registered_device(self.device)
                    ws = self.workspaces("add","--device",self.device,"--path",str(self.fixture),
                                         "--permissions","read,write","--label","M13 search fixture")
                    self.binding = dict(deviceId=self.device,workspaceId=ws["workspaceId"])
                    self.results["workspace"] = ws
                    if getattr(self, "scenario", None):
                        self.special(agent)
                    elif through:
                        self.exercise(through,agent)
                    else:
                        self.continuity(agent,agent_cmd)
                require(agent.returncode == 0,"Agent shutdown")
        require(issuer.returncode == 0,"Issuer shutdown")
        self.results.update(finished=utc(),through=through)

    def exercise(self,through,agent):
        data = "needle one\nplain\nneedle three\n"
        self.call("write_file",path="a.txt",mode="rewrite",content=data)
        args = dict(path=".",pattern="needle",searchType="content",maxFileSize=1048576,timeout_ms=5000,pageSize=2)
        if through >= 3:
            self.call("create_directory",path="sub")
            self.call("write_file",path="sub/b.txt",mode="rewrite",content="one\nneedle two\nthree\nneedle four\n")
            self.call("write_file",path="sub/needle-name.txt",mode="rewrite",content="needle five\n")
        if through == 5:
            self.manifest()
        page = self.call("start_search",**args)
        require(page["results"] == [dict(path="a.txt",lineNumber=i,snippet=line,truncated=False)
                                    for i,line in ((1,"needle one"),(3,"needle three"))],"First page mismatch")

        self.results["firstPage"] = page
        if through == 2:
            self.call("create_directory",path=".cache")
            self.call("write_file",path=".cache/decoy",mode="rewrite",content="needle")
            capped = self.call("start_search",**{**args,"maxFileSize":8})
            require(capped["reason"]=="no_match" and capped["skipped"]=={"excluded":1,"oversize":1}
                    and capped["readBytes"]==0,"Size/exclusion before read")
            short = self.call("start_search",**{**args,"timeout_ms":1})
            require(short["searchState"]=="timed_out" and short["truncated"],"Worker deadline")
            self.results["bounds"] = [capped,short]

        if through >= 3:
            self.pages(page,args)
        if through >= 4:
            self.controls(agent,args)
            self.errors(args)
        if through == 5:
            self.boundaries(args)

    def manifest(self):
        expected = {"a.txt":"needle one\nplain\nneedle three\n",
                    "sub/b.txt":"one\nneedle two\nthree\nneedle four\n",
                    "sub/needle-name.txt":"needle five\n"}
        extra = {"nomatch.txt":"quiet\n","long.txt":"longmarker " + "界"*600 + "\n"}
        for folder in (".git","node_modules",".cache"):
            self.call("create_directory",path=folder)
            extra[folder+"/decoy.txt"] = "needle hidden\n"
        for name,data in extra.items():
            self.call("write_file",path=name,content=data,mode="rewrite")
        binary = b"needle\0\xff\x80"
        (self.fixture/"binary.dat").write_bytes(binary)
        with (self.fixture/"oversize.txt").open("xb") as stream:
            for _ in range(128):
                stream.write(b"needle!!"*1024)
            stream.write(b"x")
        with (self.fixture/"sparse.dat").open("xb") as stream:
            stream.truncate(512*1024)
        rows = self.results["inputManifest"] = []
        for name,data in {**expected,**extra,"binary.dat":binary,"oversize.txt":None,"sparse.dat":None}.items():
            path = self.fixture/name
            st = path.stat()
            row = dict(path=name,bytes=st.st_size,blocks=st.st_blocks,
                       source="M5 MCP" if isinstance(data,str) else "controlled fixture setup",
                       independent="stat",mode=st.st_mode & 0o777)
            if data is not None:
                with path.open("rb") as f:
                    observed = f.read(8193)
                require(observed==(data.encode() if isinstance(data,str) else data),"Known-file independent read")
                row.update(sha256=hashlib.sha256(observed).hexdigest(),independent="stat and bounded read")
            if isinstance(data,str):
                readback = self.call("read_file",path=name)
                require(readback["sha256"]==row["sha256"] and readback["content"]==data,"M5 readback")
                row.update(readCall=readback["call_id"],fixtureLines=[(i,l) for i,l in enumerate(data.splitlines(),1)
                                                                      if "needle" in l])
            rows.append(row)
        require(rows[-2]["bytes"]==1048577 and rows[-1]["blocks"]*512 < rows[-1]["bytes"],"Size/sparse fixture")

    def rpc(self,name,args,*,role="client",error=None):
        obj = super().rpc(name,args,role=role,error=error)
        if name in search_protocol.SCHEMAS and obj.get("call_id") and obj.get("state") in ("failed","succeeded"):
            self.check_receipt(obj,name,role)
        return obj

    def pages(self,first,args):
        sid = first["search_id"]
        cursor = first["nextCursor"]
        def more(token):
            return self.rpc("get_more_search_results",dict(search_id=sid,cursor=token,length=2))
        second = more(cursor)
        repeat = more(cursor)
        require(second["results"]==repeat["results"] and second["nextCursor"]==repeat["nextCursor"],"Cursor replay")
        last = more(second["nextCursor"])
        require(last["completed"] and not last["hasMore"] and last["reason"] is None,"Last page")
        matches = [(r["path"],r["lineNumber"]) for p in (first,second,last) for r in p["results"]]
        require(matches == [("a.txt",1),("a.txt",3),("sub/b.txt",2),("sub/b.txt",4),("sub/needle-name.txt",1)],
                "Ordered five fixture matches")
        other = self.call("start_search",**{**args,"searchType":"filename"})
        require([v["path"] for v in other["results"]]==["sub/needle-name.txt"]
                and "lineNumber" not in other["results"][0],"Filename result")
        self.rpc("get_more_search_results",dict(search_id=other["search_id"],cursor=cursor,length=2),error="invalid_cursor")
        self.rpc("get_more_search_results",dict(search_id=sid,cursor="fake",length=2),error="invalid_cursor")
        self.rpc("stop_search",dict(search_id=str(uuid.uuid4())),error="search_not_found")
        listed = self.call("list_searches")
        require({s["search_id"] for s in listed["searches"]}=={sid,other["search_id"]},"Confirmed sessions only")
        self.results["pages"] = dict(first=first,second=second,repeated=repeat,last=last,listed=listed)

    def control_fixture(self):
        self.call("create_directory",path="control")
        token = self.credentials("client")["accessToken"]
        records = self.results["controlInputs"] = []
        payload = "needle in control\n"
        digest = hashlib.sha256(payload.encode()).hexdigest()
        for i in range(512):
            path = f"control/{i:04d}.txt"
            params = {"name":"write_file","arguments":{**self.binding,"path":path,"content":payload,"mode":"rewrite"}}
            msg,headers = envelope("tools/call",params)
            response = exchange(self.base,token,msg,headers,5)
            data = response["result"]["structuredContent"]
            require(not response["result"].get("isError") and data["afterSha256"]==digest,"M5 control input")
            records.append(dict(path=path,rpcId=msg["id"],call_id=data["call_id"],bytes=data["afterBytes"],sha256=digest))

    def sample(self,agent,worker):
        group = subprocess.run(["pgrep","-g",str(worker)],capture_output=True,text=True)
        require(group.returncode in (0,1),"Process group observation")
        ids = sorted({agent.pid,worker,*map(int,group.stdout.split())})
        cmd = ["ps","-p",",".join(map(str,ids)),"-o","pid=,ppid=,pgid=,rss=,stat="]
        ps = subprocess.run(cmd,capture_output=True,text=True)
        require(ps.returncode==0,"Agent process observation")
        rows = []
        lib = ctypes.CDLL("/usr/lib/libproc.dylib")
        for line in ps.stdout.splitlines():
            pid,ppid,pgid,rss,state = line.split()
            # PROC_PIDLISTFDS, struct proc_fdinfo = int32 fd + uint32 fdtype.
            buf = ctypes.create_string_buffer(8*4096)
            used = lib.proc_pidinfo(int(pid),1,0,buf,len(buf))
            rows.append(dict(pid=int(pid),ppid=int(ppid),pgid=int(pgid),rssKiB=int(rss),state=state,
                             fdCount=used//8 if used>0 else None))
        return dict(at=time.time(),command=cmd,exit=ps.returncode,groupExit=group.returncode,processes=rows)

    def controls(self,agent,args):
        self.control_fixture()
        config = {**args,"path":"control","timeout_ms":30000,"pageSize":1}
        started = self.call("start_search",**config)
        sid = started["search_id"]
        start, = events(self.agent_log,event="search.start",search_id=sid)
        worker = start["worker"]
        observed = self.results["stop"] = dict(start=started,worker=worker,samples=[])
        listing = self.call("list_searches")
        require(any(s["search_id"]==sid and s["searchState"]=="running" for s in listing["searches"]),"Search ended before stop")
        observed["samples"].append(self.sample(agent,worker))
        stopped = self.rpc("stop_search",{"search_id":sid})
        observed["samples"].append(self.sample(agent,worker))
        time.sleep(0.25)
        observed["samples"].append(self.sample(agent,worker))
        repeated = self.rpc("stop_search",{"search_id":sid})
        life = [e for e in events(self.agent_log,search_id=sid) if e["event"].startswith("search.")]
        observed.update(stopped=stopped,repeat=repeated,lifecycle=life,listing=listing)
        require(stopped["searchState"]==repeated["searchState"]=="cancelled" and stopped["completed"],"Cancel receipt")
        require([e["event"] for e in life]==["search.start","search.stopping","search.reaped"]
                and life[-1]["groupGone"] and life[-1]["handlesClosed"] and life[-1]["running"]==0,"Worker cleanup")
        require(any(p["pid"]==worker and p["rssKiB"]>0 for p in observed["samples"][0]["processes"])
                and all(s["groupExit"]==1 and [p["pid"] for p in s["processes"]]==[agent.pid]
                        for s in observed["samples"][1:]),"Search process group survived stop")
        # Exercise the exact same workload under a short wall-clock budget.
        short = self.call("start_search",**{**config,"timeout_ms":120})
        self.results["timeout"] = self.terminal(short)
        require(self.results["timeout"]["searchState"]=="timed_out","Active timeout")
        normal = self.rpc("stop_search",dict(search_id=self.results["firstPage"]["search_id"]))
        require(normal["searchState"]=="completed","Stop after completion")
        changed = self.call("start_search",**config)
        require(not changed["completed"],"Directory change fixture finished early")
        (self.fixture/"control").rename(self.fixture/"moved-control")
        try:
            self.results["directoryChange"] = self.terminal(changed)
            require(self.results["directoryChange"]["reason"]=="directory_changed","Directory change classification")
        finally:
            (self.fixture/"moved-control").rename(self.fixture/"control")

    def errors(self,args):
        missing = self.call("start_search",**{**args,"pattern":"absent-fixture-value","include":["a.txt"]})
        invalid = self.call("start_search",**{**args,"regex":True,"pattern":"("})
        target = self.fixture/"a.txt"
        previous = target.stat().st_mode & 0o777
        target.chmod(0)
        try:
            denied = self.call("start_search",**{**args,"include":["a.txt"]})
        finally:
            target.chmod(previous)
        actual = [self.terminal(p) for p in (missing,invalid,denied)]
        require([(p["searchState"],p["reason"]) for p in actual]==[
            ("completed","no_match"),("failed","invalid_regex"),("failed","permission_denied")],"Distinct outcomes")
        self.results["errors"] = actual

    def new_generation(self):
        wid = self.binding["workspaceId"]
        updates = [self.workspaces("update","--id",wid,"--permissions",perms) for perms in ("read","read,write")]
        require(all(row["status"]=="active" for row in updates),"Workspace permission revision")
        self.results.setdefault("revisions",[]).append(updates)

    def boundaries(self,args):
        sid = self.results["firstPage"]["search_id"]
        token = self.results["firstPage"]["nextCursor"]
        original = self.results["pages"]["last"]
        require(original["skipped"]=={"excluded":3,"oversize":1,"binary":1,"sparse":1},"Default skips")
        self.command("other","auth","login","--url",self.base,"--calls-read","--files-read",env=self.login_env("other","other"))
        self.rpc("get_more_search_results",dict(search_id=sid,cursor=token),role="other",error="search_not_found")
        self.call("list_searches",role="other",error="device_not_found")
        self.call("start_search",error="search_busy",**args)
        self.new_generation()
        self.rpc("get_more_search_results",dict(search_id=sid,cursor=token),error="workspace_revision_changed")
        self.rpc("get_tool_result",{"call_id":self.results["firstPage"]["call_id"]},error="call_not_found")
        require(self.call("list_searches")["searches"]==[],"Old generation leaked")
        result = self.results["limits"] = {}
        def probe(label,**kwargs):
            first = self.call("start_search",**{**args,**kwargs})
            pages = [first]
            while pages[-1]["hasMore"]:
                previous = pages[-1]
                pages.append(self.rpc("get_more_search_results",dict(search_id=first["search_id"],
                    cursor=previous["nextCursor"],length=16)))
                require(len(pages)<=1024,"Page bound")
            self.results.setdefault("probePages",{})[label] = pages
            result[label] = pages[-1]
            return pages[-1]
        probe("filters",pattern=r"needle (two|four)",regex=True,include=["sub/*.txt"],
              exclude=["sub/needle-name.txt","control/**"])
        filtered = [r for p in self.results["probePages"]["filters"] for r in p["results"]]
        require([(r["path"],r["lineNumber"]) for r in filtered]==[("sub/b.txt",2),("sub/b.txt",4)],"Include/exclude regex")
        maximum = probe("maxResults",maxResults=1,pageSize=2)
        require(maximum["reason"]=="max_results" and maximum["resultCount"]==1 and maximum["truncated"],"Result maximum")
        long = probe("snippet",pattern="longmarker",include=["long.txt"],exclude=["control/**"])
        require(len(long["results"])==1 and long["results"][0]["truncated"]
                and len(long["results"][0]["snippet"].encode())<=512,"UTF-8 snippet")
        deadline = time.monotonic()+125
        path = "depth"
        self.call("create_directory",path=path)
        for _ in range(9):
            path += "/d"
            self.call("create_directory",path=path)
        depth = probe("depth",path="depth")
        require(depth["reason"]=="depth_limit" and depth["truncated"],"Directory depth")
        # M5 cannot construct FIFOs. This predeclared non-regular input set
        # exceeds the directory budget by one without allocating file contents.
        self.call("create_directory",path="entry-cap")
        for i in range(4097):
            os.mkfifo(self.fixture/"entry-cap"/f"{i:04d}.fifo",0o600)
        result["entryFixture"] = {"setup":"controlled FIFO fixture","count":4097,"nameFormat":"entry-cap/%04d.fifo",
                                  "independentCount":sum((self.fixture/"entry-cap"/f"{i:04d}.fifo").is_fifo() for i in range(4097))}
        entries = probe("entries",path="entry-cap")
        require(entries["reason"]=="entry_limit" and entries["readBytes"]==0,"Directory entry cap")
        self.call("create_directory",path="byte-cap")
        blob = b"q"*(1048576-1)+b"\xff"
        metadata = []
        for i in range(33):
            path = self.fixture/"byte-cap"/f"{i:02d}.dat"
            path.write_bytes(blob)
            st = path.stat()
            metadata.append(dict(name=path.name,bytes=st.st_size,blocks=st.st_blocks))
        result["byteFixture"] = dict(setup="controlled invalid UTF-8 tail",files=metadata)
        total = probe("read",path="byte-cap")
        require(total["reason"]=="read_limit" and total["readBytes"]==32*1048576,"Aggregate read cap")
        # The cache has a real monotonic 120-second retention window. Observe
        # the autonomous release event before asking the MCP for the same page.
        while time.monotonic()<deadline and not events(self.agent_log,event="search.released",search_id=long["search_id"]):
            time.sleep(1)
        expired, = events(self.agent_log,event="search.released",search_id=long["search_id"])
        finished, = events(self.agent_log,event="search.reaped",search_id=long["search_id"])
        elapsed = expired["at"]-finished["at"]
        require(119.9<=elapsed<=124,"Cache retention window")
        self.rpc("get_more_search_results",dict(search_id=long["search_id"],cursor=long["nextCursor"]),error="search_expired")
        self.results["expiry"] = dict(reaped=finished,released=expired,elapsedSeconds=elapsed)
        renewed = self.call("start_search",**{**args,"path":"control","timeout_ms":30000,"pageSize":1})
        require(not renewed["completed"],"Revocation fixture finished early")
        revoked = self.workspaces("revoke","--id",self.binding["workspaceId"])
        require(revoked["status"]=="revoked","Revoke")
        self.rpc("stop_search",dict(search_id=renewed["search_id"]),error="workspace_forbidden")
        self.results["revocation"] = dict(registration=revoked,start=renewed,
            lifecycle=events(self.agent_log,search_id=renewed["search_id"]))
        require(any(e["event"]=="search.reaped" and e["groupGone"] and e["running"]==0
                    for e in self.results["revocation"]["lifecycle"]),"Revoked search was not reaped")

    def continuity(self,agent,agent_cmd):
        self.control_fixture()
        config = dict(path="control",searchType="content",pattern="needle",timeout_ms=30000,pageSize=1)
        active = [self.call("start_search",**config) for _ in range(2)]
        require(all(not p["completed"] for p in active),"Two live workers")
        self.call("start_search",**config,error="search_busy")
        revoke = self.command("client","auth","revoke","--url",self.base)
        self.command("client","auth","login","--url",self.base,"--calls-read","--files-read","--files-write",
                     env=self.login_env("client","client"))
        observed = []
        for p in active:
            sid = p["search_id"]
            reaped, = events(self.agent_log,event="search.reaped",search_id=sid)
            require(reaped["reason"]=="permission_denied" and reaped["groupGone"],"Original grant cancellation")
            self.rpc("get_more_search_results",dict(search_id=sid,cursor=p["nextCursor"]),error="search_expired")
            observed.append(reaped)
        self.results["grantRevoked"] = dict(revoked=revoke.get("revokedLocally"),workers=observed)
        self.output_limit()
        current = self.call("start_search",**config)
        require(not current["completed"],"Epoch fixture needs a live worker")
        agent.terminate()
        require(agent.wait(timeout=6)==0,"Controlled service shutdown")
        base = "7ddbe80a2b1d1632bf7ea130d9e8e1f2a7034cfc"
        old = self.root/"m5-source"
        old.mkdir()
        raw = subprocess.check_output(["git","archive",base,"meadeo_mcp"],cwd=ROOT)
        with tarfile.open(fileobj=io.BytesIO(raw)) as ar:
            ar.extractall(old,filter="data")
        with running(agent_cmd,old,self.agent_log) as legacy:
            self.online(self.device)
            self.rpc("get_more_search_results",dict(search_id=current["search_id"],cursor=current["nextCursor"]),
                     error="search_session_lost")
            self.call("start_search",error="search_unsupported",**config)
            read = self.call("read_file",path="control/0000.txt")
            require(read["content"]=="needle in control\n" and read["epoch"]>current["epoch"],"M5 read on new epoch")
        self.results["legacy"] = dict(commit=base,archiveSha256=hashlib.sha256(raw).hexdigest(),pid=legacy.pid,
                                     exit=legacy.returncode,oldEpoch=current["epoch"],newEpoch=read["epoch"])

    def output_limit(self):
        path = "output"
        self.call("create_directory",path=path)
        for i in range(4):
            path += "/"+str(i)+"界"*50
            self.call("create_directory",path=path)
        name = path+"/"+"字"*60+".txt"
        block = ("needle "+"字"*160+"\n")*14
        token = self.credentials("client")["accessToken"]
        batches = []
        for i in range(68):
            args = dict(**self.binding,path=name,mode="append" if i else "rewrite",content=block)
            if batches:
                args.update(expected_sha256=batches[-1]["sha256"])
            msg,headers = envelope("tools/call",dict(name="write_file",arguments=args))
            reply = exchange(self.base,token,msg,headers,5)["result"]
            require(not reply.get("isError"),"Output budget M5 fixture")
            data = reply["structuredContent"]
            batches.append(dict(call_id=data["call_id"],rpcId=msg["id"],bytes=data["afterBytes"],sha256=data["afterSha256"]))
        page = self.call("start_search",path="output",searchType="content",pattern="needle",pageSize=16)
        pages = [page]
        while page["hasMore"]:
            page = self.rpc("get_more_search_results",dict(search_id=page["search_id"],cursor=page["nextCursor"],length=16))
            pages.append(page)
            require(len(pages)<=101,"Output limit page count")
        rows = [r for p in pages for r in p["results"]]
        size = sum(len(json.dumps(r).encode()) for r in rows)
        expected = hashlib.sha256((block*68).encode()).hexdigest()
        require(batches[-1]["sha256"]==expected and page["reason"]=="result_bytes_limit"
                and [r["lineNumber"] for r in rows]==list(range(1,len(rows)+1)) and len(rows)<68*14
                and size<=2*1024**2<size+len(json.dumps(rows[-1]).encode())+4
                and all(len(json.dumps(p["results"]).encode())<=48*1024 for p in pages),"Output byte limits")
        self.results["outputLimit"] = dict(path=name,batches=batches,matchedLines=len(rows),inputLines=68*14,
            retainedBytes=size,encodedPages=[len(json.dumps(p["results"]).encode()) for p in pages],
            search_id=page["search_id"],reason=page["reason"])

    def terminal(self,page):
        for _ in range(100):
            if page["completed"]:
                return page
            page = self.rpc("get_more_search_results",dict(search_id=page["search_id"],cursor=page["nextCursor"],length=16))
        raise RuntimeError("No search terminal state")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path,required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--through",type=int,choices=(2,3,4,5))
    mode.add_argument("--continuity",action="store_true")
    mode.add_argument("--scenario", choices=("progress","batches","timeout","cleanup","directories","forget","reconnect"))
    opts = parser.parse_args()
    require(sys.platform=="darwin" and os.environ.get("AIH_PROVIDER_ACCOUNT_REF")=="acct_a02b6010ad8185f9b2d8",
            "Platform/account")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="m13-fixture-",dir=ROOT/"runtime") as private, gzip.open(
            opts.report.with_suffix(".rpc.jsonl.gz"),"xt") as raw:
        if opts.scenario:
            from accept_m13_r2 import RevisionRun
            run = RevisionRun(Path(private), raw)
            run.scenario = opts.scenario
            run.instrumented = opts.scenario != "progress"
        else:
            run = SearchRun(Path(private),raw)
        try:
            run.execute_search(opts.through)
        finally:
            audit = {}
            for key,path in (("server",run.log),("agent",run.agent_log)):
                if path.exists():
                    audit[key] = [e for e in events(path) if "event" in e]
            with gzip.open(opts.report.with_suffix(".audit.json.gz"),"xt") as stream:
                json.dump(audit,stream)
            with opts.report.open("x") as stream:
                json.dump(run.results,stream,indent=2)


if __name__ == "__main__":
    main()
