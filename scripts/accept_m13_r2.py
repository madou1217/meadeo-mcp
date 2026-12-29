"""Revision 2 cases run through the paired agent and the normal MCP CLI."""
import hashlib
import json
import time

from accept_m13 import SearchRun
from accept_m3 import require
from accept_m4 import events


class RevisionRun(SearchRun):
    def special(self, agent):
        self.results.update(scenario=self.scenario, instrumented=self.instrumented, agentPid=agent.pid)
        self.agent = agent
        self.config = dict(path="sample", pattern="needle", searchType="content", pageSize=2,
                           maxFileSize=1048576, timeout_ms=10000)
        self.call("create_directory", path="sample")
        self.lines = [f"needle {i:04d} {'界'*10}" for i in range(1,257)]
        parts = [("\n".join(self.lines[i:i+64])+"\n").encode() for i in range(0,256,64)]
        data = b"".join(parts)
        written = b""
        for part in parts:
            extra = dict(expected_sha256=hashlib.sha256(written).hexdigest()) if written else {}
            w = self.call("write_file", path="sample/one.txt", content=part.decode(),
                          mode="append" if written else "rewrite", **extra)
            written += part
            require(w["afterSha256"] == hashlib.sha256(written).hexdigest(), "M5 write receipt")
        offset = 0
        for part in parts:
            r = self.call("read_file", path="sample/one.txt", offset=offset, length=len(part))
            require(r["content"].encode() == part, "M5 offset readback")
            offset += len(part)
        observed = self.observe("sample/one.txt")
        st = (self.fixture/"sample/one.txt").stat()
        require(observed["sha256"]==hashlib.sha256(data).hexdigest() and st.st_blocks*512>=len(data),
                "Independent known regular file")
        self.results.update(inputLines=self.lines, inputBlocks=st.st_blocks)
        getattr(self, self.scenario)()

    def arm(self, **settings):
        require(self.instrumented, "Delay requires a separate test launcher")
        self.results.setdefault("controlledSetup", []).append(settings)
        (self.root/"fixture-settings.json").write_text(json.dumps(settings))

    def start(self, **opts):
        return self.call("start_search", **{**self.config, **opts})

    def more(self, sid, cursor, length=16):
        return self.rpc("get_more_search_results",dict(search_id=sid,cursor=cursor,length=length))

    def read_pages(self, page):
        pages = [page]
        while page["hasMore"]:
            page = self.more(page["search_id"],page["nextCursor"])
            pages.append(page)
            require(len(pages)<100, "Bounded page count")
        self.results.setdefault("pageRuns",[]).append(pages)
        return [r for p in pages for r in p["results"]]

    def check_rows(self,rows):
        require(rows == [dict(path="sample/one.txt",lineNumber=i,snippet=value,truncated=False)
                         for i,value in enumerate(self.lines[:len(rows)],1)], "Ordered verified prefix")

    def progress(self):
        first = self.start()
        require(first["results"] and not first["completed"] and first["resultCount"]<256,
                "First page while the single file is in progress")
        listing = self.call("list_searches")
        rows = self.read_pages(first)
        self.check_rows(rows)
        require(len(rows)==256 and listing["searches"][0]["search_id"]==first["search_id"],
                "All 256 regular file rows")
        self.results["initial"] = first

    def batches(self):
        self.arm(batchPause=.08)
        self.progress()
        counts = [p["resultCount"] for p in self.results["pageRuns"][0]]
        require(max(counts)>min(counts), "Growing verified prefix")

    def timeout(self):
        self.arm(batchPause=5, cleanupPause=4)
        first = self.start(timeout_ms=1000)
        sid, cursor = first["search_id"],first["nextCursor"]
        require(len(first["results"])==2 and not first["completed"], "Real matches before deadline")
        started, = events(self.agent_log,event="search.start",search_id=sid)
        time.sleep(max(0,started["deadlineMonotonic"]-time.monotonic()+.015))
        tail = self.more(sid,cursor)
        require(tail["searchState"]=="stopping" and not tail["completed"] and tail["hasMore"]
                and len(tail["results"])==14,"Frozen partial tail during cleanup")
        empty = self.more(sid,tail["nextCursor"])
        require(not empty["results"] and empty["nextCursor"]==tail["nextCursor"], "Empty poll cursor")
        last = self.terminal(empty)
        repeated = self.more(sid,cursor)
        require(last["searchState"]=="timed_out" and last["completed"] and last["truncated"] and not last["hasMore"]
                and (repeated["results"],repeated["nextCursor"])==(tail["results"],tail["nextCursor"]),
                "Stable timeout page after cleanup")
        self.check_rows(first["results"]+tail["results"])
        self.results.update(initial=first,tail=tail,empty=empty,final=last,replayed=repeated)

    def worker_pid(self,page):
        start, = events(self.agent_log,event="search.start",search_id=page["search_id"])
        return start["worker"]

    def cleanup(self):
        from signal import SIGKILL, SIGTERM
        for label, settings in (("grace",dict(batchPause=.24)),("descendant",dict(batchPause=.24,descendant=True)),
                                ("unconfirmed",dict(batchPause=5,cleanupPause=6))):
            self.arm(**settings)
            first = self.start()
            sid = first["search_id"]
            pid = self.worker_pid(first)
            samples = [self.sample(self.agent,pid)]
            require(not first["completed"] and first["results"],"Live search before stop")
            if label=="unconfirmed":
                self.rpc("stop_search",dict(search_id=sid),error="search_cleanup_unconfirmed")
                listing = self.call("list_searches")
                row, = [v for v in listing["searches"] if v["search_id"]==sid]
                require(row["searchState"]=="stopping" and not row["completed"], "Retained cleanup obligation")
                tail = self.more(sid,first["nextCursor"])
                require(tail["searchState"]=="stopping" and len(tail["results"])==14,"Pending cleanup tail")
                self.rpc("stop_search",dict(search_id=sid),error="search_cleanup_unconfirmed")
                samples.append(self.sample(self.agent,pid))
                require(not events(self.agent_log,event="search.reaped",search_id=sid),"Early cleanup event")
                self.terminal(tail)
            stop = self.rpc("stop_search",dict(search_id=sid))
            samples.append(self.sample(self.agent,pid))
            time.sleep(.2)
            samples.append(self.sample(self.agent,pid))
            again = self.rpc("stop_search",dict(search_id=sid))
            life = events(self.agent_log,event="search.reaped",search_id=sid)
            require(stop["completed"] and stop["searchState"]==again["searchState"]=="cancelled"
                    and len(life)==1 and life[0]["groupGone"] and life[0]["fenceReleased"]
                    and life[0]["handlesClosed"] and life[0]["running"]==0,"Confirmed unique cleanup")
            require(life[0]["lastSignal"]==int(SIGTERM if label=="grace" else SIGKILL),"Expected actual signal")
            require(all(v["groupExit"]==1 for v in samples[-2:]) and
                    any(p["pid"]==pid and p["rssKiB"]>0 for p in samples[0]["processes"]), "Process group released")
            before = next(p for p in samples[0]["processes"] if p["pid"]==self.agent.pid)
            after = [v["processes"][0] for v in samples[-2:]]
            require(after[0]["fdCount"]==after[1]["fdCount"]<before["fdCount"]
                    and all(v["pid"]==self.agent.pid for v in after), "Agent descriptors returned after stop")
            self.results.setdefault("cleanupCases",{})[label]=dict(first=first,stop=stop,samples=samples,life=life)

    def directories(self):
        import os
        import stat
        directory = self.fixture/"sample"
        st = directory.stat()
        mode = stat.S_IMODE(st.st_mode)
        self.results["directoryFixture"] = dict(inode=st.st_ino,uid=st.st_uid,euid=os.geteuid(),mode=mode)
        require(os.geteuid()!=0 and os.geteuid()==st.st_uid, "Nonprivileged owned subdirectory")
        for case,reason in (("chmod","permission_denied"),("replace","directory_changed")):
            self.arm(batchPause=1)
            first = self.start()
            require(first["resultCount"]==16 and not first["completed"],"Paused after first verified batch")
            if case=="chmod":
                directory.chmod(0)
                require(stat.S_IMODE(directory.stat().st_mode)==0,"Mode actually changed")
            else:
                directory.rename(self.fixture/"moved")
                self.call("create_directory",path="sample")
                require(directory.stat().st_ino!=st.st_ino,"Observed directory identity changed")
            try:
                page = self.terminal(first)
                require(page["reason"]==reason and page["resultCount"]==16 and page["searchState"]=="failed",
                        "Subdirectory error and verified prefix")
            finally:
                if case=="chmod":
                    directory.chmod(mode)
                else:
                    directory.rmdir()
                    (self.fixture/"moved").rename(directory)
            self.results.setdefault("directoryCases",{})[case]=dict(first=first,last=page)
        self.arm()
        for label,options,state,reason in (("restored",{},"completed",None),
                                          ("absent",{"path":"missing"},"failed","not_found"),
                                          ("regex",{"regex":True,"pattern":"("},"failed","invalid_regex"),
                                          ("empty",{"pattern":"never-present"},"completed","no_match")):
            page = self.terminal(self.start(**options))
            require(page["searchState"]==state and page["reason"]==reason,label)
            self.results["directoryCases"][label]=page

    def gated_search(self):
        self.arm(batchPause=5,cleanupPause=8)
        first = self.start()
        require(not first["completed"] and first["results"],"Gate fixture needs running search")
        return first

    def wait_event(self,event,**filters):
        until = time.monotonic()+18
        while time.monotonic()<until:
            rows = events(self.agent_log,event=event,**filters)
            if rows:
                return rows[-1]
            time.sleep(.05)
        raise RuntimeError("Missing real event "+event)

    def gate_evidence(self,first):
        sid = first["search_id"]
        reaped = self.wait_event("search.reaped",search_id=sid)
        drained = self.wait_event("agent.drain_delivered",epoch=first["epoch"])
        self.online(self.device)
        transitions = [r for r in events(self.agent_log) if r.get("event") in
            ("agent.connected","agent.session_drained","agent.drain_delivered","agent.drain_pending",
             "agent.workspace_forgotten","search.reaped","fixture.cleanup_wait")]
        require(any(e["event"]=="agent.drain_pending" and e["at"]<reaped["at"] for e in transitions)
                and all(e["at"]>=reaped["at"] for e in transitions if e["event"] in
                        ("agent.session_drained","agent.drain_delivered","agent.workspace_forgotten")
                        or e.get("epoch",0)>first["epoch"])
                and drained["at"]>=reaped["at"],"No successful drain/epoch before real cleanup")
        require(self.sample(self.agent,self.worker_pid(first))["groupExit"]==1,"Group survived drain")
        self.results.update(gated=first,transitions=transitions)

    def forget(self):
        from accept_m5_cleanup import call_management
        first = self.gated_search()
        case = self.results["invalidation"] = {"management":[]}
        path = "/api/v1/workspaces/"+self.binding["workspaceId"]
        status, obj = call_management(self,case,"DELETE",path)
        require((status,obj.get("error"))==(503,"workspace_invalidation_unconfirmed"), "Early invalidation ACK")
        self.rpc("get_more_search_results",dict(search_id=first["search_id"],cursor=first["nextCursor"]),
                 error="workspace_forbidden")
        self.gate_evidence(first)
        status,obj = call_management(self,case,"DELETE",path)
        require(status==200 and obj["status"]=="revoked", "Invalidation retry after cleanup")

    def reconnect(self):
        first = self.gated_search()
        self.results["servers"][-1]["controlledCrash"] = True
        self.service.kill()
        require(self.service.wait(5)==-9,"Isolated service fault")
        with self.service_process():
            self.gate_evidence(first)
            self.rpc("get_more_search_results",dict(search_id=first["search_id"],cursor=first["nextCursor"]),
                     error="search_session_lost")
            require(self.call("list_searches")["searches"]==[], "New epoch visibility")
