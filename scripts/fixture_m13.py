"""Bounded timing controls for a disposable M13 acceptance agent only."""
import json
from pathlib import Path
import subprocess
import sys
import time


def worker(root, config):
    from meadeo_mcp import search_worker
    publish = search_worker.Scan.publish

    def publish_then_pause(scan, parent, names, name, st, rows):
        if config.get("descendant") and not scan.results and rows:
            # A cooperating descendant holds the real inherited search locks
            # after its leader exits and ignores TERM for a bounded interval.
            proc = subprocess.Popen([sys.executable,"-c",
                "import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                "print('ready',flush=True); time.sleep(8)"],
                pass_fds=scan.job["fence"], stdin=subprocess.DEVNULL,stdout=subprocess.PIPE)
            assert proc.stdout.readline(16)==b"ready\n"
            proc.stdout.close()
        publish(scan, parent, names, name, st, rows)
        if rows and config.get("batchPause"):
            time.sleep(min(10, config["batchPause"]))

    search_worker.Scan.publish = publish_then_pause
    search_worker.main()


def agent(root):
    from meadeo_mcp.cli import main
    from meadeo_mcp.search_sessions import SearchManager
    from meadeo_mcp.agent_protocol import audit
    reap = SearchManager.reap

    def delayed_reap(manager, session, final, reason):
        settings = json.loads((root/"fixture-settings.json").read_text())
        pause = min(10,settings.get("cleanupPause",0))
        if pause:
            audit("fixture.cleanup_wait", search_id=session.sid, seconds=pause)
            time.sleep(pause)
        return reap(manager,session,final,reason)

    SearchManager.reap = delayed_reap
    spawn = subprocess.Popen

    def launch(cmd, *args, **kwargs):
        if cmd[1:]==["-m","meadeo_mcp.search_worker"]:
            config = (root/"fixture-settings.json").read_text()
            cmd = [sys.executable,__file__,"worker",str(root),config]
        return spawn(cmd,*args,**kwargs)

    subprocess.Popen = launch
    sys.argv[1:] = ["--home",str(root/"agent"),"agent","run"]
    return main()


if __name__ == "__main__":
    root = Path(sys.argv[2])
    if sys.argv[1] == "agent":
        raise SystemExit(agent(root))
    worker(root, json.loads(sys.argv[3]))
