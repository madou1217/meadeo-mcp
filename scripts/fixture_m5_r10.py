"""Stop the frozen R10 agent at a selected syscall in its original result publisher."""
import os
from pathlib import Path
import sys
from unittest.mock import patch

from meadeo_mcp import agent, agent_drain
from meadeo_mcp.agent_protocol import audit
from meadeo_mcp.cli import main
from meadeo_mcp.server.config import build_info


def run(home, point):
    if Path(agent.__file__).resolve().parent.parent != Path.cwd() or hasattr(agent_drain, "save_result"):
        raise RuntimeError("Expected the archived R10 agent")
    build = build_info()["buildSha"]
    original_publish = agent.publish

    def interrupted(private, name, entry, **kwargs):
        if not name.startswith("file-result-"):
            return original_publish(private, name, entry, **kwargs)
        sync, link = os.fsync, os.link
        synced = set()

        def after_sync(fd):
            sync(fd)
            st = os.fstat(fd)
            synced.add((st.st_dev, st.st_ino))

        def at_link(src, dst, **options):
            st = os.stat(src, dir_fd=private, follow_symlinks=False)
            if dst != name or (st.st_dev, st.st_ino) not in synced:
                raise RuntimeError("R10 result was not synced before link")
            if point == "r10-linked":
                link(src, dst, **options)
            if point in ("r10-temp", "r10-linked"):
                audit("fixture.receipt_exit", call_id=entry["body"]["call_id"], point=point,
                      temp=src, inode=st.st_ino, synced=True, buildSha=build)
                os._exit(73)
            link(src, dst, **options)

        with patch.object(os, "fsync", after_sync), patch.object(os, "link", at_link):
            original_publish(private, name, entry, **kwargs)
        if point == "r10-final":
            audit("fixture.receipt_exit", call_id=entry["body"]["call_id"], point=point, buildSha=build)
            os._exit(73)

    send = agent_drain.send_result

    def after_confirm(origin, ticket, body):
        send(origin, ticket, body)
        if point == "r10-accepted":
            audit("fixture.receipt_exit", call_id=body["call_id"], point=point, buildSha=build)
            os._exit(73)

    with patch.object(agent, "publish", interrupted), patch.object(agent_drain, "send_result", after_confirm):
        return main(["--home", home, "agent", "run"])


if __name__ == "__main__":
    raise SystemExit(run(*sys.argv[1:]))
