"""Native Meadeo CLI. Service and issuer selection always belongs to the operator."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import sqlite3
import sys
from .security import SafetyError, save_json


def main(argv=None):
    from .server.commands import CONTROL_HOME, add_commands, run as run_control
    parser = argparse.ArgumentParser(description="Native Meadeo server, Mac agent and connection diagnostics")
    parser.add_argument("--home", help="Private state directory for the selected native role")
    subs = parser.add_subparsers(dest="command", required=True)
    bridge = subs.add_parser("bridge", help="Bridge newline JSON-RPC stdio to an explicit native MCP origin")
    bridge.add_argument("--url", required=True)
    bridge.add_argument("--timeout", type=float, default=35)
    doctor = subs.add_parser("doctor", help="Anonymous native product/build/issuer preflight; no credentials are read")
    setup = subs.add_parser("setup", help="Check native trust and display the explicit OAuth/pairing onboarding steps")
    verify = subs.add_parser("verify", help="Verify an explicitly confirmed native server-to-agent target over MCP")
    for op in (doctor, setup, verify):
        op.add_argument("--url", required=True, help="Explicit native server origin")
        op.add_argument("--issuer", required=True, help="Explicit trusted issuer origin")
        op.add_argument("--report", type=Path)
    verify.add_argument("--node", help="Compatibility alias for --device (never legacy node_id on the wire)")
    verify.add_argument("--device")
    verify.add_argument("--workspace")
    verify.add_argument("--workdir", help="Selected workspace label; does not grant path access or choose a target")
    verify.add_argument("--timeout", type=float, default=30)
    verify.add_argument("--discovery-only", action="store_true", help="Check discovery/contracts only; no device verification claim")
    local = subs.add_parser("verify-local", help="Legacy binary mode is unsupported; use native verify")
    local.add_argument("--binary", type=Path, required=True)
    local.add_argument("--report", type=Path)
    lifecycle = None
    if os.name == 'posix':
        from . import lifecycle
        lifecycle.add_commands(subs)
    add_commands(subs)
    args = parser.parse_args(argv)
    if lifecycle is not None and args.command in ('install','enable-service','backup','upgrade','rollback','service'):
        try:
            print(json.dumps(lifecycle.dispatch(args), ensure_ascii=False, indent=2))
            return 0
        except (lifecycle.LifecycleError, OSError, ValueError, sqlite3.Error) as exc:
            print(json.dumps(dict(error=getattr(exc,'code','lifecycle_io_error'),detail=lifecycle.redact(str(exc))[:300])),file=sys.stderr)
            return 1
    try:
        if args.command == "bridge":
            if not args.home:
                raise SafetyError("bridge requires an explicit private --home")
            from .bridge import run as run_bridge
            return run_bridge(args.home, args.url, args.timeout)
        if args.command in ("server", "ctl", "rpc", "auth", "agent", "host"):
            return run_control(args)
        from .verify import run as verify_native, diagnosis
        if args.command in ("doctor", "setup"):
            from .doctor import diagnose
            try:
                report = {"passed": True, "status": "passed", "identity": diagnose(args.url, args.issuer),
                          "scope": "anonymous-discovery-only"}
                if args.command == "setup":
                    report["nextSteps"] = [
                        "auth login --url <verified-origin> with a separate native client home",
                        "Owner: ctl devices create-pairing; agent pair --url <verified-origin> --pairing-file <private-file>",
                        "Owner: register workspace and confirm its root, enroll the host conversation and confirm the exact target",
                        "verify --url <verified-origin> --issuer <trusted-issuer> --device <id> --workspace <id> --workdir <label>",
                    ]
            except (SafetyError, OSError, ValueError) as exc:
                report = {"passed": False, "status": "blocked", "diagnostic": diagnosis(exc)}
        elif args.command == "verify":
            report = verify_native(args.home or CONTROL_HOME.expanduser()/"client", args.url, args.issuer,
                device=args.device, node=args.node, workspace=args.workspace, workdir=args.workdir,
                timeout=args.timeout, discovery_only=args.discovery_only)
        else:
            raise SafetyError("Legacy local binary/download mode is unsupported. Install the reviewed native wheel and use setup --url --issuer, auth login and agent pair")
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            save_json(args.report, report)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["passed"] else 1
    except (SafetyError, OSError, ValueError, sqlite3.Error) as exc:
        print("ERROR:", str(exc), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Cancelled.", file=sys.stderr)
        return 130
