"""Run the unchanged native agent with additional exception-only diagnostic logging."""
import json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from meadeo_mcp import agent
from meadeo_mcp.cli import main
original=agent.connected
async def logged(*args,**kw):
 try:return await original(*args,**kw)
 except BaseException as exc:
  message=str(exc)
  # Only fixed product diagnostics and transport codes, never credentials or frames.
  safe=message if type(exc).__name__ in ('SafetyError','TimeoutError') else ''
  print(json.dumps({'event':'m10.agent_exception','exceptionType':type(exc).__name__,'message':safe[:250]}),file=sys.stderr,flush=True)
  raise
agent.connected=logged
raise SystemExit(main())
