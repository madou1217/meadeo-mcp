"""Bounded newline JSON-RPC bridge. stdout is exclusively protocol output."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import threading

from .security import SafetyError
from .server.state import open_home, object_pairs
from .transport import HttpMCP, InvalidParams, MAX_BODY, ProtocolError


def run(home, url, timeout):
    output_lock, pending_lock = threading.Lock(), threading.Lock()
    pending = {}

    def emit(message):
        with output_lock:
            sys.stdout.write(json.dumps(message, ensure_ascii=False, allow_nan=False, separators=(',', ':')) + '\n')
            sys.stdout.flush()

    def error(request_id, code, message):
        emit(dict(jsonrpc='2.0', id=request_id, error=dict(code=code, message=message)))

    with open_home(Path(home), 'client') as opened:
        client = HttpMCP(url, home=opened, timeout=timeout, on_message=emit)
        pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix='mcp-bridge')

        def exchange(message, event, key, terminal):
            def finish(reply):
                # Claim the terminal response before writing, including when
                # the downstream pipe has already closed.
                terminal.set()
                emit(reply)
            try:
                reply = client.exchange(message, cancelled=event)
                if event.is_set():
                    if 'id' in message: finish(dict(jsonrpc='2.0', id=message['id'], error=dict(code=-32800, message='Request cancelled')))
                elif reply is not None: finish(reply)
            except InvalidParams as exc:
                print('bridge: invalid tool parameters', file=sys.stderr, flush=True)
                if 'id' in message and not terminal.is_set():
                    finish(dict(jsonrpc='2.0', id=message['id'], error=dict(code=-32602, message=str(exc))))
            except (ProtocolError, SafetyError, OSError, ValueError) as exc:
                # Upstream response bodies/credentials never enter diagnostics.
                code = -32800 if event.is_set() else -32001
                detail = 'Request cancelled' if event.is_set() else (str(exc) if isinstance(exc, ProtocolError) else 'Upstream request refused')
                print('bridge: ' + detail, file=sys.stderr, flush=True)
                if 'id' in message and not terminal.is_set():
                    finish(dict(jsonrpc='2.0', id=message['id'], error=dict(code=code, message=detail)))
            except Exception:
                print('bridge: internal worker error', file=sys.stderr, flush=True)
                if 'id' in message and not terminal.is_set():
                    finish(dict(jsonrpc='2.0', id=message['id'], error=dict(code=-32603, message='Internal bridge error')))
            finally:
                with pending_lock: pending.pop(key, None)

        def completed(future, message, terminal):
            # Always retrieve worker failures (including output-pipe failures).
            # Never expose exception bodies or attempt a second terminal reply.
            if future.exception() is not None:
                print('bridge: worker could not complete response', file=sys.stderr, flush=True)
                if 'id' in message and not terminal.is_set():
                    terminal.set()
                    try: error(message['id'], -32603, 'Internal bridge error')
                    except (OSError, ValueError): pass

        status = 0
        try:
            while True:
                raw = sys.stdin.buffer.readline(MAX_BODY + 1)
                if not raw: break
                if len(raw) > MAX_BODY:
                    error(None, -32600, 'Input line exceeds size limit'); status = 1; break
                try:
                    message = json.loads(raw.decode('utf-8'), object_pairs_hook=object_pairs,
                                         parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
                    json.dumps(message, ensure_ascii=False, allow_nan=False).encode('utf-8')
                except (ValueError, UnicodeError, RecursionError):
                    error(None, -32700, 'Parse error'); continue
                if (not isinstance(message, dict) or message.get('jsonrpc') != '2.0'
                        or not isinstance(message.get('method'), str)
                        or message.keys() - {'jsonrpc','id','method','params'}
                        or ('id' in message and type(message['id']) not in (int,str))
                        or not isinstance(message.get('params', {}), dict)):
                    error(None, -32600, 'Invalid request'); continue
                if message['method'] == 'notifications/cancelled' and 'id' not in message:
                    request_id = message.get('params', {}).get('requestId')
                    key = json.dumps(request_id)
                    with pending_lock:
                        if key in pending: pending[key].set()
                    client.cancel(request_id)
                    continue
                key = json.dumps(message['id']) if 'id' in message else 'notification-' + str(id(message))
                with pending_lock:
                    refused = key in pending or len(pending) >= 16
                    if not refused:
                        event = threading.Event(); pending[key] = event
                if refused:
                    if 'id' in message: error(message['id'], -32600, 'Duplicate request ID or too many in-flight requests')
                    continue
                terminal = threading.Event()
                future = pool.submit(exchange, message, event, key, terminal)
                future.add_done_callback(lambda f, m=message, t=terminal: completed(f, m, t))
        except KeyboardInterrupt:
            status = 130
            print('bridge: interrupted', file=sys.stderr, flush=True)
        except BrokenPipeError:
            status = 1
        finally:
            with pending_lock:
                for event in pending.values(): event.set()
            client.close()
            pool.shutdown(wait=True, cancel_futures=False)
    return status
