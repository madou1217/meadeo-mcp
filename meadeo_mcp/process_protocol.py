"""Wire contract for owned, pipe-only process sessions.

M16 device execution is confined by the verified OS sandbox; cwd is only a
workspace-relative starting directory and is never a security boundary.
"""
from .agent_protocol import identifier
from .file_tools import PATH, FileError, parts, schema, valid_args as validate

HEADER = 'X-Meadeo-Processes'
FINAL_ACK_HEADER = 'X-Meadeo-Process-Final-Ack'
ROOT_NOTICE_HEADER = 'X-Meadeo-Process-Root-Notice'
CAP = 256 * 1024
PAGE = 8192
MAX_SESSIONS = 16


def number(lo, hi):
    return {'type': 'integer', 'minimum': lo, 'maximum': hi}


WAIT = number(0, 3000)
ID = {'type': 'string', 'maxLength': 36, 'minLength': 36}
SCHEMAS = {'start_process': schema(['command'], command={'type':'string','minLength':1,'maxLength':8192},
                                   cwd=PATH, timeout_ms=WAIT, run_timeout_ms={'type':'integer','minimum':1,'maximum':3600000,'default':300000},
                                   pty={'type':'boolean'})}
SCHEMAS['read_process_output'] = schema(['session_id'], session_id=ID,
    stream={'enum':['stdout','stderr','both']}, mode={'enum':['lines','bytes']},
    offset=number(0,CAP), line_offset=number(0,CAP), length=number(1,PAGE))
SCHEMAS.update(interact_with_process=schema(['session_id','input'],session_id=ID,
    input={'type':'string','maxLength':8192},timeout_ms=WAIT,close_stdin={'type':'boolean'}),
    list_sessions=schema([]),list_processes=schema([]),kill_process=schema(['session_id'],session_id=ID))


def valid_args(tool, args):
    if not validate(tool, args, SCHEMAS):
        return False
    try:
        parts(args.get('cwd', '.'))
        return '\0' not in args.get('command', '') and ('session_id' not in args or identifier(args['session_id']))
    except (FileError, UnicodeError):
        return False


ERRORS = {'execution_lease_expired','workspace_registration_changed','workspace_reregistration_required','process_start_failed',
          'process_busy','invalid_cwd','pty_unsupported','process_cleanup_unconfirmed','process_unavailable',
          'process_nonzero_exit','process_signalled','process_timed_out','process_cancelled',
          'invalid_cursor','process_session_lost','process_session_not_found','stdin_closed','stdin_busy','stdin_partial',
          'stdin_paused',
          'os_isolation_unavailable','m16_private_unavailable','m16_private_copy_limited','m16_context_invalid',
          'm16_capability_required'}
IDENTITY = {'session_id','start_call_id','pid','pgid','uid','started_at'}
STATUS = {'process_state','exit_code','signal','group_gone'}


def utc_stamp(value):
    """Only bounded UTC wire timestamps; reject before parsing or retaining a frame."""
    from datetime import datetime, timedelta
    import re
    if not isinstance(value, str) or len(value) > 64 or not re.fullmatch(
            r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)', value):
        return False
    try:
        return datetime.fromisoformat(value).utcoffset() == timedelta(0)
    except (ValueError, OverflowError):
        return False


def valid_summary(row, tool=None):
    import re
    if not isinstance(row,dict) or not IDENTITY | STATUS <= row.keys():
        return False
    if not utc_stamp(row['started_at']):
        return False
    state,rc,sig,gone=row['process_state'],row['exit_code'],row['signal'],row['group_gone']
    if rc is not None and (type(rc) is not int or not 0<=rc<=255):
        return False
    if sig is not None and (type(sig) is not int or not 0<sig<128 or rc is not None):
        return False
    if state=='running' and (gone or rc is not None or sig is not None):
        return False
    if state=='exited' and (not gone or rc!=0 or sig is not None):
        return False
    if state in ('failed','timed_out','cancelled') and (not gone or (rc is None and sig is None)):
        return False
    if state=='failed' and rc==0 or state=='cleanup_unconfirmed' and gone:
        return False
    # A list item is a process observation, never an operation-level failure.
    if state == 'failed':
        expected = 'process_signalled' if sig is not None else 'process_nonzero_exit'
    elif state in ('cancelled', 'timed_out', 'cleanup_unconfirmed'):
        expected = 'process_' + state
    else:
        expected = None
    code = row.get('code')
    if 'code' in row and not isinstance(code, str):
        return False
    if code != expected:
        write_error = (tool == 'interact_with_process' and 'writtenBytes' in row
                       and code in ('stdin_closed', 'stdin_busy', 'stdin_partial', 'stdin_paused', 'execution_lease_expired'))
        pending_stop = tool == 'kill_process' and state == 'running' and code == 'process_cleanup_unconfirmed'
        if not (write_error or pending_stop):
            return False
    return (identifier(row['session_id']) and isinstance(row['start_call_id'],str)
            and re.fullmatch('[0-9a-f]{32}',row['start_call_id']) is not None
            and type(row['pid']) is int and 1 < row['pid'] < 2**63 and type(row['pgid']) is int and row['pgid']==row['pid']
            and type(row['uid']) is int and 0 <= row['uid'] < 2**63 and type(row['group_gone']) is bool
            and row['process_state'] in ('running','exited','failed','timed_out','cancelled','cleanup_unconfirmed')
            and all(row[k] is None or type(row[k]) is int for k in ('exit_code','signal')))


def valid_result(tool,args,obj, *, input_bytes=None):
    if not isinstance(obj,dict) or ('code' in obj and (not isinstance(obj['code'],str) or obj['code'] not in ERRORS)):
        return False
    if tool == 'start_process' and set(obj) == {'code', 'startCleanup'}:
        return obj['code'] == 'workspace_reregistration_required' and obj['startCleanup'] in ('confirmed','unconfirmed')
    if set(obj)=={'code'}:
        return True
    if tool in ('list_sessions','list_processes'):
        key='sessions' if tool=='list_sessions' else 'processes'
        return (set(obj)=={key} and isinstance(obj[key],list) and len(obj[key])<=MAX_SESSIONS and
                all(valid_summary(s) and not s.keys()-(IDENTITY|STATUS|{'code'}) and
                    (key=='sessions' or s['process_state']=='running') for s in obj[key]))
    if not valid_summary(obj, tool) or obj.keys() - (IDENTITY | STATUS | {'code','stdout','stderr','writtenBytes'}):
        return False
    if tool == 'interact_with_process' and 'writtenBytes' not in obj:
        return False
    if 'writtenBytes' in obj and (tool!='interact_with_process' or type(obj['writtenBytes']) is not int
                                  or not 0 <= obj['writtenBytes'] <= (len(args['input'].encode()) if input_bytes is None else input_bytes)):
        return False
    if args.get('session_id',obj['session_id'])!=obj['session_id']:
        return False
    for stream in ('stdout','stderr'):
        if stream not in obj:
            continue
        page = obj[stream]
        fields = {'data','encoding','byteOffset','nextByte','nextOffset','nextLineOffset','totalBytes','retainedBytes',
                  'droppedBytes','truncated','eof'}
        if not isinstance(page,dict) or set(page)!=fields:
            return False
        if any(type(page[k]) is not int or page[k]<0 for k in fields-{'data','encoding','truncated','eof'}):
            return False
        if not (page['byteOffset']<=page['nextByte']<=page['retainedBytes']<=CAP and
                page['totalBytes']==page['retainedBytes']+page['droppedBytes'] and
                page['truncated'] is bool(page['droppedBytes']) and type(page['eof']) is bool):
            return False
        try:
            import base64
            if not isinstance(page['data'],str) or page['encoding'] not in ('base64','utf-8'):
                return False
            data = (base64.b64decode(page['data'], validate=True) if page['encoding']=='base64' else page['data'].encode())
            if len(data)!=page['nextByte']-page['byteOffset'] or len(data)>PAGE:
                return False
        except (ValueError,UnicodeError):
            return False
    return tool != 'read_process_output' or complete_page(args, obj)


def complete_page(args, result):
    """Match the transient page to the requested stream(s) and cursor, not just a SID."""
    import base64
    streams = {'stdout','stderr'}
    selected = args.get('stream', 'both')
    if result.keys() & streams != (streams if selected == 'both' else {selected}):
        return False
    offset = args.get('offset', 0)
    within = args.get('line_offset', 0)
    for name in result.keys() & streams:
        page = result[name]
        raw = (base64.b64decode(page['data'], validate=True) if page['encoding'] == 'base64'
               else page['data'].encode())
        if page['eof'] and page['nextByte'] != page['retainedBytes']:
            return False
        if args.get('mode','bytes') == 'bytes':
            if (within or page['byteOffset'] != offset or page['nextOffset'] != page['nextByte']
                    or page['nextLineOffset'] or len(raw) > args.get('length', PAGE)):
                return False
        else:
            lines = raw.count(b'\n')
            if (page['byteOffset'] < offset + within or (offset == 0 and page['byteOffset'] != within)
                    or lines > args.get('length',100) or page['nextOffset'] != offset + lines
                    or page['nextLineOffset'] != (len(raw.rsplit(b'\n',1)[1]) if lines else within + len(raw))):
                return False
    return True
