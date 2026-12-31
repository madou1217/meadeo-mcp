"""Bounded byte-preserving redaction for known credential shapes.

Coverage is explicit and limited: PEM private-key blocks, Authorization and
Cookie/Set-Cookie header values, Bearer tokens, a small set of well-known token
prefixes (sk-, gh*_, github_pat_, xox*, AKIA, mp_/md_/mc_, AIza), JWT-shaped
triplets, sensitive JSON/assignment fields, and URL userinfo passwords.

Matched bytes are replaced with '*' (line breaks preserved). The replacement is
exactly as long as the input in bytes, so offsets, paging cursors, sizes and
response budgets never shift and a partial secret cannot be sliced out of a
page. This module does not claim to recognize arbitrary secret data.
"""
from __future__ import annotations

import base64
import re

MASK = 0x2A  # '*'
STREAM_HOLD = 1024
STREAM_TAIL = 96


def _mask(data: bytes) -> bytes:
    return bytes(b if b in (10, 13) else MASK for b in data)


_PRIVATE_KEY_BLOCK = re.compile(
    rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----.*?"
    rb"(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----|$)",
    re.DOTALL)
_KEY_BEGIN = re.compile(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----")
_KEY_END = re.compile(rb"-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----")
_FIELD = (rb"(?:password|passwd|secret|client[_-]?secret|token|access[_-]?token|"
          rb"refresh[_-]?token|id[_-]?token|api[_-]?key|private[_-]?key|auth[_-]?token|"
          rb"session[_-]?token|control[_-]?token|enrollment[_-]?token|authorization[_-]?code|"
          rb"code[_-]?verifier|authorization|cookie|set-cookie|credential|credentials)")
_GROUP_PATTERNS = (
    (re.compile(rb"(?im)^((?:proxy-)?authorization[ \t]*:[ \t]*)([^\r\n]+)"), 2),
    (re.compile(rb"(?im)^((?:set-)?cookie[ \t]*:[ \t]*)([^\r\n]+)"), 2),
    (re.compile(rb"(?im)^((?:x-api-key|x-auth-token|x-access-token|x-secret-key|api-key|"
                rb"access-token|refresh-token)[ \t]*:[ \t]*)([^\r\n]+)"), 2),
    (re.compile(rb"(?i)\bBearer[ \t]+([A-Za-z0-9._~+/=-]{8,})"), 1),
    (re.compile(rb"(?i)\bBasic[ \t]+([A-Za-z0-9+/=]{12,})"), 1),
    # JSON/YAML quoted values. Escaped quotes and escaped payload bytes are
    # consumed as one value; the closing quote is optional for truncated
    # snippets so a secret prefix is never exposed.
    (re.compile(rb"(?is)([\"']" + _FIELD + rb"[\"'][ \t]*:[ \t]*\")"
                rb"((?:\\[^\r\n]|[^\"\\\r\n])*)(\"?)"), 2),
    (re.compile(rb"(?is)(['\"]" + _FIELD + rb"['\"][ \t]*:[ \t]*')"
                rb"((?:''|\\[^\r\n]|[^'\\\r\n])*)('?)"), 2),
    (re.compile(rb"(?im)^([ \t]*(?:-[ \t]+)?" + _FIELD + rb"[ \t]*:[ \t]*)([^\r\n#]+)"), 2),
    (re.compile(rb"(?im)^([ \t]*(?:export[ \t]+)?[A-Z0-9_.-]*(?:PASSWORD|PASSWD|SECRET|TOKEN|"
                rb"API_KEY|APIKEY|PRIVATE_KEY|COOKIE|CREDENTIAL)[A-Z0-9_.-]*[ \t]*=[ \t]*)"
                rb"([^\s\r\n]+)"), 2),
    (re.compile(rb"(?i)([?&;](?:password|passwd|secret|client[_-]?secret|token|access[_-]?token|"
                rb"refresh[_-]?token|api[_-]?key|api-key|auth[_-]?token|session[_-]?token|key)=)"
                rb"([^&#;\s\r\n]+)"), 2),
    (re.compile(rb"(?is)(<(?:password|passwd|secret|token|access_token|api[_-]?key|private[_-]?key)"
                rb"[^>]*>)([^<]+)(?=<|$)"), 2),
    (re.compile(rb"(https?://[^/\s:@]+:)([^/\s@]+)(@)"), 2),
)
_WHOLE_PATTERNS = (
    re.compile(rb"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9]{16,}|"
               rb"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
               rb"xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|"
               rb"(?:mp|md|mc)_[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{30,})"),
    re.compile(rb"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
)


def _mask_match(match: re.Match, group: int):
    start, end = match.span(group)
    prefix, chunk, suffix = match.string[:start], match.string[start:end], match.string[end:]
    return prefix, _mask(chunk), suffix


def redact_bytes(data: bytes) -> bytes:
    """Redact covered credential shapes without changing byte length."""
    if not isinstance(data, (bytes, bytearray, memoryview)) or not data:
        return bytes(data) if isinstance(data, (bytes, bytearray, memoryview)) else b""
    data = _PRIVATE_KEY_BLOCK.sub(lambda m: _mask(m.group(0)), bytes(data))
    for pattern, group in _GROUP_PATTERNS:
        def replace(match, group=group):
            start, end = match.span(group)
            return match.group(0)[:start - match.start()] + _mask(match.group(group)) + match.group(0)[end - match.start():]
        data = pattern.sub(replace, data)
    for pattern in _WHOLE_PATTERNS:
        data = pattern.sub(lambda m: _mask(m.group(0)), data)
    return data


def redact_text(value: str) -> str:
    if not isinstance(value, str) or not value:
        return value
    return redact_bytes(value.encode("utf-8")).decode("utf-8")


class StreamRedactor:
    """Incremental redactor that keeps a bounded boundary across chunks.

    Incomplete lines (up to STREAM_HOLD bytes) and the tail of an unclosed
    private-key block are retained until more bytes arrive or the stream ends.
    Emitted bytes are always the same length as the consumed input bytes.
    """

    def __init__(self):
        self.buf = bytearray()
        self.in_key = False
        self.in_long = False

    def feed(self, data: bytes = b"", *, final: bool = False) -> bytes:
        if data:
            self.buf.extend(data)
        out = bytearray()
        while True:
            if self.in_key:
                end = _KEY_END.search(self.buf)
                if end is not None:
                    out.extend(_mask(bytes(self.buf[:end.end()])))
                    del self.buf[:end.end()]
                    self.in_key = False
                    continue
                if final:
                    out.extend(_mask(bytes(self.buf)))
                    self.buf.clear()
                    self.in_key = False
                    break
                if len(self.buf) > STREAM_TAIL:
                    cut = len(self.buf) - STREAM_TAIL
                    out.extend(_mask(bytes(self.buf[:cut])))
                    del self.buf[:cut]
                break
            if self.in_long:
                newline = self.buf.find(b"\n")
                if newline >= 0:
                    out.extend(_mask(bytes(self.buf[:newline + 1])))
                    del self.buf[:newline + 1]
                    self.in_long = False
                    continue
                if final:
                    out.extend(_mask(bytes(self.buf)))
                    self.buf.clear()
                    self.in_long = False
                    break
                if self.buf:
                    out.extend(_mask(bytes(self.buf)))
                    self.buf.clear()
                break
            begin = _KEY_BEGIN.search(self.buf)
            if begin is not None:
                if begin.start():
                    out.extend(redact_bytes(bytes(self.buf[:begin.start()])))
                    del self.buf[:begin.start()]
                end = _KEY_END.search(self.buf)
                if end is not None:
                    out.extend(_mask(bytes(self.buf[:end.end()])))
                    del self.buf[:end.end()]
                    continue
                if final:
                    out.extend(_mask(bytes(self.buf)))
                    self.buf.clear()
                    break
                if len(self.buf) > STREAM_TAIL:
                    cut = len(self.buf) - STREAM_TAIL
                    out.extend(_mask(bytes(self.buf[:cut])))
                    del self.buf[:cut]
                self.in_key = True
                break
            newline = self.buf.rfind(b"\n")
            if newline >= 0:
                out.extend(redact_bytes(bytes(self.buf[:newline + 1])))
                del self.buf[:newline + 1]
                continue
            if final:
                out.extend(redact_bytes(bytes(self.buf)))
                self.buf.clear()
                break
            if len(self.buf) > STREAM_HOLD:
                # A line that never ends cannot be safely matched across an
                # emitted prefix. Fail closed for the remainder of that line,
                # preserving byte length and line terminators.
                out.extend(_mask(bytes(self.buf)))
                self.buf.clear()
                self.in_long = True
            break
        return bytes(out)


def _redact_page(page):
    if not isinstance(page, dict):
        return page
    result = dict(page)
    data, encoding = result.get("data"), result.get("encoding")
    if isinstance(data, str) and encoding == "utf-8":
        result["data"] = redact_text(data)
    elif isinstance(data, str) and encoding == "base64":
        try:
            raw = base64.b64decode(data, validate=True)
        except ValueError:
            result["data"] = "*" * len(data)
            return result
        masked = base64.b64encode(redact_bytes(raw)).decode("ascii")
        if len(masked) == len(data):
            result["data"] = masked
        else:
            result["data"] = "*" * len(data)
    return result


def _redact_base64_field(result):
    data = result.get("content")
    if not isinstance(data, str) or result.get("encoding") != "base64":
        return
    try:
        raw = base64.b64decode(data, validate=True)
    except ValueError:
        result["content"] = "*" * len(data)
        return
    masked = base64.b64encode(redact_bytes(raw)).decode("ascii")
    if len(masked) == len(data):
        result["content"] = masked
    else:
        result["content"] = "*" * len(data)


def redact_result(tool: str, result):
    """Redact covered fields in one tool result without changing its shape."""
    if not isinstance(result, dict):
        return result
    out = dict(result)
    if tool in ("read_file", "read_multiple_files", "get_file_info"):
        if isinstance(out.get("content"), str):
            if out.get("contentType") == "binary":
                _redact_base64_field(out)
            elif out.get("contentType") == "text" and out.get("encoding", "utf-8") == "utf-8":
                out["content"] = redact_text(out["content"])
        if isinstance(out.get("files"), list):
            out["files"] = [redact_result("read_file", item) if isinstance(item, dict) else item
                            for item in out["files"]]
    if tool == "edit_block" and isinstance(out.get("diff"), str):
        out["diff"] = redact_text(out["diff"])
    if tool in ("start_search", "get_more_search_results") and isinstance(out.get("results"), list):
        rows = []
        for row in out["results"]:
            if isinstance(row, dict) and isinstance(row.get("snippet"), str):
                row = {**row, "snippet": redact_text(row["snippet"])}
            rows.append(row)
        out["results"] = rows
    for stream in ("stdout", "stderr"):
        if isinstance(out.get(stream), dict):
            out[stream] = _redact_page(out[stream])
    if isinstance(out.get("processFinal"), dict):
        out["processFinal"] = redact_result("start_process", out["processFinal"])
    if isinstance(out.get("tool"), str) and isinstance(out.get("result"), dict):
        out["result"] = redact_result(out["tool"], out["result"])
    if isinstance(out.get("calls"), list):
        items = []
        for item in out["calls"]:
            if isinstance(item, dict):
                item = dict(item)
                if isinstance(item.get("tool"), str) and isinstance(item.get("result"), dict):
                    item["result"] = redact_result(item["tool"], item["result"])
                if isinstance(item.get("processFinal"), dict):
                    item["processFinal"] = redact_result("start_process", item["processFinal"])
            items.append(item)
        out["calls"] = items
    return out


def diagnostic_record(event, fields, *, at=None):
    """Whitelist runtime metadata; never serialize headers, identities or payloads."""
    import time
    allowed = {'requestId','callId','call_id','deviceId','workspaceId','revision','epoch',
               'messageId','wireRevision','targetVersion','taskGeneration','leaseEpoch',
               'actorDiagId','conversationDiagId','errorCode','errorCategory','nextAction',
               'sideEffectState','contextReason','reason','status','code','kind','pending',
               'count','attempt','delay','delaySeconds','retryAfter','pid','controlId','executionId',
               'confirmsWorkspaces','files','m16','state','operation','action','outcome',
               'agentTime','serverTime','signal','group_gone','exit_code','generation','tool','retrySeconds','originalEpoch','receiptSha256','leaseExpiresAt','executionLease'}
    out = {k: redact_text(v)[:512] if isinstance(v,str) else v
           for k,v in fields.items() if k in allowed and (v is None or type(v) in (str,int,float,bool))}
    out.update(schemaVersion=1, event=redact_text(event)[:96], action=redact_text(event)[:96], at=at if at is not None else time.time())
    out.setdefault('callId',out.get('call_id'));out.setdefault('leaseEpoch',out.get('epoch'))
    out.setdefault('taskGeneration',out.get('revision'))
    for k in ('requestId','deviceId','workspaceId','revision','actorDiagId','conversationDiagId',
              'targetVersion','errorCategory','errorCode','sideEffectState'):
        out.setdefault(k,None)
    out.setdefault('contextReason','authoritative_binding_available_in_server_call_projection')
    out.setdefault('nextAction','Inspect committed call events and original receipt using callId.')
    out['level']='error' if out.get('errorCode') or 'refused' in event else 'info'
    return out
