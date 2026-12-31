"""Bounded agent-local byte streams. Cursor positions never depend on text decoding."""
import base64
import hashlib
from .file_tools import FileError
from .process_protocol import CAP, PAGE
from . import redaction


class Output:
    def __init__(self):
        self.data = bytearray()
        self.total = 0
        self._closed = False
        self.redactor = redaction.StreamRedactor()

    @property
    def closed(self):
        return self._closed

    @closed.setter
    def closed(self, value):
        value = bool(value)
        if value and not self._closed:
            self._emit(self.redactor.feed(b"", final=True))
        self._closed = value

    def _emit(self, data):
        if not data:
            return
        self.total += len(data)
        room = CAP - len(self.data)
        if room > 0:
            self.data.extend(data[:room])

    def append(self, data):
        self._emit(self.redactor.feed(bytes(data)))

    def snapshot(self):
        retained = bytes(self.data)
        return {
            "data": retained,
            "totalBytes": self.total,
            "retainedBytes": len(retained),
            "droppedBytes": self.total - len(retained),
            "sha256": hashlib.sha256(retained).hexdigest(),
            "closed": self.closed,
        }

    def page(self, args):
        mode = args.get('mode','bytes')
        offset = args.get('offset',0)
        within = args.get('line_offset',0)
        length = args.get('length',PAGE if mode == 'bytes' else 100)
        data = self.data
        if mode == 'lines':
            start = 0
            for _ in range(offset):
                newline = data.find(b'\n',start)
                if newline < 0:
                    raise FileError('invalid_cursor')
                start = newline+1
            newline = data.find(b'\n',start)
            if within > (len(data) if newline<0 else newline)-start:
                raise FileError('invalid_cursor')
            begin = start+within
            end = min(len(data),begin+PAGE)
            cursor = begin
            for _ in range(min(length,end-begin)):
                newline = data.find(b'\n',cursor,end)
                if newline < 0:
                    break
                cursor = newline+1
            else:
                if length<=end-begin:
                    end = cursor
            raw = data[begin:end]; n = raw.count(b'\n')
            nxt = offset+n; inside = (len(raw)-raw.rfind(b'\n')-1 if n else within+len(raw))
        else:
            if within or offset>len(data):
                raise FileError('invalid_cursor')
            begin=offset; end=min(len(data),begin+length); raw=data[begin:end]; nxt=end; inside=0
        # UTF-8 when lossless and cheap on the wire, base64 otherwise (also
        # avoids a page of control characters expanding past the frame budget).
        try:
            text=raw.decode('utf-8'); encoding='utf-8'
            if any(not c.isprintable() and c not in '\n\t\r' for c in text):
                raise ValueError
        except ValueError:
            text=base64.b64encode(raw).decode('ascii'); encoding='base64'
        return dict(data=text,encoding=encoding,byteOffset=begin,nextByte=end,nextOffset=nxt,nextLineOffset=inside,
                    totalBytes=self.total,retainedBytes=len(data),droppedBytes=self.total-len(data),
                    truncated=self.total>len(data),eof=self.closed and end==len(data))
