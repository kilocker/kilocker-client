"""Incremental HTTP/1.1 response framing: knows where a response ends so a
connection can carry the next request, and passes body bytes through
unchanged (chunked framing included) so streaming (SSE) works as is.
Interim 1xx responses are skipped: `head` is always the final response's.

Nothing behind the end of a response is handed on. The sidecar's local client keeps its connection for the next request,
which can be another caller's, to another provider: bytes a provider sent too many would be read as that answer. For the
same reason nothing may stand here that the local client's library could take for an earlier end than we do. Many of them
end a line at a bare LF: so a head that can be understood in two ways (a length beside chunked, a line that is no header,
...) clears `plain`, and the local connection ends with this response; and a line of the chunked framing, which comes when
the head is long gone, is handed on only when it is whole and exactly what it should be."""
import re

_STATUS = re.compile(r"HTTP/1\.([01]) ([0-9]{3})(?: ([^\r\n\0]*))?")
HEADER = re.compile(r"([!#$%&'*+.^_`|~0-9A-Za-z-]+):([^\r\n\0]*)")          # in linear time, whatever the line is
_SIZE = re.compile(rb"([0-9A-Fa-f]{1,15})[ \t]*(?:;[^\r\n\0]*)?")
MAX_HEAD, MAX_LINE, MAX_INTERIM = 65536, 8192, 1000


class ResponseParser:
    def __init__(self, method="POST"):
        self.method = method
        self.buf = bytearray()
        self.head = None            # (status:int, reason:str, [(name, value)], raw bytes)
        self.done = False
        self.keep_alive = True      # the provider's connection can carry another request after this response
        self.plain = True           # the head has one reading only
        self.broken = None          # why the body cannot be followed any further; what came before that was handed on
        self._mode = None           # "length" | "chunked" | "close" | "none"
        self._left = 0
        self._chunk_state = "size"  # size | data | data_crlf | trailer
        self._pending = b""         # the start of a line of the chunked framing whose end is still to come
        self._interim = 0

    def feed(self, data):
        """Returns (head_or_None, body_bytes) produced by this piece of data. ValueError: this is no HTTP/1.1 response. A
        body that breaks its framing sets `broken`: its good part is returned, and nothing after it."""
        self.buf += data
        head = None
        if self.head is None:
            while True:
                i = self.buf.find(b"\r\n\r\n")
                if i < 0:
                    if len(self.buf) > MAX_HEAD:
                        raise ValueError("response head too large")
                    return None, b""
                raw = bytes(self.buf[:i + 4])
                del self.buf[:i + 4]
                head = self._read_head(raw)
                if head is not None:
                    break
            self.head = head
        out = b"" if self.broken else bytes(self.buf)
        self.buf.clear()
        rest = b""                      # what lies behind the end of this response
        if self.done or self._mode == "none":
            self.done, out, rest = True, b"", out
        elif self._mode == "length":
            out, rest = out[:self._left], out[self._left:]
            self._left -= len(out)
            self.done = self._left == 0
        elif self._mode == "chunked":
            out, rest = self._chunks(out)
        if rest:                        # not handed on, and nothing else is asked on this connection
            self.keep_alive = False
        return head, out

    def _read_head(self, raw):
        """(status, reason, headers, raw) of the final response, or None for an interim one."""
        lines = raw.decode("latin-1")[:-4].split("\r\n")
        m = _STATUS.fullmatch(lines[0])
        if m is None:
            raise ValueError(f"not an HTTP/1.1 response: {lines[0][:60]!r}")
        status = int(m[2])
        # An interim response (100 Continue, 103 Early Hints) is not the response: the final head is
        # still to come, maybe in this same piece. It is dropped, never counted or passed on.
        if 100 <= status < 200:
            self._interim += 1
            if status == 101 or self._interim > MAX_INTERIM:
                raise ValueError("no end of interim responses" if status != 101 else "101 without an upgrade")
            return None
        headers = []
        for ln in lines[1:]:
            h = HEADER.fullmatch(ln)
            if h is None:
                self.plain = False
            else:
                headers.append((h[1], h[2].strip(" \t")))
        of = lambda name: [v.strip(" \t") for k, vs in headers if k.lower() == name for v in vs.split(",")]
        lengths, codings = of("content-length"), [v.lower() for v in of("transfer-encoding")]
        if len(lengths) > 1:
            self.plain = False
        if m[1] == "0" or "close" in [v.lower() for v in of("connection")]:
            self.keep_alive = False
        if self.method == "HEAD" or status in (204, 304):
            self._mode = "none"
            if status == 204 and (codings or set(lengths) - {"0"}):
                self.plain = False
        elif codings:
            self._mode = "chunked" if codings[-1] == "chunked" else "close"
            if codings != ["chunked"] or lengths or m[1] == "0":
                self.plain = False
        elif lengths:
            if len(set(lengths)) > 1 or not re.fullmatch(r"[0-9]{1,18}", lengths[0]):
                raise ValueError("the response has no single length")
            self._mode, self._left = "length", int(lengths[0])
        else:
            self._mode = "close"
        if self._mode == "close" or not self.plain:
            self.keep_alive = False
        if self._mode == "length" and self._left == 0:
            self.done = True
        return status, m[3] or "", headers, raw

    def eof(self):
        """The connection ended. Returns True if that ended the response cleanly."""
        if self._mode == "close" and self.head is not None:
            self.done = True
        self.keep_alive = False
        return self.done

    def _chunks(self, data):
        """Follow the chunks. -> (what can be handed on, what lies behind the end of the response). The start of a line whose
        end is still to come is in neither: it is kept."""
        p, i = self._pending + data, 0
        while i < len(p) and not self.done:
            if self._chunk_state == "data":
                n = min(self._left, len(p) - i)
                i, self._left = i + n, self._left - n
                if self._left == 0:
                    self._chunk_state = "data_crlf"
            elif self._chunk_state == "data_crlf":
                if p[i:i + 2] == b"\r":
                    break
                if p[i:i + 2] != b"\r\n":
                    self.broken = "a chunk does not end where it says"
                    break
                i, self._chunk_state = i + 2, "size"
            else:                                   # a line: the size of a chunk, or a trailer
                j = p.find(b"\r\n", i)
                if j < 0:
                    if len(p) - i > MAX_LINE:
                        self.broken = "a chunk line without an end"
                    break
                line = p[i:j]
                if self._chunk_state == "trailer":
                    if line and HEADER.fullmatch(line.decode("latin-1")) is None:
                        self.broken = "a trailer that is no header"
                        break
                    self.done = line == b""
                else:
                    m = _SIZE.fullmatch(line)
                    if m is None:
                        self.broken = "bad chunk size"
                        break
                    self._left = int(m[1], 16)
                    self._chunk_state = "data" if self._left else "trailer"
                i = j + 2
        if self.broken:
            self.keep_alive = False
        self._pending = b"" if self.done or self.broken else p[i:]
        return p[:i], p[i:] if self.done else b""
