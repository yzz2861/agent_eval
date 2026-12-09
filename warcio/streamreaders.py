import zlib
from io import BytesIO

from warcio.utils import BUFF_SIZE


class DecompressorState(object):
    def __init__(self):
        self.unused_data = b''
        self.eof = False


class StreamingGzipReader(object):
    def __init__(self, stream, block_size=BUFF_SIZE):
        self.stream = stream
        self.block_size = block_size
        self.buff = BytesIO()
        self.pending_raw = b''
        self.unconsumed_raw = b''
        self._zlib = zlib.decompressobj(zlib.MAX_WBITS + 16)
        self.decompressor = DecompressorState()
        self.gzip_member_transitions = 0
        self.num_read = 0
        self.plain_stream = False
        self.source_exhausted = False

    @property
    def gzip_members_seen(self):
        if self.plain_stream:
            return 0

        return self.gzip_member_transitions + 1

    def _fill_buffer(self):
        if not self.empty():
            return

        while True:
            if self.source_exhausted:
                self.buff = BytesIO()
                return

            if self.pending_raw and self._zlib.eof:
                self._start_next_member()

            compressed = self._read_compressed()
            if not compressed:
                self.source_exhausted = True
                self.buff = BytesIO()
                return

            if self.plain_stream:
                self.buff = BytesIO(compressed)
                return

            try:
                data = self._zlib.decompress(compressed, self.block_size)
            except zlib.error:
                if self.num_read:
                    raise
                self.plain_stream = True
                self._zlib = None
                self.decompressor = None
                self.buff = BytesIO(compressed)
                return

            self.unconsumed_raw = self._zlib.unconsumed_tail
            self.pending_raw = self._zlib.unused_data
            self.decompressor.unused_data = self.pending_raw
            self.decompressor.eof = self._zlib.eof

            if data:
                self.buff = BytesIO(data)
                return

            if self._zlib.eof and self.pending_raw:
                self._start_next_member()

    def _read_compressed(self):
        if self.unconsumed_raw:
            compressed = self.unconsumed_raw
            self.unconsumed_raw = b''
            return compressed

        if self.pending_raw:
            compressed = self.pending_raw
            self.pending_raw = b''
            self.decompressor.unused_data = b''
            return compressed

        return self.stream.read(self.block_size)

    def read(self, size=-1):
        if size == 0:
            return b''

        chunks = []
        remaining = size

        while size is None or size < 0 or remaining > 0:
            self._fill_buffer()
            chunk = self.buff.read(remaining if remaining >= 0 else -1)
            if not chunk:
                break

            chunks.append(chunk)
            if remaining >= 0:
                remaining -= len(chunk)

        result = b''.join(chunks)
        self.num_read += len(result)
        return result

    def readline(self, size=-1):
        chunks = []
        remaining = size

        while size is None or size < 0 or remaining > 0:
            self._fill_buffer()
            chunk = self.buff.readline(remaining if remaining >= 0 else -1)
            if not chunk:
                break

            chunks.append(chunk)
            if remaining >= 0:
                remaining -= len(chunk)
            if chunk.endswith(b'\n'):
                break

        result = b''.join(chunks)
        self.num_read += len(result)
        return result

    def tell(self):
        return self.num_read

    def rem_length(self):
        position = self.buff.tell()
        end = self.buff.seek(0, 2)
        self.buff.seek(position)
        return end - position

    def empty(self):
        return self.rem_length() == 0

    def read_next_member(self):
        if self.source_exhausted or not self.decompressor or not self.decompressor.unused_data:
            return False

        self.pending_raw = self.decompressor.unused_data
        self.decompressor.unused_data = b''
        self._start_next_member()
        return True

    def _start_next_member(self):
        self._zlib = zlib.decompressobj(zlib.MAX_WBITS + 16)
        self.decompressor = DecompressorState()
        self.gzip_member_transitions += 1

    def close_decompressor(self):
        if self.decompressor:
            if self._zlib:
                self._zlib.flush()
            self.decompressor = None

    def finish(self):
        if self.plain_stream or self._zlib is None:
            return

        self._zlib.flush()
        if self.decompressor:
            self.decompressor.eof = self._zlib.eof
        if not self._zlib.eof:
            raise EOFError('truncated compressed archive')

    def close(self):
        self.close_decompressor()
        if self.stream:
            self.stream.close()
            self.stream = None
