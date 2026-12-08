from io import BytesIO
import re
import zlib
import sys

from warcio.utils import BUFF_SIZE

import logging
logger = logging.getLogger(__name__)


#=================================================================
def gzip_decompressor():
    """
    Decompressor which can handle decompress gzip stream
    """
    return zlib.decompressobj(16 + zlib.MAX_WBITS)


def deflate_decompressor():
    return zlib.decompressobj()


def deflate_decompressor_alt():
    return zlib.decompressobj(-zlib.MAX_WBITS)


#=================================================================
def try_brotli_init():
    try:
        import brotlicffi

        version = getattr(brotlicffi, '__version__', '')
        version_tuple = tuple(int(x) for x in re.findall(r'\d+', version))
        if (1, 0, 3, 0) <= version_tuple < (1, 2, 1, 0):
            logger.warning("brotli support disabled: brotlicffi {} is vulnerable to "
                           "CVE-2026-111497, upgrade to 1.2.1.0 or later".format(version))
            return

        def brotli_decompressor():
            decomp = brotlicffi.Decompressor()
            decomp.unused_data = None
            return decomp

        BufferedReader.DECOMPRESSORS['br'] = brotli_decompressor
    except ImportError:  #pragma: no cover
        pass


#=================================================================
class BufferedReader(object):
    """
    A wrapping line reader which wraps an existing reader.
    Read operations operate on underlying buffer, which is filled to
    block_size (16384 default)

    If an optional decompress type is specified,
    data is fed through the decompressor when read from the buffer.
    Currently supported decompression: gzip
    If unspecified, default decompression is None

    If decompression is specified, and decompress fails on first try,
    data is assumed to not be compressed and no exception is thrown.

    If a failure occurs after data has been
    partially decompressed, the exception is propagated.

    """

    DECOMPRESSORS = {'gzip': gzip_decompressor,
                     'deflate': deflate_decompressor,
                     'deflate_alt': deflate_decompressor_alt
                    }

    def __init__(self, stream, block_size=BUFF_SIZE,
                 decomp_type=None,
                 starting_data=None,
                 read_all_members=False):

        self.stream = stream
        self.block_size = block_size

        self._init_decomp(decomp_type)

        self.buff = None
        self.starting_data = starting_data
        self.num_read = 0
        self.buff_size = 0

        self.read_all_members = read_all_members

    def set_decomp(self, decomp_type):
        self._init_decomp(decomp_type)

    def _init_decomp(self, decomp_type):
        self.num_block_read = 0
        if decomp_type:
            try:
                self.decomp_type = decomp_type
                self.decompressor = self.DECOMPRESSORS[decomp_type.lower()]()
            except KeyError:
                raise Exception('Decompression type not supported: ' +
                                decomp_type)
        else:
            self.decomp_type = None
            self.decompressor = None

    def _fillbuff(self, block_size=None):
        if not self.empty():
            return

        # can't read past next member
        if self.rem_length() > 0:
            return

        block_size = block_size or self.block_size

        if self.starting_data:
            data = self.starting_data
            self.starting_data = None
        else:
            data = self.stream.read(block_size)

        self._process_read(data)

        # if raw data is not empty and decompressor set, but
        # decompressed buff is empty, keep reading --
        # decompressor likely needs more data to decompress
        while data and self.decompressor and not self.decompressor.unused_data and self.empty():
            data = self.stream.read(block_size)
            self._process_read(data)

    def _process_read(self, data):
        # don't process if no raw data read
        if not data:
            self.buff = None
            return

        data = self._decompress(data)
        self.buff_size = len(data)
        self.num_read += self.buff_size
        self.num_block_read += self.buff_size
        self.buff = BytesIO(data)

    def _decompress(self, data):
        if self.decompressor and data:
            try:
                data = self.decompressor.decompress(data)
            except Exception as e:
                # if first read attempt, assume non-gzipped stream
                if self.num_block_read == 0:
                    if self.decomp_type == 'deflate':
                        self._init_decomp('deflate_alt')
                        data = self._decompress(data)
                    else:
                        self.decompressor = None
                # otherwise (partly decompressed), something is wrong
                else:
                    sys.stderr.write(str(e) + '\n')
                    return b''
        return data

    def read(self, length=None):
        """
        Fill bytes and read some number of bytes
        (up to length if specified)
        <= length bytes may be read if reached the end of input
        if at buffer boundary, will attempt to read again until
        specified length is read
        """
        all_buffs = []
        while length is None or length > 0:
            self._fillbuff()
            if self.empty():
                break

            buff = self.buff.read(length)
            all_buffs.append(buff)
            if length:
                length -= len(buff)

        return b''.join(all_buffs)



    def readline(self, length=None):
        """
        Fill buffer and read a full line from the buffer
        (up to specified length, if provided)
        If no newline found at end, try filling buffer again in case
        at buffer boundary.
        """
        if length == 0:
            return b''

        self._fillbuff()

        if self.empty():
            return b''

        linebuff = self.buff.readline(length)

        # we may be at a boundary
        while not linebuff.endswith(b'\n'):
            if length:
                length -= len(linebuff)
                if length <= 0:
                    break

            self._fillbuff()

            if self.empty():
                break

            linebuff += self.buff.readline(length)

        return linebuff

    def tell(self):
        return self.num_read

    def empty(self):
        if not self.buff or self.buff.tell() >= self.buff_size:
            # if reading all members, attempt to get next member automatically
            if self.read_all_members:
                self.read_next_member()

            return True

        return False

    def read_next_member(self):
        if not self.decompressor or not self.decompressor.unused_data:
            return False

        self.starting_data = self.decompressor.unused_data
        self._init_decomp(self.decomp_type)
        return True

    def rem_length(self):
        rem = 0
        if self.buff:
            rem = self.buff_size - self.buff.tell()

        if self.decompressor and self.decompressor.unused_data:
            rem += len(self.decompressor.unused_data)
        return rem

    def close(self):
        if self.stream:
            self.stream.close()
            self.stream = None

        self.buff = None

        self.close_decompressor()

    def close_decompressor(self):
        if self.decompressor:
            self.decompressor.flush()
            self.decompressor = None

    @classmethod
    def get_supported_decompressors(cls):
        return cls.DECOMPRESSORS.keys()


#=================================================================
class DecompressingBufferedReader(BufferedReader):
    """
    A BufferedReader which defaults to gzip decompression,
    (unless different type specified)
    """
    def __init__(self, *args, **kwargs):
        if 'decomp_type' not in kwargs:
            kwargs['decomp_type'] = 'gzip'
        super(DecompressingBufferedReader, self).__init__(*args, **kwargs)


#=================================================================
class ChunkedDataException(Exception):
    def __init__(self, msg, data=b'', header=b''):
        Exception.__init__(self, msg)
        self.data = data
        self.header = header


#=================================================================
class ChunkedDataReader(BufferedReader):
    r"""
    A ChunkedDataReader is a DecompressingBufferedReader
    which also supports de-chunking of the data if it happens
    to be http 'chunk-encoded'.

    If at any point the chunked header is not available, the stream is
    assumed to not be chunked and no more dechunking occurs.
    """
    def __init__(self, stream, raise_exceptions=False, **kwargs):
        super(ChunkedDataReader, self).__init__(stream, **kwargs)
        self.all_chunks_read = False
        self.not_chunked = False

        # if False, we'll use best-guess fallback for parse errors
        self.raise_chunked_data_exceptions = raise_exceptions

        self._frame_decoder = ChunkedFrameDecoder(
            self.stream, raise_exceptions=raise_exceptions)

    def _fillbuff(self, block_size=None):
        if self.not_chunked:
            return super(ChunkedDataReader, self)._fillbuff(block_size)

        if self.all_chunks_read or not self.empty():
            return

        # Loop over chunks until there is some data (not empty()).
        # In particular, gzipped data may require multiple chunks to
        # return any decompressed result.
        while self.empty() and not self.all_chunks_read:
            try:
                data = self._frame_decoder.read_payload(self.block_size)
            except ChunkedDataException as exc:
                if self.raise_chunked_data_exceptions:
                    raise

                # Can't parse the data as chunked. It's possible that
                # non-chunked data is served with Transfer-Encoding: chunked.
                # Treat the already consumed framing and the remainder as a
                # plain stream from here on.
                self.not_chunked = True
                prefix = exc.header or self._frame_decoder.last_header or b''
                if exc.data:
                    prefix += exc.data
                prefix += self._frame_decoder.drain_buffer()
                self._process_read(prefix)

                return super(ChunkedDataReader, self)._fillbuff(block_size)

            if data is None:
                self.all_chunks_read = True
                self._process_read(b'')
                return

            self._process_read(data)
            if self._frame_decoder.finished:
                self.all_chunks_read = True


#=================================================================
class ChunkedFrameDecoder(object):
    """Incremental parser for HTTP chunked transfer framing.

    The decoder keeps only a bounded line/read buffer. Chunk payloads are
    returned in pieces so a multi-megabyte chunk is not accumulated whole.
    Chunk extensions and trailer fields are consumed as framing and are
    never returned as payload.
    """

    READ_SIZE = 4096
    SMALL_CHUNK_LIMIT = 4096

    STATE_SIZE = 'chunk-size'
    STATE_DATA = 'chunk-data'
    STATE_DATA_BUFFER = 'chunk-data-buffered'
    STATE_CHUNK_END = 'chunk-end'
    STATE_TRAILER = 'trailer'
    STATE_DONE = 'done'

    def __init__(self, stream, raise_exceptions=False):
        self.stream = stream
        self.raise_exceptions = raise_exceptions
        self._buffer = bytearray()
        self.state = self.STATE_SIZE
        self.chunk_size = 0
        self.remaining = 0
        self._chunk_data = None
        self.last_header = b''
        self.finished = False
        self.truncated = False
        self.trailer_terminated = False
        self.trailer_truncated = False

    def read_payload(self, max_size=None):
        if self.state == self.STATE_DONE:
            return None

        if not max_size or max_size <= 0:
            max_size = self.READ_SIZE

        while True:
            if self.state == self.STATE_SIZE:
                line = self._read_line()
                if not line:
                    self._finish(truncated=True)
                    return None

                self.last_header = line
                try:
                    chunk_size = self._parse_size_line(line)
                except ChunkedDataException as exc:
                    exc.header = line
                    raise

                self.chunk_size = chunk_size
                if chunk_size == 0:
                    self.state = self.STATE_TRAILER
                elif chunk_size <= self.SMALL_CHUNK_LIMIT:
                    self.remaining = chunk_size
                    self._chunk_data = bytearray()
                    self.state = self.STATE_DATA_BUFFER
                else:
                    self.remaining = chunk_size
                    self.state = self.STATE_DATA

                continue

            if self.state == self.STATE_DATA:
                wanted = min(self.remaining, max_size, self.READ_SIZE)
                data = self._read_some(wanted)
                if not data:
                    self._finish(truncated=True)
                    if self.raise_exceptions:
                        raise ChunkedDataException(
                            'Ran out of data before end of chunk')
                    return None

                self.remaining -= len(data)
                if self.remaining == 0:
                    self.state = self.STATE_CHUNK_END

                return data

            if self.state == self.STATE_DATA_BUFFER:
                data = self._read_some(min(self.remaining, self.READ_SIZE))
                if data:
                    self._chunk_data.extend(data)
                    self.remaining -= len(data)

                if self.remaining > 0:
                    if not data:
                        self._finish(truncated=True)
                        chunk_data = bytes(self._chunk_data)
                        if self.raise_exceptions:
                            raise ChunkedDataException(
                                'Ran out of data before end of chunk',
                                chunk_data)
                        return chunk_data

                    continue

                ending = self._read_exact(2)
                if ending != b'\r\n':
                    raise ChunkedDataException(
                        b'Chunk terminator not found.',
                        bytes(self._chunk_data),
                        self.last_header)

                payload = bytes(self._chunk_data)
                self._chunk_data = None
                self.state = self.STATE_SIZE
                return payload

            if self.state == self.STATE_CHUNK_END:
                ending = self._read_exact(2)
                if ending != b'\r\n':
                    if not ending:
                        self._finish(truncated=True)
                        return None

                    raise ChunkedDataException(
                        b'Chunk terminator not found.',
                        b'',
                        self.last_header)

                self.state = self.STATE_SIZE
                continue

            if self.state == self.STATE_TRAILER:
                line = self._read_line()

                if line in (b'\r\n', b'\n'):
                    self.trailer_terminated = True
                    self._finish()
                    return None

                if not line or not line.endswith(b'\n'):
                    self.trailer_truncated = True
                    self._finish(truncated=True)
                    return None

                # Trailer fields and continuation lines are framing only.
                continue

    def _finish(self, truncated=False):
        self.finished = True
        self.truncated = truncated
        self.state = self.STATE_DONE

    def drain_buffer(self):
        data = bytes(self._buffer)
        self._buffer.clear()
        return data

    def _read_line(self):
        newline = self._buffer.find(b'\n')
        if newline >= 0:
            line = bytes(self._buffer[:newline + 1])
            del self._buffer[:newline + 1]
            return line

        while True:
            chunk = self.stream.read(self.READ_SIZE)
            if not chunk:
                line = bytes(self._buffer)
                self._buffer.clear()
                return line

            self._buffer.extend(chunk)
            newline = self._buffer.find(b'\n')
            if newline >= 0:
                line = bytes(self._buffer[:newline + 1])
                del self._buffer[:newline + 1]
                return line

    def _read_some(self, size):
        if self._buffer:
            data = bytes(self._buffer[:size])
            del self._buffer[:len(data)]
            return data

        data = self.stream.read(size)
        return data or b''

    def _read_exact(self, size):
        parts = []
        remaining = size
        while remaining:
            data = self._read_some(remaining)
            if not data:
                break
            parts.append(data)
            remaining -= len(data)
        return b''.join(parts)

    @staticmethod
    def _parse_size_line(line):
        if not line.endswith(b'\r\n'):
            raise ChunkedDataException(
                b"Couldn't decode length header " + line)

        size_text = line[:-2].split(b';', 1)[0]
        try:
            chunk_size = int(size_text, 16)
            assert 0 <= chunk_size <= 2 ** 31
        except (ValueError, AssertionError):
            raise ChunkedDataException(
                b"Couldn't decode length header " + line)

        return chunk_size


#=================================================================
try_brotli_init()
