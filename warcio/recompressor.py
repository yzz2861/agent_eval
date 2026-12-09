from warcio.archiveiterator import ArchiveIterator
from warcio.exceptions import ArchiveLoadFailed

from warcio.warcwriter import WARCWriter
from warcio.streamreaders import StreamingGzipReader
from warcio.utils import fsspec_open, BUFF_SIZE

import tempfile
import traceback
import sys


# ============================================================================
class RecompressingArchiveIterator(ArchiveIterator):
    def _raise_invalid_gzip_err(self):
        return


# ============================================================================
class Recompressor(object):
    def __init__(self, filename, output, verbose=False):
        self.filename = filename
        self.output = output
        self.verbose = verbose
        self._last_compression_error = False
        self._last_truncated = False

    def recompress(self):
        from warcio.cli import main
        try:
            with fsspec_open(self.filename, 'rb') as stream:
                count = self.recompress_stream(stream, self.output)
                if self._last_truncated:
                    msg = 'Truncated source record ignored; verified records retained!'
                elif self._last_compression_error:
                    msg = 'Compression Errors Found and Fixed!'
                else:
                    msg = 'No Errors Found!'
                if self.verbose:
                    print('Records successfully read and compressed:')
                    main(['index', self.output])
                    print('')

                print('{0} records read and recompressed to file: {1}'.format(count, self.output))
                print(msg)

        except:
            if self.verbose:
                print('Exception Details:')
                traceback.print_exc()
                print('')

            print('Recompress Failed: {0} could not be read as a WARC or ARC'.format(self.filename))
            sys.exit(1)

    def recompress_stream(self, stream, output):
        self._last_compression_error = False
        self._last_truncated = False

        if not isinstance(stream, StreamingGzipReader):
            stream = StreamingGzipReader(stream)

        count, self._last_compression_error, self._last_truncated = (
            self._recompress_stream(stream, output))
        return count

    def _recompress_stream(self, stream, output):
        published = 0
        with fsspec_open(output, 'wb') as out:
            records = None
            pending = None
            truncated = False

            try:
                records = RecompressingArchiveIterator(stream,
                                                       no_record_parse=False,
                                                       arc2warc=True,
                                                       verify_http=False)
                reader = records.reader
                for record in records:
                    member = tempfile.SpooledTemporaryFile(max_size=BUFF_SIZE)
                    try:
                        WARCWriter(filebuf=member, gzip=True).write_record(record)
                        remaining = getattr(record.raw_stream, 'limit', None)
                        if remaining is not None and remaining != 0:
                            raise EOFError('truncated WARC record')
                        records.read_to_end()

                        decompressor = getattr(reader, 'decompressor', None)
                        if decompressor is None or decompressor.eof:
                            if pending is not None:
                                self._copy_pending(pending, out)
                                published += 1
                            self._copy_pending(member, out)
                            published += 1
                            out.flush()
                            pending = None
                        else:
                            if pending is not None:
                                self._copy_pending(pending, out)
                                published += 1
                                out.flush()
                            pending = member
                    except Exception:
                        member.close()
                        raise

                decompressor = getattr(reader, 'decompressor', None)
                if decompressor is not None:
                    stream.finish()
                if pending is not None:
                    self._copy_pending(pending, out)
                    out.flush()
            except (EOFError, ArchiveLoadFailed):
                if published == 0:
                    if pending is not None:
                        pending.close()
                    raise
                truncated = True
                if pending is not None:
                    pending.close()
                    pending = None
            finally:
                if records is not None:
                    records.close()

            out.flush()

        gzip_members_seen = getattr(stream, 'gzip_members_seen', 0)
        compression_error = gzip_members_seen not in (0, published)
        return published, compression_error, truncated

    def _copy_pending(self, pending, out):
        pending.seek(0)
        while True:
            chunk = pending.read(BUFF_SIZE)
            if not chunk:
                break
            out.write(chunk)
        pending.close()

    def load_and_write(self, stream, output):
        return self.recompress_stream(stream, output)
