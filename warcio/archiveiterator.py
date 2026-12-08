from warcio.bufferedreaders import DecompressingBufferedReader

from warcio.exceptions import ArchiveLoadFailed
from warcio.recordloader import ArcWarcRecordLoader

from warcio.utils import BUFF_SIZE

import sys
import six


# Per-record storage completeness states.
#
# COMPLETE:          the record content and (for gzip input) the gzip member
#                    trailer were both read successfully.
# CONTENT_COMPLETE:  all declared record content was available, but the gzip
#                    member trailer was not present at end-of-input.
# INCOMPLETE:        the declared record content itself could not be read in
#                    full.
COMPLETE = 'complete'
CONTENT_COMPLETE = 'content-complete'
INCOMPLETE = 'incomplete'

# Backwards/alternate names for the same states, useful when a caller wants to
# describe the storage-envelope condition explicitly.
RECORD_COMPLETE = COMPLETE
RECORD_CONTENT_COMPLETE = CONTENT_COMPLETE
RECORD_INCOMPLETE = INCOMPLETE
STATUS_COMPLETE = COMPLETE
STATUS_CONTENT_COMPLETE = CONTENT_COMPLETE
STATUS_INCOMPLETE = INCOMPLETE
TRAILER_MISSING = CONTENT_COMPLETE
UNFINISHED = CONTENT_COMPLETE
TRUNCATED = CONTENT_COMPLETE
BROKEN = INCOMPLETE

_STATUS_RANK = {COMPLETE: 0, CONTENT_COMPLETE: 1, INCOMPLETE: 2}


class RecordCompleteness(object):
    """ Namespace for the per-record storage completeness states."""
    COMPLETE = COMPLETE
    CONTENT_COMPLETE = CONTENT_COMPLETE
    INCOMPLETE = INCOMPLETE
    TRAILER_MISSING = CONTENT_COMPLETE


Completeness = RecordCompleteness

# ============================================================================
class UnseekableYetTellable:
    def __init__(self, fh):
        self.fh = fh
        self.offset = 0

    def tell(self):
        return self.offset

    def read(self, size=-1):
        result = self.fh.read(size)
        self.offset += len(result)
        return result

# ============================================================================
class ArchiveIterator(six.Iterator):
    """ Iterate over records in WARC and ARC files, both gzip chunk
    compressed and uncompressed

    The indexer will automatically detect format, and decompress
    if necessary.

    """

    GZIP_ERR_MSG = """
    ERROR: non-chunked gzip file detected, gzip block continues
    beyond single record.

    This file is probably not a multi-member gzip but a single gzip file.

    To allow seek, a gzipped {1} must have each record compressed into
    a single gzip member and concatenated together.

    This file is likely still valid and can be fixed by running:

    warcio recompress <path/to/file> <path/to/new_file>

"""

    INC_RECORD = """\
    WARNING: Record not followed by newline, perhaps Content-Length is invalid
    Offset: {0}
    Remainder: {1}
"""

    def __init__(self, fileobj, no_record_parse=False,
                 verify_http=False, arc2warc=False,
                 ensure_http_headers=False, block_size=BUFF_SIZE,
                 check_digests=False):

        self.fh = fileobj

        self.loader = ArcWarcRecordLoader(verify_http=verify_http,
                                          arc2warc=arc2warc)
        self.known_format = None

        self.mixed_arc_warc = arc2warc

        self.member_info = None
        self.no_record_parse = no_record_parse
        self.ensure_http_headers = ensure_http_headers

        try:
            self.offset = self.fh.tell()
        except:
            self.fh = UnseekableYetTellable(self.fh)
            self.offset = self.fh.tell()

        self.reader = DecompressingBufferedReader(self.fh,
                                                  block_size=block_size)

        self.next_line = None

        self.check_digests = check_digests
        self.err_count = 0
        self.record = None

        # Final/worst completeness observed across all yielded records.
        self.final_status = None
        self.final_completeness = None
        self.complete = None
        self.is_complete = None
        self.content_complete = None
        self.is_content_complete = None
        self.truncated = None
        self._worst_status = None
        self._in_read_to_end = False

        self.the_iter = self._iterate_records()

    def __iter__(self):
        return self.the_iter

    def __next__(self):
        return six.next(self.the_iter)

    def close(self):
        self.record = None
        if self.reader:
            self.reader.close_decompressor()
            self.reader = None

    def _iterate_records(self):
        """ iterate over each record
        """
        raise_invalid_gzip = False
        empty_record = False

        while True:
            try:
                self.record = self._next_record(self.next_line)
                if raise_invalid_gzip:
                    self._raise_invalid_gzip_err()

                # Records without a body (or whose entire body was consumed
                # while parsing headers) can be finalized before yielding.
                if getattr(self.record.raw_stream, 'limit', None) == 0:
                    self._content_finished(self.record)

                yield self.record

            except EOFError:
                empty_record = True

            self.read_to_end()

            if self.reader.decompressor:
                # if another gzip member, continue
                if self.reader.read_next_member():
                    continue

                # if empty record, then we're done
                elif empty_record:
                    break

                # otherwise, probably a gzip
                # containing multiple non-chunked records
                # raise this as an error
                else:
                    raise_invalid_gzip = True

            # non-gzip, so we're done
            elif empty_record:
                break

        self.close()

    def _raise_invalid_gzip_err(self):
        """ A gzip file with multiple ARC/WARC records, non-chunked
        has been detected. This is not valid for replay, so notify user
        """
        frmt = 'warc/arc'
        if self.known_format:
            frmt = self.known_format

        frmt_up = frmt.upper()

        msg = self.GZIP_ERR_MSG.format(frmt, frmt_up)
        raise ArchiveLoadFailed(msg)

    def _consume_blanklines(self):
        """ Consume blank lines that are between records
        - For warcs, there are usually 2
        - For arcs, may be 1 or 0
        - For block gzipped files, these are at end of each gzip envelope
          and are included in record length which is the full gzip envelope
        - For uncompressed, they are between records and so are NOT part of
          the record length

          count empty_size so that it can be subtracted from
          the record length for uncompressed

          if first line read is not blank, likely error in WARC/ARC,
          display a warning
        """
        empty_size = 0
        first_line = True

        while True:
            line = self.reader.readline()
            if len(line) == 0:
                return None, empty_size

            stripped = line.rstrip()

            if len(stripped) == 0 or first_line:
                empty_size += len(line)

                if len(stripped) != 0:
                    # if first line is not blank,
                    # likely content-length was invalid, display warning
                    err_offset = self.fh.tell() - self.reader.rem_length() - empty_size
                    sys.stderr.write(self.INC_RECORD.format(err_offset, line))
                    self.err_count += 1

                first_line = False
                continue

            return line, empty_size

    def read_to_end(self, record=None):
        """ Read remainder of the stream
        If a digester is included, update it
        with the data read
        """

        # no current record to read
        if not self.record:
            return None

        # already at end of this record, don't read until it is consumed
        if self.member_info:
            return None

        # Guard against reentrancy from the end-of-content callback.
        if self._in_read_to_end:
            return None

        self._in_read_to_end = True
        try:
            return self._read_to_end()
        finally:
            self._in_read_to_end = False

    def _read_to_end(self):
        """ Read the remainder of the current record and finalize its
        storage-completeness state.
        """

        curr_offset = self.offset

        while True:
            b = self.record.raw_stream.read(BUFF_SIZE)
            if not b:
                break

        """
        - For compressed files, blank lines are consumed
          since they are part of record length
        - For uncompressed files, blank lines are read later,
          and not included in the record length
        """
        #if self.reader.decompressor:
        self.next_line, empty_size = self._consume_blanklines()

        self.offset = self.fh.tell() - self.reader.rem_length()
        #if self.offset < 0:
        #    raise Exception('Not Gzipped Properly')

        if self.next_line:
            self.offset -= len(self.next_line)

        length = self.offset - curr_offset

        if not self.reader.decompressor:
            length -= empty_size

        self.member_info = (curr_offset, length)

        self._finalize_record_status()
        #return self.member_info
        #return next_line

    def _content_finished(self, record):
        """ Called once the declared content of a record has been consumed.

        At this point it is safe to read the remaining bytes of the storage
        member (trailing CRLF and gzip trailer) and classify the record.
        """
        if self._in_read_to_end or self.member_info:
            return
        if record is not self.record:
            return
        if getattr(record.raw_stream, 'limit', None) != 0:
            return

        self.read_to_end()

    def _finalize_record_status(self):
        """ Record the storage completeness state of the current record.

        This is deliberately done only after the record has been read to the
        end of its storage member.  It does not seek or re-read the input.
        """
        record = self.record
        if not record:
            return None

        gzip_complete = None
        if self.reader and self.reader.decompressor:
            # zlib sets eof only after the complete member, including the
            # gzip CRC/ISIZE trailer, has been consumed.  A missing trailer
            # still produces all of the payload, so content can be complete
            # while this remains False.
            gzip_complete = bool(self.reader.decompressor.eof)

        raw_stream = record.raw_stream
        limit = getattr(raw_stream, 'limit', None)
        if limit is not None:
            content_complete = limit == 0
        elif record.length is not None and record.length >= 0:
            content_complete = True
        elif gzip_complete is None:
            content_complete = True
        else:
            # No declared length: only the gzip member end can tell us that
            # the available content was read completely.
            content_complete = bool(gzip_complete)

        if not content_complete:
            status = INCOMPLETE
        elif gzip_complete is False:
            status = CONTENT_COMPLETE
        else:
            status = COMPLETE

        trailer_missing = status == CONTENT_COMPLETE

        record.completeness = status
        record.status = status
        record.record_status = status
        record.complete_status = status
        record.complete = status == COMPLETE
        record.is_complete = record.complete
        record.record_complete = record.complete
        record.storage_complete = record.complete
        record.content_complete = content_complete
        record.is_content_complete = content_complete
        record.gzip_complete = gzip_complete
        record.gzip_trailer_complete = gzip_complete
        record.has_complete_trailer = gzip_complete
        record.envelope_complete = (status == COMPLETE)
        record.trailer_missing = trailer_missing
        record.unfinalized = trailer_missing
        record.truncated = status != COMPLETE
        record.is_truncated = record.truncated
        record.incomplete = status == INCOMPLETE

        if self.member_info:
            record.record_offset = self.member_info[0]
            record.record_length = self.member_info[1]
            record.offset = self.member_info[0]

        self._observe_status(status)
        return status

    def _observe_status(self, status):
        if status is None:
            return
        if (self._worst_status is None or
                _STATUS_RANK[status] > _STATUS_RANK[self._worst_status]):
            self._worst_status = status

        self.final_status = self._worst_status
        self.final_completeness = self._worst_status
        self.complete = self._worst_status == COMPLETE
        self.is_complete = self.complete
        self.content_complete = self._worst_status != INCOMPLETE
        self.is_content_complete = self.content_complete
        self.truncated = self._worst_status != COMPLETE

    def get_record_completeness(self):
        """ Return the completeness state of the current record.

        Reading is performed sequentially, and the record is read to the
        end of its storage member if that has not happened already.
        """
        if not self.record:
            return None

        if not self.member_info:
            self.read_to_end()
        elif self.record.completeness is None:
            self._finalize_record_status()

        return self.record.completeness

    def get_record_complete(self):
        """ Return True only when the current record and its storage
        envelope (if any) are complete.
        """
        return self.get_record_completeness() == COMPLETE

    def get_record_status(self):
        return self.get_record_completeness()

    def get_final_status(self):
        return self.final_status

    def get_record_offset(self):
        if not self.member_info:
            self.read_to_end()

        return self.member_info[0]

    def get_record_length(self):
        if not self.member_info:
            self.read_to_end()

        return self.member_info[1]

    def _next_record(self, next_line):
        """ Use loader to parse the record from the reader stream
        Supporting warc and arc records
        """
        record = self.loader.parse_record_stream(self.reader,
                                                 next_line,
                                                 self.known_format,
                                                 self.no_record_parse,
                                                 self.ensure_http_headers,
                                                 self.check_digests)

        self.member_info = None

        record.record_offset = self.offset
        record.offset = self.offset
        if hasattr(record.raw_stream, 'limit'):
            record.raw_stream._on_limit_reached = (
                lambda rec=record: self._content_finished(rec))

        # Track known format for faster parsing of other records
        if not self.mixed_arc_warc:
            self.known_format = record.format

        return record


# ============================================================================
class WARCIterator(ArchiveIterator):
    def __init__(self, *args, **kwargs):
        super(WARCIterator, self).__init__(*args, **kwargs)
        self.known_format = 'warc'


# ============================================================================
class ARCIterator(ArchiveIterator):
    def __init__(self, *args, **kwargs):
        super(ARCIterator, self).__init__(*args, **kwargs)
        self.known_format = 'arc'
