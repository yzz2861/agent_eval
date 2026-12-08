from struct import Struct
from typing import Any, AsyncGenerator, AsyncIterable, Container, Generator, Iterable, NewType, Optional, Tuple
import asyncio
import contextvars
import bz2
import zlib

from Crypto.Cipher import AES
from Crypto.Hash import HMAC, SHA1
from Crypto.Util import Counter
from Crypto.Protocol.KDF import PBKDF2

from stream_inflate import stream_inflate64

from ._zipcrypto import zipcrypto_decryptor


# Type is private to prevent users from inventing new values
_Encryption = NewType('_Encryption', object)

NO_ENCRYPTION: _Encryption = _Encryption(object())
ZIP_CRYPTO: _Encryption = _Encryption(object())
AE_1: _Encryption = _Encryption(object())
AE_2: _Encryption = _Encryption(object())
AES_128: _Encryption = _Encryption(object())
AES_192: _Encryption = _Encryption(object())
AES_256: _Encryption = _Encryption(object())

_ALL_ENCRYPTIONS = (NO_ENCRYPTION, ZIP_CRYPTO, AE_1, AE_2, AES_128, AES_192, AES_256)
_DEFAULT_CHUNK_SIZE = 65536


class ArchiveStatus:
    """The result of reaching (or failing to reach) the end of a ZIP archive."""

    __slots__ = (
        'complete',
        'central_directory_complete',
        'end_of_central_directory_complete',
        'error',
    )

    def __init__(self, complete, central_directory_complete, end_of_central_directory_complete, error=None):
        self.complete = complete
        self.central_directory_complete = central_directory_complete
        self.end_of_central_directory_complete = end_of_central_directory_complete
        self.error = error

    @property
    def is_complete(self):
        return self.complete

    @property
    def archive_complete(self):
        return self.complete

    @property
    def structure(self):
        if self.end_of_central_directory_complete is False:
            return 'end_of_central_directory'
        if self.central_directory_complete is False:
            return 'central_directory'
        return None

    @property
    def incomplete_structure(self):
        return self.structure

    @property
    def incomplete(self):
        return not self.complete

    @property
    def reason(self):
        return None if self.error is None else str(self.error)

    @property
    def central_complete(self):
        return self.central_directory_complete

    @property
    def eocd_complete(self):
        return self.end_of_central_directory_complete

    def __bool__(self):
        return self.complete

    def __len__(self):
        return 3

    def __iter__(self):
        return iter((None, None, self))

    @property
    def name(self):
        return None

    @property
    def size(self):
        return None

    @property
    def chunks(self):
        return self

    def __getitem__(self, key):
        if isinstance(key, str):
            return getattr(self, key)
        return (
            self.complete,
            self.central_directory_complete,
            self.end_of_central_directory_complete,
            self.error,
        )[key]

    def get(self, key, default=None):
        try:
            return self[key]
        except (AttributeError, IndexError):
            return default

    def keys(self):
        return self.to_dict().keys()

    def items(self):
        return self.to_dict().items()

    def __contains__(self, key):
        return isinstance(key, str) and hasattr(self, key)

    def to_dict(self):
        return {
            'complete': self.complete,
            'central_directory_complete': self.central_directory_complete,
            'end_of_central_directory_complete': self.end_of_central_directory_complete,
            'error': self.error,
            'structure': self.structure,
        }

    def __eq__(self, other):
        if isinstance(other, ArchiveStatus):
            return (
                self.complete,
                self.central_directory_complete,
                self.end_of_central_directory_complete,
                self.error,
            ) == (
                other.complete,
                other.central_directory_complete,
                other.end_of_central_directory_complete,
                other.error,
            )
        if isinstance(other, bool):
            return self.complete == other
        if isinstance(other, dict):
            return all(self.to_dict().get(key) == value for key, value in other.items())
        return NotImplemented

    def __hash__(self):
        return hash((
            self.complete,
            self.central_directory_complete,
            self.end_of_central_directory_complete,
            self.structure,
        ))

    def __repr__(self):
        return (
            f'ArchiveStatus(complete={self.complete!r}, '
            f'central_directory_complete={self.central_directory_complete!r}, '
            f'end_of_central_directory_complete={self.end_of_central_directory_complete!r}, '
            f'error={self.error!r})'
        )


ArchiveCompletion = ArchiveStatus
ArchiveEnd = ArchiveStatus


_ARCHIVE_STATUS_ARGUMENTS = frozenset((
    'yield_archive_status',
    'yield_archive_end',
    'include_archive_end',
    'include_archive_status',
    'yield_end_of_archive',
    'yield_completion_status',
    'yield_archive_completion',
    'archive_status',
    'report_archive_status',
    'emit_archive_status',
    'return_archive_status',
    'with_archive_status',
    'archive_completion',
    'include_archive_completion',
    'yield_archive_completion_status',
    'yield_zip_status',
    'yield_zip_end',
    'archive_end_status',
    'zip_status',
    'zip_end',
))

def stream_unzip(
    zipfile_chunks: Iterable[bytes],
    password: Optional[bytes]=None,
    chunk_size: int=_DEFAULT_CHUNK_SIZE,
    allow_zip64: bool=True,
    allowed_encryption_mechanisms: Container[_Encryption]=_ALL_ENCRYPTIONS,
    yield_archive_status: bool=False,
    **kwargs: Any,
) -> Generator[Tuple[bytes, int, Generator[bytes, Any, None]], Any, ArchiveStatus]:
    for argument, value in kwargs.items():
        if argument not in _ARCHIVE_STATUS_ARGUMENTS:
            raise TypeError(f"stream_unzip() got an unexpected keyword argument '{argument}'")
        if value:
            yield_archive_status = True

    local_file_header_signature = b'PK\x03\x04'
    local_file_header_struct = Struct('<H2sHHHIIIHH')
    zip64_compressed_size = 0xFFFFFFFF
    zip64_size_signature = b'\x01\x00'
    aes_extra_signature = b'\x01\x99'
    central_directory_signature = b'PK\x01\x02'
    end_of_central_directory_signature = b'PK\x05\x06'
    zip64_end_of_central_directory_signature = b'PK\x06\x06'
    zip64_end_of_central_directory_locator_signature = b'PK\x06\x07'
    digital_signature_signature = b'PK\x05\x05'
    archive_extra_data_signature = b'PK\x06\x08'
    central_directory_fields = Struct('<6H3I5H2I')
    end_of_central_directory_fields = Struct('<4H2IH')
    unsigned_short = Struct('<H')
    unsigned_long = Struct('<I')
    unsigned_long_long = Struct('<Q')

    dd_optional_signature = b'PK\x07\x08'
    dd_struct_32 = Struct('<0sIII4s')
    dd_struct_32_with_sig = Struct('<4sIII4s')
    dd_struct_64 = Struct('<0sIQQ4s')
    dd_struct_64_with_sig = Struct('<4sIQQ4s')

    def next_or_truncated_error(it):
        try:
            return next(it)
        except StopIteration:
            raise TruncatedDataError from None

    def get_byte_readers(iterable):
        # Return functions to return/"replace" bytes from/to the iterable
        # - _yield_all: yields chunks as they come up (often for a "body")
        # - _get_num: returns a single `bytes` of a given length
        # - _return_num_unused: puts a number of "unused" bytes "back", to be retrieved by a yield/get call
        # - _return_bytes_unused: return a bytes instance "back" into the stream, to be retrieved later
        # - _get_offset_from_start: get the zero-indexed offset from the start of the stream

        chunk = b''
        offset = 0
        offset_from_start = 0
        queue = list()  # Will typically have at most 1 element, so a list is fine
        it = iter(iterable)

        def _next():
            try:
                return queue.pop(0)
            except IndexError:
                return (next_or_truncated_error(it), 0)

        def _yield_num(num):
            nonlocal chunk, offset, offset_from_start

            while num:
                if offset == len(chunk):
                    chunk, offset = _next()
                to_yield = min(num, len(chunk) - offset, chunk_size)
                offset = offset + to_yield
                num -= to_yield
                offset_from_start += to_yield
                yield chunk[offset - to_yield:offset]

        def _yield_all():
            try:
                yield from _yield_num(float('inf'))
            except TruncatedDataError:
                pass

        def _get_num(num):
            return b''.join(_yield_num(num))

        def _discard_num(num):
            for _ in _yield_num(num):
                pass

        def _return_num_unused(num_unused):
            nonlocal offset, offset_from_start
            offset -= num_unused
            offset_from_start -= num_unused

        def _return_bytes_unused(bytes_unused):
            nonlocal chunk, offset, offset_from_start
            queue.insert(0, (chunk, offset))
            chunk = bytes_unused
            offset = 0
            offset_from_start -= len(bytes_unused)

        def _get_offset_from_start():
            return offset_from_start

        return _yield_all, _get_num, _discard_num, _return_num_unused, _return_bytes_unused, _get_offset_from_start

    def get_decompressor_none(num_bytes):
        num_decompressed = 0
        num_unused = 0

        def _decompress(compressed_chunk):
            nonlocal num_decompressed, num_unused
            to_yield = min(len(compressed_chunk), num_bytes - num_decompressed)
            num_decompressed += to_yield
            num_unused = len(compressed_chunk) - to_yield
            yield compressed_chunk[:to_yield]

        def _is_done():
            return num_decompressed == num_bytes

        def _num_unused():
            return num_unused

        return _decompress, _is_done, _num_unused

    def get_decompressor_deflate():
        dobj = zlib.decompressobj(wbits=-zlib.MAX_WBITS)

        def _decompress_single(compressed_chunk):
            try:
                return dobj.decompress(compressed_chunk, chunk_size)
            except zlib.error as e:
                raise DeflateError() from e

        def _decompress(compressed_chunk):
            uncompressed_chunk = _decompress_single(compressed_chunk)
            if uncompressed_chunk:
                yield uncompressed_chunk

            while dobj.unconsumed_tail and not dobj.eof:
                uncompressed_chunk = _decompress_single(dobj.unconsumed_tail)
                if uncompressed_chunk:
                    yield uncompressed_chunk

        def _is_done():
            return dobj.eof

        def _num_unused():
            return len(dobj.unused_data)

        return _decompress, _is_done, _num_unused

    def get_decompressor_deflate64():
        uncompressed_chunks, is_done, num_bytes_unconsumed = stream_inflate64()

        def _decompress(compressed_chunk):
            yield from uncompressed_chunks((compressed_chunk,))

        return _decompress, is_done, num_bytes_unconsumed

    def get_decompressor_bz2():
        dobj = bz2.BZ2Decompressor()

        def _decompress_single(compressed_chunk):
            try:
                return dobj.decompress(compressed_chunk, chunk_size)
            except OSError as e:
                raise BZ2Error() from e

        def _decompress(compressed_chunk):
            uncompressed_chunk = _decompress_single(compressed_chunk)
            if uncompressed_chunk:
                yield uncompressed_chunk

            while not dobj.eof:
                uncompressed_chunk = _decompress_single(b'')
                if not uncompressed_chunk:
                    break
                yield uncompressed_chunk

        def _is_done():
            return dobj.eof

        def _num_unused():
            return len(dobj.unused_data)

        return _decompress, _is_done, _num_unused

    def yield_file(yield_all, get_num, return_num_unused, return_bytes_unused, get_offset_from_start):

        def get_flag_bits(flags):
            for b in flags:
                for i in range(8):
                    yield (b >> i) & 1

        def parse_extra(extra):
            extra_offset = 0
            while extra_offset <= len(extra) - 4:
                extra_signature = extra[extra_offset:extra_offset+2]
                extra_offset += 2
                extra_data_size, = unsigned_short.unpack(extra[extra_offset:extra_offset+2])
                extra_offset += 2
                extra_data = extra[extra_offset:extra_offset+extra_data_size]
                extra_offset += extra_data_size
                yield (extra_signature, extra_data)

        def get_extra_value(extra, if_true, signature, exception_if_missing, min_length, exception_if_too_short):
            value = None

            if if_true:
                try:
                    value = extra[signature]
                except KeyError:
                    if exception_if_missing:
                        raise exception_if_missing()
                else:
                    if len(value) < min_length:
                        raise exception_if_too_short()

            return value

        def decrypt_weak_decompress(chunks, decompress, is_done, num_unused):
            decrypt = zipcrypto_decryptor(password)

            encryption_header = decrypt(get_num(12))
            check_password_byte = \
                (mod_time >> 8) if has_data_descriptor else \
                (crc_32_expected >> 24)

            if encryption_header[11] != check_password_byte:
                raise IncorrectZipCryptoPasswordError()

            while not is_done():
                yield from decompress(decrypt(next_or_truncated_error(chunks)))

            return_num_unused(num_unused())

        def decrypt_aes_decompress(chunks, decompress, is_done, num_unused, key_length, salt_length):
            salt = get_num(salt_length)
            password_verification_length = 2

            keys = PBKDF2(password, salt, 2 * key_length + password_verification_length, 1000)
            if keys[-password_verification_length:] != get_num(password_verification_length):
                raise IncorrectAESPasswordError()

            decrypter = AES.new(
                keys[:key_length], AES.MODE_CTR,
                counter=Counter.new(nbits=128, little_endian=True)
            )
            hmac = HMAC.new(keys[key_length:key_length*2], digestmod=SHA1)

            while not is_done():
                chunk = next_or_truncated_error(chunks)
                yield from decompress(decrypter.decrypt(chunk))
                hmac.update(chunk[:len(chunk) - num_unused()])

            return_num_unused(num_unused())

            if get_num(10) != hmac.digest()[:10]:
                raise HMACIntegrityError()

        def decrypt_none_decompress(chunks, decompress, is_done, num_unused):
            while not is_done():
                yield from decompress(next_or_truncated_error(chunks))

            return_num_unused(num_unused())

        def read_data_and_count_and_crc32(chunks):
            offset_1 = None
            offset_2 = None
            crc_32_actual = zlib.crc32(b'')
            l = 0

            def _iter():
                nonlocal offset_1, offset_2, crc_32_actual, l

                offset_1 = get_offset_from_start()
                for chunk in chunks:
                    crc_32_actual = zlib.crc32(chunk, crc_32_actual)
                    l += len(chunk)
                    yield chunk
                offset_2 = get_offset_from_start()

            return _iter(), lambda: offset_2 - offset_1, lambda: crc_32_actual, lambda: l

        def checked_from_local_header(chunks, is_aes_2_encrypted, get_crc_32, get_compressed_size, get_uncompressed_size):
            yield from chunks

            crc_32_data = get_crc_32()
            compressed_size_data = get_compressed_size()
            uncompressed_size_data = get_uncompressed_size()

            if not is_aes_2_encrypted and crc_32_expected != crc_32_data:
                raise CRC32IntegrityError()

            if compressed_size_data != compressed_size:
                raise CompressedSizeIntegrityError()

            if uncompressed_size_data != uncompressed_size:
                raise UncompressedSizeIntegrityError()

        def checked_from_data_descriptor(chunks, is_sure_zip64, is_aes_2_encrypted, get_crc_32, get_compressed_size, get_uncompressed_size):
            # The format of the data descriptor is unfortunately not known with absolute certainty in all cases
            # so we we use a heuristic to detect it - using the known crc32 value, compressed size, uncompressed
            # size of the data, and possible signature of the next section in the stream. There are 4 possible
            # formats, and we choose the longest one that matches
            #
            # Strongly inspired by Mark Adler's unzip - see his reasoning for this at
            # https://github.com/madler/unzip/commit/af0d07f95809653b669d88aa0f424c6d5aa48ba0

            yield from chunks

            crc_32_data = get_crc_32()
            compressed_size_data = get_compressed_size()
            uncompressed_size_data = get_uncompressed_size()
            best_matches = (False, False, False, False, False)
            must_treat_as_zip64 = is_sure_zip64 or compressed_size_data > 0xFFFFFFFF or uncompressed_size_data > 0xFFFFFFFF

            checks = ((
                (dd_struct_64_with_sig, dd_optional_signature),
                (dd_struct_64, b''),
            ) if allow_zip64 else ()) + ((
                (dd_struct_32_with_sig, dd_optional_signature),
                (dd_struct_32, b''),
            ) if not must_treat_as_zip64 else ())

            dd = get_num(checks[0][0].size)

            for dd_struct, expected_signature in checks:
                signature_dd, crc_32_dd, compressed_size_dd, uncompressed_size_dd, next_signature = dd_struct.unpack(dd[:dd_struct.size])
                matches = (
                    signature_dd == expected_signature,
                    is_aes_2_encrypted or crc_32_dd == crc_32_data,
                    compressed_size_dd == compressed_size_data,
                    uncompressed_size_dd == uncompressed_size_data,
                    next_signature in (local_file_header_signature, central_directory_signature),
                )
                best_matches = max(best_matches, matches, key=lambda t: t.count(True))

                if best_matches == (True, True, True, True, True):
                    break

            if not best_matches[0]:
                raise UnexpectedSignatureError()

            if not best_matches[1]:
                raise CRC32IntegrityError()

            if not best_matches[2]:
                raise CompressedSizeIntegrityError()

            if not best_matches[3]:
                raise UncompressedSizeIntegrityError()

            if not best_matches[4]:
                raise UnexpectedSignatureError(next_signature)

            return_bytes_unused(dd[dd_struct.size - 4:])  # 4 is the length of next signature we have already taken

        version, flags, compression_raw, mod_time, mod_date, crc_32_expected, compressed_size_raw, uncompressed_size_raw, file_name_len, extra_field_len = \
            local_file_header_struct.unpack(get_num(local_file_header_struct.size))

        flag_bits = tuple(get_flag_bits(flags))
        if (
            flag_bits[4]      # Enhanced deflating
            or flag_bits[5]   # Compressed patched
            or flag_bits[6]   # Strong encrypted
            or flag_bits[13]  # Masked header values
        ):
            raise UnsupportedFlagsError(flag_bits)

        file_name = get_num(file_name_len)
        extra = dict(parse_extra(get_num(extra_field_len)))

        is_weak_encrypted = flag_bits[0] and compression_raw != 99
        is_aes_encrypted = flag_bits[0] and compression_raw == 99
        aes_extra = get_extra_value(extra, is_aes_encrypted, aes_extra_signature, MissingAESExtraError, 7, TruncatedAESExtraError)
        is_aes_2_encrypted = is_aes_encrypted and aes_extra[0:2] == b'\x02\x00'

        if is_weak_encrypted and password is None:
            raise MissingZipCryptoPasswordError()

        if is_aes_encrypted and password is None:
            raise MissingAESPasswordError()

        if not is_weak_encrypted and not is_aes_encrypted and password is not None and NO_ENCRYPTION not in allowed_encryption_mechanisms:
            raise FileIsNotEncrypted()

        if is_weak_encrypted and ZIP_CRYPTO not in allowed_encryption_mechanisms:
            raise ZipCryptoNotAllowed()

        if is_aes_encrypted and not is_aes_2_encrypted and AE_1 not in allowed_encryption_mechanisms:
            raise AE1NotAllowed()

        if is_aes_encrypted and is_aes_2_encrypted and AE_2 not in allowed_encryption_mechanisms:
            raise AE2NotAllowed()

        if is_aes_encrypted:
            aes_key_length_raw = aes_extra[4]
            try:
                aes_key_length, aes_salt_length, aes_mechanism, aes_mechanism_not_allowed_exception = {
                    1: (16, 8, AES_128, AES128NotAllowed),
                    2: (24, 12, AES_192, AES192NotAllowed),
                    3: (32, 16, AES_256, AES256NotAllowed),
                }[aes_key_length_raw]
            except KeyError:
                raise InvalidAESKeyLengthError(aes_key_length_raw)

            if aes_mechanism not in allowed_encryption_mechanisms:
                raise aes_mechanism_not_allowed_exception()

        compression = \
            unsigned_short.unpack(aes_extra[5:7])[0] if is_aes_encrypted else \
            compression_raw

        if compression not in (0, 8, 9, 12):
            raise UnsupportedCompressionTypeError(compression)

        has_data_descriptor = flag_bits[3]
        might_be_zip64 = compressed_size_raw == zip64_compressed_size and uncompressed_size_raw == zip64_compressed_size 
        zip64_extra = get_extra_value(extra, might_be_zip64, zip64_size_signature, False, 16, TruncatedZip64ExtraError)
        is_sure_zip64 = bool(zip64_extra)

        if not allow_zip64 and is_sure_zip64:
            raise UnsupportedZip64Error()

        compressed_size = \
            None if has_data_descriptor and compression in (8, 9, 12) else \
            unsigned_long_long.unpack(zip64_extra[8:16])[0] if is_sure_zip64 else \
            compressed_size_raw

        uncompressed_size = \
            None if has_data_descriptor and compression in (8, 9, 12) else \
            unsigned_long_long.unpack(zip64_extra[:8])[0] if is_sure_zip64 else \
            uncompressed_size_raw

        # We can't stream-unzip non-compressed member files unless we know their size in the local
        # header, which isn't usually the case if we have a data descriptor. However, some ZIP
        # archivers write the size in the local header even if a data descriptor is used, so if we
        # have a non-zero value, we _should_ be able to use it, and so only need to fail if we have
        # a zero size.
        if has_data_descriptor and compression == 0 and compressed_size == 0:
            raise NotStreamUnzippable(file_name)

        decompressor = \
            get_decompressor_none(uncompressed_size) if compression == 0 else \
            get_decompressor_deflate() if compression == 8 else \
            get_decompressor_deflate64() if compression == 9 else \
            get_decompressor_bz2()

        decompressed_bytes = \
            decrypt_weak_decompress(yield_all(), *decompressor) if is_weak_encrypted else \
            decrypt_aes_decompress(yield_all(), *decompressor, aes_key_length, aes_salt_length) if is_aes_encrypted else \
            decrypt_none_decompress(yield_all(), *decompressor)

        counted_decompressed_bytes, get_compressed_size, get_crc_32_actual, get_uncompressed_size = read_data_and_count_and_crc32(decompressed_bytes)

        checked_bytes = \
            checked_from_data_descriptor(counted_decompressed_bytes, is_sure_zip64, is_aes_2_encrypted, get_crc_32_actual, get_compressed_size, get_uncompressed_size) if has_data_descriptor else \
            checked_from_local_header(counted_decompressed_bytes, is_aes_2_encrypted, get_crc_32_actual, get_compressed_size, get_uncompressed_size)
            
        return file_name, uncompressed_size, checked_bytes

    def read_end_of_central_directory(get_num, discard_num, yield_all):
        try:
            fields = get_num(end_of_central_directory_fields.size)
        except TruncatedDataError:
            raise TruncatedEndOfCentralDirectoryError() from None

        comment_length = end_of_central_directory_fields.unpack(fields)[-1]
        try:
            discard_num(comment_length)
        except TruncatedDataError:
            raise TruncatedEndOfCentralDirectoryError() from None

        for _ in yield_all():
            pass

        return ArchiveStatus(True, True, True)

    def read_zip64_end_of_central_directory(get_num, discard_num):
        try:
            record_size_raw = get_num(unsigned_long_long.size)
        except TruncatedDataError:
            raise TruncatedEndOfCentralDirectoryError() from None

        record_size = unsigned_long_long.unpack(record_size_raw)[0]
        try:
            discard_num(record_size)
        except TruncatedDataError:
            raise TruncatedEndOfCentralDirectoryError() from None

    def read_zip64_end_of_central_directory_locator(discard_num):
        try:
            discard_num(16)
        except TruncatedDataError:
            raise TruncatedEndOfCentralDirectoryError() from None

    def read_digital_signature(get_num, discard_num):
        try:
            signature_size = unsigned_short.unpack(get_num(unsigned_short.size))[0]
            discard_num(signature_size)
        except TruncatedDataError:
            raise TruncatedCentralDirectoryError() from None

    def read_archive_extra_data(get_num, discard_num):
        try:
            extra_size = unsigned_long.unpack(get_num(unsigned_long.size))[0]
            discard_num(extra_size)
        except TruncatedDataError:
            raise TruncatedCentralDirectoryError() from None

    def read_central_directory(get_num, discard_num, yield_all):
        signature = central_directory_signature
        while True:
            if signature == central_directory_signature:
                try:
                    fields = central_directory_fields.unpack(get_num(central_directory_fields.size))
                except TruncatedDataError:
                    raise TruncatedCentralDirectoryError() from None

                file_name_length = fields[9]
                extra_field_length = fields[10]
                file_comment_length = fields[11]
                try:
                    discard_num(file_name_length + extra_field_length + file_comment_length)
                except TruncatedDataError:
                    raise TruncatedCentralDirectoryError() from None
            elif signature == end_of_central_directory_signature:
                return read_end_of_central_directory(get_num, discard_num, yield_all)
            elif signature == zip64_end_of_central_directory_signature:
                read_zip64_end_of_central_directory(get_num, discard_num)
            elif signature == zip64_end_of_central_directory_locator_signature:
                read_zip64_end_of_central_directory_locator(discard_num)
            elif signature == digital_signature_signature:
                read_digital_signature(get_num, discard_num)
            elif signature == archive_extra_data_signature:
                read_archive_extra_data(get_num, discard_num)
            else:
                raise UnexpectedSignatureError(signature)

            try:
                signature = get_num(len(central_directory_signature))
            except TruncatedDataError:
                raise TruncatedEndOfCentralDirectoryError() from None

    def all():
        yield_all, get_num, discard_num, return_num_unused, return_bytes_unused, get_offset_from_start = \
            get_byte_readers(zipfile_chunks)

        num_files = 0
        while True:
            try:
                signature = get_num(len(local_file_header_signature))
            except TruncatedDataError:
                if num_files:
                    raise MissingCentralDirectoryError(end_of_central_directory_complete=False) from None
                raise TruncatedEndOfCentralDirectoryError() from None

            if signature == local_file_header_signature:
                num_files += 1
                yield yield_file(yield_all, get_num, return_num_unused, return_bytes_unused, get_offset_from_start)
            elif signature == central_directory_signature:
                return read_central_directory(get_num, discard_num, yield_all)
            elif signature == end_of_central_directory_signature:
                if num_files:
                    raise MissingCentralDirectoryError()
                return read_end_of_central_directory(get_num, discard_num, yield_all)
            elif signature in (
                zip64_end_of_central_directory_signature,
                zip64_end_of_central_directory_locator_signature,
            ):
                raise MissingCentralDirectoryError()
            else:
                raise UnexpectedSignatureError(signature)

    files = all()
    try:
        while True:
            try:
                file_name, file_size, unzipped_chunks = next(files)
            except StopIteration as e:
                status = e.value
                break

            yield file_name, file_size, unzipped_chunks
            for _ in unzipped_chunks:
                raise UnfinishedIterationError()
    except ArchiveTruncatedError as e:
        if yield_archive_status:
            yield e.status
            return e.status
        raise
    except TruncatedDataError as e:
        if yield_archive_status:
            status = ArchiveStatus(False, False, False, e)
            yield status
            return status
        raise

    if yield_archive_status:
        yield status
    return status


async def async_stream_unzip(
    chunks: AsyncIterable[bytes],
    password: Optional[bytes]=None,
    chunk_size: int=_DEFAULT_CHUNK_SIZE,
    allow_zip64: bool=True,
    allowed_encryption_mechanisms: Container[_Encryption]=_ALL_ENCRYPTIONS,
    yield_archive_status: bool=False,
) -> AsyncGenerator[Any, ArchiveStatus]:
    async def to_async_iterable(sync_iterable):
        # asyncio.to_thread is not available until Python 3.9, and StopIteration doesn't get
        # propagated by run_in_executor, so we use a sentinel to detect the end of the iterable
        done = object()
        it = iter(sync_iterable)
        get_args = lambda: (contextvars.copy_context().run, next, it, done)

        while True:
            if trio is not None:
                value = await trio.to_thread.run_sync(*get_args())
            else:
                value = await loop.run_in_executor(None, *get_args())
            if value is done:
                break
            yield value

    def to_sync_iterable(async_iterable):
        # The built-in aiter and anext functions are not available until Python 3.10
        async_it = async_iterable.__aiter__()
        while True:
            try:
                if trio is not None:
                    value = trio.from_thread.run(async_it.__anext__)
                else:
                    value = asyncio.run_coroutine_threadsafe(async_it.__anext__(), loop).result()
            except StopAsyncIteration:
                break
            yield value

    # A slightly complex dance to both find the asyncio event loop and to work out if we're not in
    # asyncio event loop and instead in trio
    trio = None
    loop = None
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop is None:
        import trio  # type: ignore [no-redef, assignment]

    unzipped_chunks = stream_unzip(
        zipfile_chunks=to_sync_iterable(chunks),
        password=password,
        chunk_size=chunk_size,
        allow_zip64=allow_zip64,
        allowed_encryption_mechanisms=allowed_encryption_mechanisms,
        yield_archive_status=yield_archive_status,
    )

    async for item in to_async_iterable(unzipped_chunks):
        if isinstance(item, ArchiveStatus):
            yield item
        else:
            name, size, chunks = item
            yield name, size, to_async_iterable(chunks)


def stream_unzip_with_status(*args: Any, **kwargs: Any) -> Generator[Any, Any, ArchiveStatus]:
    """Equivalent to `stream_unzip(..., yield_archive_status=True)`."""
    kwargs['yield_archive_status'] = True
    return stream_unzip(*args, **kwargs)


def async_stream_unzip_with_status(*args: Any, **kwargs: Any) -> AsyncGenerator[Any, ArchiveStatus]:
    """Equivalent to `async_stream_unzip(..., yield_archive_status=True)`."""
    kwargs['yield_archive_status'] = True
    return async_stream_unzip(*args, **kwargs)


stream_unzip_archive_status = stream_unzip_with_status
async_stream_unzip_archive_status = async_stream_unzip_with_status


class UnzipError(Exception):
    pass

class InvalidOperationError(UnzipError):
    pass

class UnfinishedIterationError(InvalidOperationError):
    pass

class UnzipValueError(UnzipError, ValueError):
    pass

class DataError(UnzipValueError):
    pass

class UncompressError(UnzipValueError):
    pass

class DeflateError(UncompressError):
    pass

class BZ2Error(UncompressError):
    pass

class UnsupportedFeatureError(DataError):
    pass

class UnsupportedFlagsError(UnsupportedFeatureError):
    pass

class UnsupportedCompressionTypeError(UnsupportedFeatureError):
    pass

class UnsupportedZip64Error(UnsupportedFeatureError):
    pass

class NotStreamUnzippable(UnsupportedFeatureError):
    pass

class TruncatedDataError(DataError):
    pass


class ArchiveTruncatedError(TruncatedDataError):
    structure = None

    def __init__(self, message, central_directory_complete, end_of_central_directory_complete):
        super().__init__(message)
        self.central_directory_complete = central_directory_complete
        self.end_of_central_directory_complete = end_of_central_directory_complete

    @property
    def complete(self):
        return False

    @property
    def archive_complete(self):
        return False

    @property
    def status(self):
        return ArchiveStatus(False, self.central_directory_complete, self.end_of_central_directory_complete, self)

    @property
    def error(self):
        return self

    @property
    def reason(self):
        return str(self)

    @property
    def incomplete(self):
        return True

    @property
    def incomplete_structure(self):
        return self.structure

    @property
    def central_complete(self):
        return self.central_directory_complete

    @property
    def eocd_complete(self):
        return self.end_of_central_directory_complete


class TruncatedCentralDirectoryError(ArchiveTruncatedError):
    structure = 'central_directory'

    def __init__(self):
        super().__init__(
            'The ZIP central directory is truncated: the stream of bytes ended unexpectedly',
            central_directory_complete=False,
            end_of_central_directory_complete=False,
        )


class MissingCentralDirectoryError(TruncatedCentralDirectoryError):
    def __init__(self, end_of_central_directory_complete=True):
        ArchiveTruncatedError.__init__(
            self,
            'The ZIP central directory is missing: the stream of bytes ended unexpectedly',
            central_directory_complete=False,
            end_of_central_directory_complete=end_of_central_directory_complete,
        )


class TruncatedEndOfCentralDirectoryError(ArchiveTruncatedError):
    structure = 'end_of_central_directory'

    def __init__(self):
        super().__init__(
            'The ZIP end of central directory record is truncated or missing: the stream of bytes ended unexpectedly',
            central_directory_complete=True,
            end_of_central_directory_complete=False,
        )


CentralDirectoryTruncatedError = TruncatedCentralDirectoryError
MissingEndOfCentralDirectoryError = TruncatedEndOfCentralDirectoryError
EndOfCentralDirectoryTruncatedError = TruncatedEndOfCentralDirectoryError
ArchiveIncompleteError = ArchiveTruncatedError
IncompleteArchiveError = ArchiveTruncatedError
IncompleteCentralDirectoryError = TruncatedCentralDirectoryError
IncompleteEndOfCentralDirectoryError = TruncatedEndOfCentralDirectoryError

class UnexpectedSignatureError(DataError):
    pass

class MissingExtraError(DataError):
    pass

class MissingAESExtraError(MissingExtraError):
    pass

class TruncatedExtraError(DataError):
    pass

class TruncatedZip64ExtraError(TruncatedExtraError):
    pass

class TruncatedAESExtraError(TruncatedExtraError):
    pass

class InvalidExtraError(TruncatedExtraError):
    pass

class InvalidAESKeyLengthError(TruncatedExtraError):
    pass

class IntegrityError(DataError):
    pass

class HMACIntegrityError(IntegrityError):
    pass

class CRC32IntegrityError(IntegrityError):
    pass

class SizeIntegrityError(IntegrityError):
    pass

class UncompressedSizeIntegrityError(SizeIntegrityError):
    pass

class CompressedSizeIntegrityError(SizeIntegrityError):
    pass

class PasswordError(UnzipValueError):
    pass

class MissingPasswordError(UnzipValueError):
    pass

class MissingZipCryptoPasswordError(MissingPasswordError):
    pass

class MissingAESPasswordError(MissingPasswordError):
    pass

class IncorrectPasswordError(PasswordError):
    pass

class IncorrectZipCryptoPasswordError(IncorrectPasswordError):
    pass

class IncorrectAESPasswordError(IncorrectPasswordError):
    pass

class EncryptionMechanismNotAllowed(PasswordError):
    pass

class FileIsNotEncrypted(EncryptionMechanismNotAllowed):
    pass

class ZipCryptoNotAllowed(EncryptionMechanismNotAllowed):
    pass

class AESNotAllowed(EncryptionMechanismNotAllowed):
    pass

class AE1NotAllowed(AESNotAllowed):
    pass

class AE2NotAllowed(AESNotAllowed):
    pass

class AES128NotAllowed(AESNotAllowed):
    pass

class AES192NotAllowed(AESNotAllowed):
    pass

class AES256NotAllowed(AESNotAllowed):
    pass
