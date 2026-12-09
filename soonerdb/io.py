from struct import pack, unpack


class TruncatedRecordError(ValueError):
    """Raised when a record ends before all of its declared bytes are present."""


def write_pair(buffer_write, key, value):
    key_bytes = key.encode('utf-8')
    value_bytes = value.encode('utf-8')
    buffer_write(pack("I", len(key_bytes)))
    buffer_write(key_bytes)
    buffer_write(pack("I", len(value_bytes)))
    buffer_write(value_bytes)


def read_pairs(buffer_read):
    while True:
        key_len_bytes = buffer_read(4)
        if not key_len_bytes:
            break
        if len(key_len_bytes) != 4:
            raise TruncatedRecordError("truncated record length")
        (key_len, ) = unpack('I', key_len_bytes)
        key_bytes = buffer_read(key_len)
        if len(key_bytes) != key_len:
            raise TruncatedRecordError("truncated key")
        value_len_bytes = buffer_read(4)
        if len(value_len_bytes) != 4:
            raise TruncatedRecordError("truncated value length")
        (value_len, ) = unpack('I', value_len_bytes)
        value_bytes = buffer_read(value_len)
        if len(value_bytes) != value_len:
            raise TruncatedRecordError("truncated value")
        yield key_bytes.decode('utf-8'), value_bytes.decode('utf-8')


def read_pair(buffer_read):
    """Read exactly one key/value pair from ``buffer_read``."""
    key_len_bytes = buffer_read(4)
    if len(key_len_bytes) != 4:
        raise TruncatedRecordError("truncated record length")
    (key_len, ) = unpack('I', key_len_bytes)
    key_bytes = buffer_read(key_len)
    if len(key_bytes) != key_len:
        raise TruncatedRecordError("truncated key")
    value_len_bytes = buffer_read(4)
    if len(value_len_bytes) != 4:
        raise TruncatedRecordError("truncated value length")
    (value_len, ) = unpack('I', value_len_bytes)
    value_bytes = buffer_read(value_len)
    if len(value_bytes) != value_len:
        raise TruncatedRecordError("truncated value")
    return key_bytes.decode('utf-8'), value_bytes.decode('utf-8')


def write_index(buffer_write, key, position):
    key_bytes = key.encode('utf-8')
    buffer_write(pack("I", len(key_bytes)))
    buffer_write(key_bytes)
    buffer_write(pack("I", position))


def read_index(buffer_read):
    while True:
        key_len_bytes = buffer_read(4)
        if not key_len_bytes:
            break
        if len(key_len_bytes) != 4:
            raise TruncatedRecordError("truncated index key length")
        (key_len, ) = unpack('I', key_len_bytes)
        key_bytes = buffer_read(key_len)
        if len(key_bytes) != key_len:
            raise TruncatedRecordError("truncated index key")
        position_bytes = buffer_read(4)
        if len(position_bytes) != 4:
            raise TruncatedRecordError("truncated index position")
        (position, ) = unpack('I', position_bytes)
        yield key_bytes.decode('utf-8'), position
