from struct import pack, unpack


class TruncatedRecordError(ValueError):
    def __init__(self, record_position, missing_position, expected_size, actual_size):
        self.record_position = record_position
        self.missing_position = missing_position
        self.expected_size = expected_size
        self.actual_size = actual_size
        super().__init__(
            f"Truncated record at byte {record_position}; expected "
            f"{expected_size} bytes but got {actual_size}."
        )


def _read_exact(buffer_read, size, position, record_position):
    data = buffer_read(size)
    if len(data) < size:
        raise TruncatedRecordError(
            record_position=record_position,
            missing_position=position + len(data),
            expected_size=size,
            actual_size=len(data),
        )
    return data


def write_pair(buffer_write, key, value):
    key_bytes = key.encode('utf-8')
    value_bytes = value.encode('utf-8')
    buffer_write(pack("I", len(key_bytes)))
    buffer_write(key_bytes)
    buffer_write(pack("I", len(value_bytes)))
    buffer_write(value_bytes)


def read_pairs(buffer_read):
    position = 0
    while True:
        record_position = position
        key_len_bytes = buffer_read(4)
        if not key_len_bytes:
            break
        if len(key_len_bytes) < 4:
            raise TruncatedRecordError(
                record_position=record_position,
                missing_position=position + len(key_len_bytes),
                expected_size=4,
                actual_size=len(key_len_bytes),
            )
        (key_len, ) = unpack('I', key_len_bytes)
        position += 4
        key_bytes = _read_exact(buffer_read, key_len, position, record_position)
        position += key_len
        value_len_bytes = _read_exact(buffer_read, 4, position, record_position)
        (value_len, ) = unpack('I', value_len_bytes)
        position += 4
        value_bytes = _read_exact(buffer_read, value_len, position, record_position)
        position += value_len
        yield key_bytes.decode('utf-8'), value_bytes.decode('utf-8')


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
        (key_len, ) = unpack('I', key_len_bytes)
        key_bytes = buffer_read(key_len)
        (position, ) = unpack('I', buffer_read(4))
        yield key_bytes.decode('utf-8'), position
