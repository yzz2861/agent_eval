from struct import pack, unpack


def encode_pair(key, value):
    key_bytes = key.encode('utf-8')
    value_bytes = value.encode('utf-8')
    return (
        pack("I", len(key_bytes))
        + key_bytes
        + pack("I", len(value_bytes))
        + value_bytes
    )


def write_pair(buffer_write, key, value):
    buffer_write(encode_pair(key, value))


def _read_exact(buffer_read, size):
    chunks = []
    remaining = size
    while remaining > 0:
        chunk = buffer_read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b''.join(chunks)


def read_committed_pairs(buffer_read):
    while True:
        key_len_bytes = _read_exact(buffer_read, 4)
        if not key_len_bytes:
            break
        if len(key_len_bytes) < 4:
            break

        (key_len, ) = unpack('I', key_len_bytes)
        key_bytes = _read_exact(buffer_read, key_len)
        if len(key_bytes) < key_len:
            break

        value_len_bytes = _read_exact(buffer_read, 4)
        if len(value_len_bytes) < 4:
            break

        (value_len, ) = unpack('I', value_len_bytes)
        value_bytes = _read_exact(buffer_read, value_len)
        if len(value_bytes) < value_len:
            break

        yield key_bytes.decode('utf-8'), value_bytes.decode('utf-8')


def read_pairs(buffer_read):
    while True:
        key_len_bytes = buffer_read(4)
        if not key_len_bytes:
            break
        (key_len, ) = unpack('I', key_len_bytes)
        key_bytes = buffer_read(key_len)
        (value_len, ) = unpack('I', buffer_read(4))
        value_bytes = buffer_read(value_len)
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
