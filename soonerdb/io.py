from struct import pack, unpack


TOMBSTONE_KEY_FLAG = 0x80000000
TOMBSTONE = object()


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
        (key_len, ) = unpack('I', key_len_bytes)
        key_bytes = buffer_read(key_len)
        (value_len, ) = unpack('I', buffer_read(4))
        value_bytes = buffer_read(value_len)
        yield key_bytes.decode('utf-8'), value_bytes.decode('utf-8')


def write_tombstone(buffer_write, key):
    key_bytes = key.encode('utf-8')
    buffer_write(pack("I", len(key_bytes) | TOMBSTONE_KEY_FLAG))
    buffer_write(key_bytes)


def read_records(buffer_read):
    while True:
        key_len_bytes = buffer_read(4)
        if not key_len_bytes:
            break
        (key_length, ) = unpack('I', key_len_bytes)
        is_tombstone = bool(key_length & TOMBSTONE_KEY_FLAG)
        key_length &= ~TOMBSTONE_KEY_FLAG
        key_bytes = buffer_read(key_length)
        key = key_bytes.decode('utf-8')

        if is_tombstone:
            yield key, TOMBSTONE
            continue

        (value_len, ) = unpack('I', buffer_read(4))
        value_bytes = buffer_read(value_len)
        yield key, value_bytes.decode('utf-8')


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
