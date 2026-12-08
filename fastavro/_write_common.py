from io import BytesIO

SYNC_SIZE = 16
RECOVERY_WINDOW_SIZE = 256 * 1024


def _is_appendable(file_like):
    if file_like.seekable() and file_like.tell() != 0:
        if "<stdout>" == getattr(file_like, "name", ""):
            # In OSX, sys.stdout is seekable and has a non-zero tell() but
            # we wouldn't want to append to a stdout. In the python REPL,
            # sys.stdout is named `<stdout>`
            return False
        if file_like.readable():
            return True
        else:
            raise ValueError(
                "When appending to an avro file you must use the "
                + "'a+' mode, not just 'a'"
            )
    else:
        return False


def _read_long_at(fo, position):
    fo.seek(position)
    value = 0
    shift = 0

    for _ in range(10):
        data = fo.read(1)
        if not data:
            raise EOFError

        byte = data[0]
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return (value >> 1) ^ -(value & 1), position + (shift // 7) + 1
        shift += 7

    raise ValueError("avro long is too long")


def _recover_appendable(fo, header_end, sync_marker):
    """Return the end of the last complete block and truncate any tail after it."""
    file_size = fo.seek(0, 2)
    if file_size == header_end:
        return file_size

    window_start = max(header_end, file_size - RECOVERY_WINDOW_SIZE)
    window_size = file_size - window_start
    fo.seek(window_start)
    tail = fo.read(window_size)
    if len(tail) != window_size:
        raise EOFError("unable to read avro recovery window")
    tail_stream = BytesIO(tail)

    marker_positions = []
    search_start = 0
    while True:
        position = tail.find(sync_marker, search_start)
        if position < 0:
            break
        absolute_position = window_start + position
        if absolute_position >= header_end:
            marker_positions.append(absolute_position)
        search_start = position + 1

    confirmed_offset = header_end
    block_start = header_end
    for marker_index, sync_position in enumerate(marker_positions):
        candidate_starts = []
        if window_start > header_end:
            candidate_starts.append(window_start)
        if block_start >= window_start:
            candidate_starts.append(block_start)
        if marker_index > 0:
            previous_marker_end = marker_positions[marker_index - 1] + SYNC_SIZE
            if previous_marker_end >= window_start:
                candidate_starts.append(previous_marker_end)

        for candidate_start in candidate_starts:
            relative_start = candidate_start - window_start
            relative_sync = sync_position - window_start
            if not 0 <= relative_start <= relative_sync:
                continue
            try:
                block_count, position = _read_long_at(tail_stream, relative_start)
                block_size, payload_start = _read_long_at(tail_stream, position)
            except (EOFError, ValueError):
                continue
            is_complete_block = (
                block_count >= 0
                and block_size >= 0
                and payload_start + block_size == relative_sync
            )

            if is_complete_block:
                confirmed_offset = sync_position + SYNC_SIZE
                block_start = confirmed_offset
                break

    if not marker_positions and window_size >= RECOVERY_WINDOW_SIZE:
        raise ValueError("unable to recover unconfirmed avro block")

    fo.seek(confirmed_offset)
    if confirmed_offset < file_size:
        fo.truncate()
    return confirmed_offset
