#-------------------------------------------------------------------------------
# elftools: elf/notes.py
#
# ELF notes
#
# Eli Bendersky (eliben@gmail.com)
# This code is in the public domain
#-------------------------------------------------------------------------------
from __future__ import annotations

from io import BytesIO
from typing import TYPE_CHECKING

from ..common.utils import bytes2str, roundup, struct_parse
from ..construct import CString
from .enums import ENUM_ANDROID_NOTE_N_TYPE, ENUM_CORE_NOTE_N_TYPE, ENUM_NOTE_N_TYPE

if TYPE_CHECKING:
    from collections.abc import Iterator
    from typing import IO

    from ..construct.lib.container import Container
    from .elffile import ELFFile


# Note type numbers have meaning only within their owner's namespace.
_NOTE_TYPE_NAMES = {
    owner: {value: name for name, value in enum.items() if name != '_default_'}
    for owner, enum in (
        ('GNU', ENUM_NOTE_N_TYPE),
        ('Android', ENUM_ANDROID_NOTE_N_TYPE),
    )
}
_CORE_NOTE_TYPE_NAMES = {
    value: name for name, value in ENUM_CORE_NOTE_N_TYPE.items() if name != '_default_'
}


def _read_up_to(stream: IO[bytes], size: int) -> bytes:
    """ Read up to size bytes, tolerating short reads before EOF.
    """
    data = stream.read(size)
    if len(data) >= size or not data:
        return data
    parts = [data]
    remaining = size - len(data)
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            break
        parts.append(chunk)
        remaining -= len(chunk)
    return b''.join(parts)


def iter_notes(elffile: ELFFile, offset: int, size: int) -> Iterator[Container]:
    """ Yield notes within a section or segment.

        Notes are consumed sequentially, one at a time, so their payloads can
        be delivered without buffering the whole section or segment.  A note
        whose header is complete but whose payload is cut short by the end of
        the section, segment, or underlying stream is also yielded: its
        available prefix is kept, ``n_is_complete`` is false, and the declared
        and actually available extents are exposed separately.

        Alignment padding is part of a note's declared on-disk extent, but not
        part of its payload.  Missing trailing padding alone therefore does
        not make a note incomplete or malformed.

        ``n_declared_size`` and ``n_declared_end`` describe the declared
        padded extent; ``n_actual_size`` and ``n_read_end`` describe the bytes
        actually available.  ``n_is_complete`` distinguishes missing payload
        from missing padding.  For incomplete notes, ``n_missing_offset`` is
        the first unavailable byte and ``n_missing_size`` counts the missing
        payload bytes.

        n_type is a symbolic name for known types in the owner's namespace,
        or the numeric type for unknown types and owners.
    """
    end = offset + size
    nhdr_size = elffile.structs.Elf_Nhdr.sizeof()
    stream = elffile.stream
    # Note: a note's name and data are 4-byte aligned, but it's possible there's
    # additional padding at the end to satisfy the alignment requirement of the segment.
    stream.seek(offset)
    while offset + nhdr_size <= end:
        header_data = _read_up_to(stream, nhdr_size)
        if len(header_data) != nhdr_size:
            break
        note: Container = struct_parse(
            elffile.structs.Elf_Nhdr, BytesIO(header_data))
        if note['n_namesz'] == note['n_descsz'] == note['n_type'] == 0:
            # A run of zero bytes wide enough to look like a header is
            # trailing segment padding, not an empty note.
            scan = offset + nhdr_size
            stream.seek(scan)
            is_padding = True
            while scan < end:
                chunk = stream.read(min(4096, end - scan))
                if not chunk:
                    break
                if any(chunk):
                    is_padding = False
                    break
                scan += len(chunk)
            if is_padding:
                break
            stream.seek(offset + nhdr_size)
        disk_namesz = roundup(note['n_namesz'], 2)
        disk_descsz = roundup(note['n_descsz'], 2)
        declared_size = nhdr_size + disk_namesz + disk_descsz
        note_end = offset + declared_size

        remaining = end - offset - nhdr_size
        name_read_size = min(disk_namesz, remaining)
        name_data = _read_up_to(stream, name_read_size)
        name_complete = len(name_data) >= note['n_namesz']
        if note['n_namesz']:
            if name_complete:
                note['n_name'] = bytes2str(CString('').parse(name_data))
            else:
                note['n_name'] = bytes2str(
                    name_data[:note['n_namesz']].split(b'\0', 1)[0])
        else:
            note['n_name'] = None

        # A short read means the stream ended, so there cannot be a
        # descriptor after the missing name/padding bytes.
        if len(name_data) < name_read_size:
            desc_data = b''
        else:
            desc_remaining = remaining - name_read_size
            desc_data = _read_up_to(
                stream, min(disk_descsz, desc_remaining))

        note_types = _NOTE_TYPE_NAMES.get(note['n_name'], {})
        if note['n_name'] == 'CORE' and elffile['e_type'] == 'ET_CORE':
            note_types = _CORE_NOTE_TYPE_NAMES
        note['n_type'] = note_types.get(note['n_type'], note['n_type'])

        desc_data = desc_data[:note['n_descsz']]
        desc_complete = len(desc_data) >= note['n_descsz']
        missing_data_size = (
            max(0, note['n_namesz'] - len(name_data)) +
            max(0, note['n_descsz'] - len(desc_data)))
        actual_size = nhdr_size + len(name_data) + len(desc_data)
        read_end = offset + actual_size
        padding_size = (disk_namesz - note['n_namesz'] +
                        disk_descsz - note['n_descsz'])
        missing_padding_size = max(
            0, declared_size - actual_size - missing_data_size)

        note['n_descdata'] = desc_data
        # Structured decoders must stay within this descriptor, even when its
        # contents are malformed and more bytes follow in the file.
        if not desc_complete:
            # Do not feed a truncated descriptor to a structured decoder.
            note['n_desc'] = desc_data
        elif note['n_type'] == 'NT_GNU_ABI_TAG':
            note['n_desc'] = struct_parse(elffile.structs.Elf_abi,
                                          BytesIO(desc_data))
        elif note['n_type'] == 'NT_GNU_BUILD_ID':
            note['n_desc'] = bytes(desc_data).hex()
        elif note['n_type'] == 'NT_GNU_GOLD_VERSION':
            note['n_desc'] = bytes2str(desc_data)
        elif note['n_type'] == 'NT_PRPSINFO':
            note['n_desc'] = struct_parse(elffile.structs.Elf_Prpsinfo,
                                          BytesIO(desc_data))
        elif note['n_type'] == 'NT_FILE':
            note['n_desc'] = struct_parse(elffile.structs.Elf_Nt_File,
                                          BytesIO(desc_data))
        elif note['n_type'] == 'NT_GNU_PROPERTY_TYPE_0':
            off = 0
            desc_stream = BytesIO(desc_data)
            props: list[Container] = []
            while off < len(desc_data):
                p: Container = struct_parse(elffile.structs.Elf_Prop, desc_stream, off)
                off += roundup(p.pr_datasz + 8, 2 if elffile.elfclass == 32 else 3)
                props.append(p)
            note['n_desc'] = props
        else:
            note['n_desc'] = desc_data
        note['n_offset'] = offset
        # n_size is the declared on-disk extent, including alignment padding.
        note['n_size'] = declared_size
        note['n_declared_size'] = declared_size
        note['n_size_declared'] = declared_size
        note['n_declared_end'] = note_end
        note['n_actual_size'] = actual_size
        note['n_size_actual'] = actual_size
        note['n_read_size'] = actual_size
        note['n_available_size'] = actual_size
        note['n_read_end'] = read_end
        note['n_actual_end'] = read_end
        note['n_is_complete'] = missing_data_size == 0
        note['n_complete'] = missing_data_size == 0
        note['n_incomplete'] = missing_data_size != 0
        note['n_truncated'] = missing_data_size != 0
        note['n_missing_offset'] = read_end if missing_data_size else None
        note['n_missing_at'] = note['n_missing_offset']
        note['n_missing_size'] = missing_data_size
        note['n_padding_size'] = padding_size
        note['n_missing_padding_size'] = missing_padding_size
        offset = note_end
        yield note

        if missing_data_size:
            # There is nothing after the unavailable part of this note.
            break
