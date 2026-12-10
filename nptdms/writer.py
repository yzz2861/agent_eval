"""Module for writing TDMS files"""

from collections import OrderedDict
from datetime import datetime
from functools import cached_property
from io import UnsupportedOperation
import os
import struct
import numpy as np
from nptdms.common import toc_properties, ObjectPath
from nptdms.timestamp import TdmsTimestamp, TimestampArray
from nptdms.types import *
from nptdms import TdmsFile


_TDMS_LEAD_IN_SIZE = 28
_TDMS_UINT64_MAX = (1 << 64) - 1


class _SegmentHeader(object):
    __slots__ = (
        "position",
        "version",
        "toc_mask",
        "next_segment_offset",
        "raw_data_offset",
    )

    def __init__(self, position, version, toc_mask, next_segment_offset, raw_data_offset):
        self.position = position
        self.version = version
        self.toc_mask = toc_mask
        self.next_segment_offset = next_segment_offset
        self.raw_data_offset = raw_data_offset


def _read_segment_headers(path, is_index_file=False):
    """Read segment lead-in headers without reading segment sample payloads."""
    expected_tag = b"TDSh" if is_index_file else b"TDSm"
    headers = []
    position = 0

    with open(path, "rb") as segment_file:
        file_size = segment_file.seek(0, os.SEEK_END)
        segment_file.seek(0, os.SEEK_SET)

        while True:
            lead_in = segment_file.read(_TDMS_LEAD_IN_SIZE)
            if not lead_in:
                break
            if len(lead_in) < _TDMS_LEAD_IN_SIZE:
                raise ValueError(
                    "Truncated TDMS segment header at byte offset %d in %s" % (position, path))

            tag = lead_in[:4]
            if tag != expected_tag:
                raise ValueError(
                    "Expected %s segment tag %r at byte offset %d in %s, but found %r"
                    % (
                        "index" if is_index_file else "data",
                        expected_tag,
                        position,
                        path,
                        tag,
                    ))

            toc_mask = struct.unpack("<l", lead_in[4:8])[0]
            endianness = ">" if (toc_mask & toc_properties["kTocBigEndian"]) else "<"
            (version, next_segment_offset, raw_data_offset) = struct.unpack(
                endianness + "lQQ", lead_in[8:_TDMS_LEAD_IN_SIZE])
            headers.append(_SegmentHeader(
                position, version, toc_mask, next_segment_offset, raw_data_offset))

            if is_index_file:
                # Index segments contain metadata but no raw sample data. Their
                # physical next segment follows the metadata, at raw_data_offset.
                advance = _TDMS_LEAD_IN_SIZE + raw_data_offset
            elif next_segment_offset == _TDMS_UINT64_MAX:
                # An unknown final segment length marks the end of a recoverable file.
                break
            else:
                advance = _TDMS_LEAD_IN_SIZE + next_segment_offset

            next_position = position + advance
            if next_position > file_size:
                raise ValueError(
                    "Invalid TDMS segment layout at byte offset %d in %s: next segment "
                    "starts at %d but the file is only %d bytes"
                    % (position, path, next_position, file_size))
            if next_position == file_size:
                break

            segment_file.seek(next_position)
            position = next_position

    return headers


def _validate_append_versions(data_path, requested_version, index_path=None):
    if not os.path.exists(data_path):
        return [], []

    data_headers = _read_segment_headers(data_path, is_index_file=False)
    _validate_header_versions(
        data_path, data_headers, requested_version, "TDMS data file")

    index_headers = []
    if index_path is not None and os.path.exists(index_path):
        index_headers = _read_segment_headers(index_path, is_index_file=True)
        _validate_header_versions(
            index_path, index_headers, requested_version, "TDMS index file")
        _validate_index_layout(data_path, data_headers, index_path, index_headers)

    return data_headers, index_headers


def _validate_header_versions(path, headers, requested_version, file_description):
    for segment_number, header in enumerate(headers):
        if header.version != requested_version:
            raise ValueError(
                "Cannot append TDMS version %d to %s %s: segment %d at byte offset %d "
                "has version %d. Check every existing segment in both the data file and "
                "index, and open the writer with the matching version %d."
                % (
                    requested_version,
                    file_description,
                    path,
                    segment_number,
                    header.position,
                    header.version,
                    header.version,
                ))


def _validate_index_layout(data_path, data_headers, index_path, index_headers):
    if len(index_headers) != len(data_headers):
        raise ValueError(
            "TDMS index %s has %d segments but data file %s has %d segments; "
            "refusing to append because the existing layouts do not match"
            % (index_path, len(index_headers), data_path, len(data_headers)))

    for segment_number, (data_header, index_header) in enumerate(
            zip(data_headers, index_headers)):
        if (data_header.version != index_header.version or
                data_header.next_segment_offset != index_header.next_segment_offset or
                data_header.raw_data_offset != index_header.raw_data_offset):
            raise ValueError(
                "TDMS index %s does not match data file %s layout for segment %d "
                "(data version=%d offsets=%d/%d; index version=%d offsets=%d/%d); "
                "refusing to append incompatible files"
                % (
                    index_path,
                    data_path,
                    segment_number,
                    data_header.version,
                    data_header.next_segment_offset,
                    data_header.raw_data_offset,
                    index_header.version,
                    index_header.next_segment_offset,
                    index_header.raw_data_offset,
                ))


class TdmsWriter(object):
    """Writes to a TDMS file.

    A TdmsWriter should be used as a context manager, for example::

        with TdmsWriter(path) as tdms_writer:
            tdms_writer.write_segment(segment_data)
    """

    @classmethod
    def defragment(cls, source, destination, version=4712, index_file=False):
        """ Defragemnts an existing TdmsFile by loading and moving each Object to a separate channel
        to stream read one consecutive part of the file for faster access.

        :param source: Either the path to the tdms file to read
            as a string or pathlib.Path, or an already opened file.
        :param destination: Either the path to the tdms file
        :param version: The TDMS format version to write, which must be either 4712 (the default) or 4713.
            It's important that if you are appending segments to an
            existing TDMS file, this matches the existing file version (this can be queried with the
            :py:attr:`~nptdms.TdmsFile.tdms_version` property).
        :param index_file: Depends on the ``destination`` input.
            If ``destination`` is a path ``index_file`` can either be ``True`` or ``False`` to store a ``.tdms_index``
            file at the same folder location or not.
            If ``destination`` is a readable object ``index_file`` can either be a redable object or ``False``
            to store a ``.tdms_index`` file inside of the submitted object or not.
        """
        file = TdmsFile(source, raw_timestamps=True)
        with cls(destination, version=version, index_file=index_file) as new_file:
            new_file.write_segment([RootObject(file.properties)])
            for group in file.groups():
                new_file.write_segment([GroupObject(group.name, group.properties)])
                for channel in group.channels():
                    channel_data = channel.read_data(scaled=False)
                    channel_properties = channel.properties
                    if isinstance(channel_data, dict) and len(channel_data) == 1:
                        scale_id, channel_data = next(iter(channel_data.items()))
                        channel_properties = OrderedDict(channel_properties)
                        channel_properties[
                            "NI_Scale[%d]_Scale_Type" % scale_id] = "AdvancedAPI"
                    new_file.write_segment([ChannelObject(
                        group.name,
                        channel.name,
                        channel_data,
                        channel_properties
                    )])

    def __init__(self, file, mode='w', version=4712, index_file=False):
        """Initialise a new TDMS writer

        :param file: Either the path to the tdms file, an already
            opened file or a bytes stream.
        :param mode: The mode to open the file with, used when ``file`` is a file path.
            This will be passed through to Python's ``open`` function with 'b' appended
            to ensure the file is opened in binary mode.
            For example, use 'w' (the default) to open a new file or 'a' to append to an existing TDMS file.
            When appending to an existing path, every segment header in the data file and
            any existing index file is checked against the writer version and segment layout.
            An incompatible version or layout raises ValueError before either file is opened
            for writing, so existing data and index bytes are left unchanged.
        :param version: The TDMS format version to write, which must be either 4712 (the default) or 4713.
            It's important that if you are appending segments to an
            existing TDMS file, this matches the existing file version (this can be queried with the
            :py:attr:`~nptdms.TdmsFile.tdms_version` property).
        :param index_file: Whether to write an index file besides the data file. Index files
            can be used to accelerate reading speeds for faster channel extraction and data positions inside
            the data files. If ``file```variable is a path, ``index_file`` can be ``True`` to store a ``.tdms_index``
            file at the same folder location or ``False`` to only write the data ``.tdms`` file. If ``file``
            is a readable object, ``index_file`` can either be a readable object to write into or ``False`` to omit.
        """
        valid_versions = (4712, 4713)
        if version not in valid_versions:
            raise ValueError("version must be one of %s" % ",".join("%d" % v for v in valid_versions))
        self._file = None
        self._index_file = None
        self._file_path = None
        self._index_file_path = None
        self._file_mode = mode
        self._tdms_version = version
        self._root_written = False
        self._groups_written = set()

        if hasattr(file, "read"):
            # Is a file
            self._file = file
            if hasattr(index_file, "read"):
                self._index_file = index_file
            elif isinstance(index_file, bool) and not index_file:
                pass
            else:
                raise ValueError(
                    f"Invalid type, ``index_file`` can only be ``False`` or a stream to write into, "
                    "but is {type(index_file)}"
                )
        else:
            self._file_path = os.fspath(file)
            if isinstance(index_file, bool):
                if index_file:
                    index_suffix = b"_index" if isinstance(self._file_path, bytes) else "_index"
                    self._index_file_path = self._file_path + index_suffix
            else:
                raise ValueError(
                    f"Invalid type, ``index_file`` can  only be ``False`` or ``True`` but is {type(index_file)}."
                )

    def open(self):
        if self._file_path is not None:
            if "a" in self._file_mode:
                _validate_append_versions(
                    self._file_path, self._tdms_version, self._index_file_path)
            self._file = open(self._file_path, self._file_mode + 'b')
            if self._index_file_path is not None:
                self._index_file = open(self._index_file_path, self._file_mode + 'b')

    def close(self):
        if self._file_path is not None:
            self._file.close()

        if self._index_file_path is not None:
            self._index_file.close()

        self._file = None
        self._index_file = None

    def write_segment(self, *object_inputs, objects=None):
        """ Write a segment of data to a TDMS file

        :param object_inputs: One or more arguments, where each argument is either
            a single TdmsObject instance, or an iterable (list, tuple, generator, etc.)
            of TdmsObject instances. This means you can pass objects individually,
            as a list, or mix and match, without needing to manually concatenate lists together,
            e.g.::

                writer.write_segment(root_obj, group_obj)
                writer.write_segment([root_obj, group_obj])
                writer.write_segment(
                    root_obj,
                    (ChannelObject("Group", name, data) for name, data in channels)
                )
        :param objects: A list of TdmsObject instances to write.
            Prefer ``object_inputs`` for new code.
        """
        if objects is not None:
            if object_inputs:
                raise ValueError("Pass either positional object arguments or objects=, not both.")
            object_inputs = (objects,)

        _objects = []
        for group in object_inputs:
            if isinstance(group, TdmsObject):
                _objects.append(group)
            else:
                _objects.extend(group)

        # Build ObjectPaths directly from each object's group/channel attributes
        # rather than parsing them back out of a path string, when possible.
        # This is a fast path for actual TdmsObject instances (RootObject,
        # GroupObject, ChannelObject). Other duck-typed objects (e.g. TdmsGroup
        # or TdmsChannel instances obtained from reading a file) only have a
        # path string, so fall back to parsing that.
        path_object_pairs = [
            (getattr(o, 'object_path', None) or ObjectPath.from_string(o.path), o)
            for o in _objects
        ]

        # Make sure a root object is included if this is the first segment,
        # and any groups used by channels have associated group objects
        add_root = (not self._root_written) and (not any(p[0].is_root for p in path_object_pairs))
        groups_included = set(p[0].group for p in path_object_pairs if p[0].is_group)
        groups_required = set(p[0].group for p in path_object_pairs if p[0].is_channel)
        groups_to_add = sorted(groups_required - groups_included - self._groups_written)

        if add_root:
            path_object_pairs.append((ObjectPath(), RootObject()))
        if groups_to_add:
            path_object_pairs.extend((ObjectPath(g), GroupObject(g)) for g in groups_to_add)

        # Ensure objects are ordered with root first, then groups, in case any readers depend
        # on parent objects being defined before their children.
        # Channel ordering will be unchanged as sorts are stable.
        path_object_pairs.sort(key=lambda p: _path_ordering_key(p[0]))

        _objects = [p[1] for p in path_object_pairs]
        segment = TdmsSegment(_objects, version=self._tdms_version)
        segment.write(self._file)

        if self._index_file is not None:
            segment = TdmsSegment(_objects, is_index_file=True, version=self._tdms_version)
            segment.write(self._index_file)

        self._root_written = True
        self._groups_written.update(groups_included)
        self._groups_written.update(groups_to_add)

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, exc_type, exc_value, exc_traceback):
        self.close()


class TdmsSegment(object):
    """A segment of data to be written to a file
    """

    def __init__(self, objects, is_index_file=False, version=4712):
        """Initialise a new segment of TDMS data

        :param objects: A list of TdmsObject instances.
        :param is_index_file: Whether a written file is a data file (.tdms) or a index file (.tdms_index).
        :param version: The TDMS format version to write, which must be either 4712 (the default) or 4713.
        """
        paths = set(obj.path for obj in objects)
        if len(paths) != len(objects):
            raise ValueError("Duplicate object paths found")

        self.objects = objects
        self._tdms_version = version
        self.is_index_file = is_index_file

    def write(self, file):
        metadata = self.metadata()
        metadata_size = sum(len(val.bytes) for val in metadata)

        toc = ['kTocMetaData', 'kTocRawData', 'kTocNewObjList']
        leadin = self.leadin(toc, metadata_size)

        file.write(b''.join(val.bytes for val in leadin))
        file.write(b''.join(val.bytes for val in metadata))
        if not self.is_index_file:
            self._write_data(file)

    def metadata(self):
        metadata = []
        metadata.append(Uint32(len(self.objects)))
        for obj in self.objects:
            metadata.append(String(obj.path))
            metadata.extend(self.raw_data_index(obj))
            properties = read_properties_dict(obj.properties)
            num_properties = len(properties)
            metadata.append(Uint32(num_properties))
            for prop_name, prop_value in properties.items():
                metadata.append(String(prop_name))
                metadata.append(Int32(prop_value.enum_value))
                metadata.append(prop_value)
        return metadata

    def raw_data_index(self, obj):
        if _object_has_data(obj):
            num_values = len(obj.data)
            if obj.data_type == String:
                # For strings, we also need to write the total data size in bytes
                total_size = object_data_size(obj.data_type, obj.data)
                packed = struct.pack(
                    '<LlLQQ', 28, obj.data_type.enum_value, 1, num_values, total_size)
            else:
                packed = struct.pack(
                    '<LlLQ', 20, obj.data_type.enum_value, 1, num_values)
            return [Bytes(packed)]
        else:
            return [Bytes(b'\xFF\xFF\xFF\xFF')]

    def leadin(self, toc, metadata_size):
        leadin = []
        leadin.append(Bytes(b'TDSh' if self.is_index_file else b'TDSm'))

        toc_mask = 0
        for toc_flag in toc:
            toc_mask = toc_mask | toc_properties[toc_flag]
        leadin.append(Int32(toc_mask))

        leadin.append(Int32(self._tdms_version))

        next_segment_offset = metadata_size + self._data_size()
        raw_data_offset = metadata_size
        leadin.append(Uint64(next_segment_offset))
        leadin.append(Uint64(raw_data_offset))

        return leadin

    def _data_size(self):
        data_size = 0
        for obj in self.objects:
            if _object_has_data(obj):
                data_size += object_data_size(obj.data_type, obj.data)
        return data_size

    def _write_data(self, file):
        for obj in self.objects:
            if _object_has_data(obj):
                write_data(file, obj)


def _object_has_data(obj):
    # Channels read from a file that never had data have no data type
    return getattr(obj, 'data', None) is not None and obj.data_type is not None


class TdmsObject(object):
    group = None
    channel = None

    @property
    def has_data(self):
        return False

    @property
    def data_type(self):
        return None

    @cached_property
    def object_path(self):
        """ The ObjectPath for this object
        """
        components = tuple(c for c in (self.group, self.channel) if c is not None)
        return ObjectPath(*components)

    @cached_property
    def path(self):
        """ The string representation of this object's path
        """
        return str(self.object_path)


class RootObject(TdmsObject):
    """The root TDMS object containing properties for the TDMS file
    """
    def __init__(self, properties=None):
        """Initialise a new GroupObject

        :param properties: A dictionary mapping property names to
            their value.
        """
        self.properties = properties


class GroupObject(TdmsObject):
    """A TDMS object for a group
    """

    def __init__(self, group, properties=None):
        """Initialise a new GroupObject

        :param group: The name of this group.
        :param properties: A dictionary mapping property names to
            their value.
        """
        self.group = group
        self.properties = properties


class ChannelObject(TdmsObject):
    """A TDMS object for a channel with data
    """

    def __init__(self, group, channel, data=None, properties=None):
        """Initialise a new ChannelObject

        :param group: The name of the group this channel is in.
        :param channel: The name of this channel.
        :param data: 1-D Numpy array of data to be written.
            If None, no data is written for this channel in the segment,
            which allows writing only channel properties.
        :param properties: A dictionary mapping property names to
            their value.
        """
        self.group = group
        self.channel = channel
        if data is None:
            self.data = None
        else:
            self.data = _to_np_array(data)
            if self.data.ndim != 1:
                raise ValueError("Channel data must be a 1d array")
        self.properties = properties

    @property
    def has_data(self):
        return self.data is not None

    @property
    def data_type(self):
        if self.data is None:
            return None
        np_dtype = getattr(self.data, 'dtype', None)
        if np_dtype is not None:
            np_dtype = np_dtype.newbyteorder('=')
        try:
            return numpy_data_types[np_dtype]
        except KeyError:
            try:
                return _to_tdms_value(self.data[0]).__class__
            except IndexError:
                # No values to infer the type from, so infer it from the dtype
                if np_dtype is None:
                    return Void
                if np_dtype.kind in ('O', 'U', 'S'):
                    # Assume empty object, unicode or bytes arrays are for string data
                    return String
                if np_dtype.kind == 'M':
                    return TimeStamp
                if isinstance(self.data, TimestampArray):
                    return TdmsTimestamp
                if np_dtype.kind == 'V' and np_dtype.fields is None:
                    return Void
                raise TypeError("Unsupported data type for channel data: %s" % np_dtype)


def read_properties_dict(properties_dict):
    if properties_dict is None:
        return {}

    return OrderedDict(
        (key, _to_tdms_value(val))
        for key, val in properties_dict.items())


def _to_tdms_value(value):
    if isinstance(value, np.number):
        return numpy_data_types[value.dtype](value)
    if isinstance(value, TdmsType):
        return value
    if isinstance(value, bool) or isinstance(value, np.bool_):
        return Boolean(value)
    if isinstance(value, int):
        return to_int_property_value(value)
    if isinstance(value, float):
        return DoubleFloat(value)
    if isinstance(value, datetime):
        return TimeStamp(value)
    if isinstance(value, np.datetime64):
        return TimeStamp(value)
    if isinstance(value, TdmsTimestamp):
        return value
    if isinstance(value, str):
        return String(value)
    if isinstance(value, bytes):
        return String(value)
    raise TypeError("Unsupported property type for %r" % value)


def to_int_property_value(value):
    if value >= 2 ** 63:
        return Uint64(value)
    if value >= 2 ** 31 or value < -2 ** 31:
        return Int64(value)
    return Int32(value)


def write_data(file, tdms_object):
    if tdms_object.data_type == TimeStamp:
        # Numpy's datetime format isn't compatible with TDMS,
        # so can't use data.tofile directly, but we can still avoid
        # creating a Python TimeStamp object per element by using a
        # vectorized numpy-based conversion when the data is array-like.
        if isinstance(tdms_object.data, np.ndarray) and tdms_object.data.dtype.kind == 'M':
            file.write(TimeStamp.to_array_bytes(tdms_object.data))
        else:
            write_values(file, tdms_object.data)
    elif tdms_object.data_type == String:
        # Strings are variable size so need to be treated specially
        write_string_values(file, tdms_object.data)
    else:
        try:
            to_file(file, tdms_object.data)
        except (AttributeError):
            # Need to also handle lists of data,
            # to handle timestamp data for example.
            write_values(file, tdms_object.data)


def to_file(file, array):
    """Wrapper around file.write to support any file-like object"""

    if array.dtype.kind in 'biufc':
        array = array.astype(array.dtype.newbyteorder('<'), copy=False)
    try:
        file.write(memoryview(array))
    except (TypeError, BufferError, UnsupportedOperation):
        file.write(array.tobytes())


def write_values(file, array):
    file.write(b''.join(_to_tdms_value(val).bytes for val in array))


def write_string_values(file, strings):
    encoded_strings = [String.encode(s) for s in strings]
    lengths = np.fromiter(
        (len(s) for s in encoded_strings), dtype=np.uint32, count=len(encoded_strings))
    offsets = np.cumsum(lengths, dtype=np.uint32)
    file.write(offsets.tobytes())
    batch_size = 64
    for i in range(0, len(encoded_strings), batch_size):
        file.write(b''.join(encoded_strings[i:i + batch_size]))


def object_data_size(data_type, data_values):
    if len(data_values) == 0:
        # If there are no values, the size is 0
        # Avoids issue with data_type void and empty values
        return 0

    if data_type == String:
        # For string data, the total size is 8 bytes per string for the
        # offsets to the start of each string, plus the length of each string.
        return sum(4 + len(String.encode(s)) for s in data_values)

    return data_type.size * len(data_values)


def _to_np_array(data):
    if isinstance(data, np.ndarray):
        return data

    dtype = _infer_dtype(data)
    return np.array(data, dtype=dtype)


def _infer_dtype(data):
    if data and isinstance(data[0], int):
        max_value = max(data)
        min_value = min(data)
        if max_value >= 2**63 and min_value >= 0:
            return np.dtype('uint64')
        elif max_value >= 2**32 or min_value < -1 * 2**31:
            return np.dtype('int64')
        elif max_value >= 2**31 and min_value >= 0:
            return np.dtype('uint32')
        elif max_value >= 2**16 or min_value < -1 * 2**15:
            return np.dtype('int32')
        elif max_value >= 2**15 and min_value >= 0:
            return np.dtype('uint16')
        elif max_value >= 2**8 or min_value < -1 * 2**7:
            return np.dtype('int16')
        elif max_value >= 2**7 and min_value >= 0:
            return np.dtype('uint8')
        else:
            return np.dtype('int8')
    return None


def _path_ordering_key(path):
    if path.is_root:
        return 0
    if path.is_group:
        return 1
    if path.is_channel:
        return 2
