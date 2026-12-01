__all__ = [
    'TopLevelKey',
    'BufferedYAMLSource',
    'SelectiveLoaderError',
    'list_top_level_keys',
    'list_all_top_level_keys',
    'safe_load_selected',
    'safe_load_all_selected',
]

import io
import tempfile

from .composer import ComposerError
from .constructor import ConstructorError
from .loader import SafeLoader
from .nodes import MappingNode, ScalarNode


class SelectiveLoaderError(ConstructorError):
    pass


class TopLevelKey:
    """Identifies one top-level mapping entry independently of its displayed title."""

    def __init__(self, document_index, entry_index, key_node):
        self.document_index = document_index
        self.entry_index = entry_index
        self.key_value = key_node.value
        self.name = key_node.value if isinstance(key_node, ScalarNode) else None
        self.duplicate = False
        self.start_mark = key_node.start_mark
        self.end_mark = key_node.end_mark
        self.value_start_mark = None
        self.value_end_mark = None

    def __repr__(self):
        return 'TopLevelKey(document_index=%r, entry_index=%r, name=%r)' % (
                self.document_index, self.entry_index, self.name)


class BufferedYAMLSource:
    """Rewindable YAML source for a listing pass followed by a loading pass.

    Seekable streams are rewound in place. Unseekable streams are buffered in
    memory until ``max_buffer_size`` is reached. When ``temp_dir`` is supplied,
    larger input rolls over into a temporary file in that controlled directory.
    """

    def __init__(self, stream, max_buffer_size=1024 * 1024, temp_dir=None):
        if max_buffer_size is not None and (
                not isinstance(max_buffer_size, int) or max_buffer_size < 0):
            raise ValueError("max_buffer_size must be a non-negative integer or None")
        if temp_dir is not None and not isinstance(temp_dir, str):
            raise TypeError("temp_dir must be a string or None")

        self._owns_stream = False
        self._closed = False

        if isinstance(stream, (str, bytes)):
            self._source = stream
        elif hasattr(stream, 'seek') and hasattr(stream, 'tell'):
            self._source = stream
            self._rewind()
        else:
            sample = stream.read(1)
            if not sample:
                empty = stream.read(0)
                self._source = io.BytesIO() if isinstance(empty, bytes) else io.StringIO()
                self._owns_stream = True
                return
            binary = isinstance(sample, bytes)
            if temp_dir is None:
                buffer = io.BytesIO() if binary else io.StringIO()
                self._check_buffer_size(len(sample), max_buffer_size)
                buffer.write(sample)
                self._copy(stream, buffer, max_buffer_size)
                buffer.seek(0)
                self._source = buffer
            else:
                self._source = self._create_temp_source(
                        stream, sample, binary, max_buffer_size, temp_dir)
            self._owns_stream = True

    def _create_temp_source(self, stream, sample, binary, max_buffer_size, temp_dir):
        spooled = tempfile.SpooledTemporaryFile(
                max_size=max_buffer_size, mode='w+b' if binary else 'w+',
                dir=temp_dir, encoding=None if binary else 'utf-8')
        spooled.write(sample)
        self._copy(stream, spooled, None)
        spooled.seek(0)
        return spooled

    def _check_buffer_size(self, total_size, max_buffer_size):
        if max_buffer_size is not None and total_size > max_buffer_size:
            raise SelectiveLoaderError(
                    None, None,
                    "unseekable YAML input exceeded max_buffer_size of %d bytes; "
                    "increase max_buffer_size or provide a controlled temp_dir"
                    % max_buffer_size, None)

    def _copy(self, source, target, max_buffer_size):
        total_size = target.tell()
        while True:
            chunk = source.read(io.DEFAULT_BUFFER_SIZE)
            if not chunk:
                break
            total_size += len(chunk)
            self._check_buffer_size(total_size, max_buffer_size)
            target.write(chunk)
        target.flush()

    def _rewind(self):
        try:
            self._source.seek(0)
        except io.UnsupportedOperation:
            raise SelectiveLoaderError(
                    None, None,
                    "YAML stream does not support rewinding; wrap it in BufferedYAMLSource",
                    None)

    def rewind(self):
        if self._closed:
            raise ValueError("I/O operation on closed BufferedYAMLSource")
        if isinstance(self._source, (str, bytes)):
            return
        self._rewind()

    def read(self, size=-1):
        if self._closed:
            raise ValueError("I/O operation on closed BufferedYAMLSource")
        return self._source.read(size)

    def seek(self, offset, whence=io.SEEK_SET):
        if self._closed:
            raise ValueError("I/O operation on closed BufferedYAMLSource")
        return self._source.seek(offset, whence)

    def tell(self):
        if self._closed:
            raise ValueError("I/O operation on closed BufferedYAMLSource")
        return self._source.tell()

    @property
    def name(self):
        return getattr(self._source, 'name', '<buffered yaml>')

    def close(self):
        if self._closed:
            return
        self._closed = True
        if self._owns_stream:
            self._source.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()


def _validate_loader(Loader):
    if Loader is None:
        Loader = SafeLoader
    if not issubclass(Loader, SafeLoader):
        raise SelectiveLoaderError(
                None, None,
                "selective loading requires a SafeLoader subclass", None)
    if any(base.__module__ == 'yaml.cyaml' for base in Loader.__mro__):
        raise SelectiveLoaderError(
                None, None,
                "selective loading requires the pure-Python SafeLoader; "
                "LibYAML loaders do not expose the required node marks", None)
    return Loader


def _explain_composer_error(exc):
    if isinstance(exc, ComposerError) and "undefined alias" in str(exc):
        exc.note = (
                "selective loading still follows YAML anchor rules: an alias must "
                "refer to an anchor that appears earlier, even when both top-level "
                "entries are selected; reorder the anchor before the alias")
    raise exc


def _rewind_stream(stream):
    if hasattr(stream, 'rewind'):
        stream.rewind()
    elif hasattr(stream, 'seek'):
        try:
            stream.seek(0)
        except io.UnsupportedOperation:
            raise SelectiveLoaderError(
                    None, None,
                    "YAML stream does not support rewinding; wrap it in BufferedYAMLSource",
                    None)


def _top_level_keys_for_document(node, document_index):
    if not isinstance(node, MappingNode):
        raise SelectiveLoaderError(
                "while listing top-level keys", node.start_mark,
                "expected a mapping node, but found %s" % node.id, node.start_mark)

    counts = {}
    for key_node, value_node in node.value:
        if isinstance(key_node, ScalarNode):
            counts[key_node.value] = counts.get(key_node.value, 0) + 1

    keys = []
    for entry_index, (key_node, value_node) in enumerate(node.value):
        key = TopLevelKey(document_index, entry_index, key_node)
        key.duplicate = isinstance(key_node, ScalarNode) and counts[key_node.value] > 1
        key.value_start_mark = value_node.start_mark
        key.value_end_mark = value_node.end_mark
        keys.append(key)
    return keys


def list_all_top_level_keys(stream, Loader=None):
    """List top-level key ranges without invoking value constructors.

    Repeated scalar titles have ``duplicate=True``. The entry index remains
    authoritative, allowing callers to select one occurrence unambiguously.
    """
    Loader = _validate_loader(Loader)
    loader = Loader(stream)
    try:
        documents = []
        document_index = 0
        while loader.check_node():
            try:
                node = loader.get_node()
            except ComposerError as exc:
                _explain_composer_error(exc)
            documents.append(_top_level_keys_for_document(node, document_index))
            document_index += 1
        return documents
    finally:
        loader.dispose()


def list_top_level_keys(stream, Loader=None):
    """List top-level key ranges in a single document without constructing values."""
    Loader = _validate_loader(Loader)
    loader = Loader(stream)
    try:
        try:
            node = loader.get_single_node()
        except ComposerError as exc:
            _explain_composer_error(exc)
        if node is None:
            return []
        return _top_level_keys_for_document(node, 0)
    finally:
        loader.dispose()


def _selected_entries(node, selected, document_index):
    entries = {}
    for item in selected:
        if not isinstance(item, TopLevelKey):
            raise SelectiveLoaderError(
                    None, None,
                    "selected entries must be TopLevelKey objects returned by "
                    "list_top_level_keys or list_all_top_level_keys", None)
        if item.document_index != document_index:
            raise SelectiveLoaderError(
                    None, None,
                    "TopLevelKey from document %d cannot be used in document %d"
                    % (item.document_index, document_index), item.start_mark)
        if item.entry_index < 0 or item.entry_index >= len(node.value):
            raise SelectiveLoaderError(
                    None, None,
                    "top-level entry %d does not exist" % item.entry_index,
                    item.start_mark)
        key_node, value_node = node.value[item.entry_index]
        if key_node.value != item.key_value \
                or key_node.start_mark.index != item.start_mark.index \
                or key_node.end_mark.index != item.end_mark.index:
            raise SelectiveLoaderError(
                    None, None,
                    "TopLevelKey does not match the YAML document being loaded; "
                    "rewind or recreate the buffered source and list keys again",
                    item.start_mark)
        entries[item.entry_index] = (key_node, value_node)
    return entries


def _load_selected_document(loader, node, selected, document_index):
    if not isinstance(node, MappingNode):
        raise SelectiveLoaderError(
                "while loading selected top-level keys", node.start_mark,
                "expected a mapping node, but found %s" % node.id, node.start_mark)

    entries = _selected_entries(node, selected, document_index)
    selected_indices = set()
    for item in selected:
        if item.entry_index in selected_indices:
            raise SelectiveLoaderError(
                    "while loading selected top-level keys", node.start_mark,
                    "top-level entry %d was selected more than once; each mapping "
                    "entry can only be constructed once" % item.entry_index,
                    node.start_mark)
        selected_indices.add(item.entry_index)
        if item.duplicate:
            repeated = [candidate for candidate in selected
                    if candidate.key_value == item.key_value]
            if len(repeated) > 1:
                raise SelectiveLoaderError(
                        "while loading selected top-level keys", node.start_mark,
                        "duplicate top-level title %r cannot be represented twice in a "
                        "Python mapping; select one TopLevelKey entry to disambiguate "
                        "repeated titles"
                        % item.key_value, node.start_mark)
    result = {}
    for entry_index in sorted(entries):
        key_node, value_node = entries[entry_index]
        key = loader.construct_object(key_node, deep=True)
        value = loader.construct_object(value_node, deep=True)
        result[key] = value

    while loader.state_generators:
        generators = loader.state_generators
        loader.state_generators = []
        for generator in generators:
            for dummy in generator:
                pass
    loader.constructed_objects = {}
    loader.recursive_objects = {}
    loader.deep_construct = False
    return result


def safe_load_selected(stream, selected, Loader=None):
    """Construct only selected top-level values from a single document.

    Unselected entries are composed so anchors and merge sources remain visible,
    but their constructors are not called unless a selected value reaches them
    through an alias or YAML merge key. Forward aliases remain invalid because
    YAML anchors must be established before an alias references them.
    """
    Loader = _validate_loader(Loader)
    if isinstance(selected, TopLevelKey):
        selected = [selected]
    selected = list(selected)
    _rewind_stream(stream)
    loader = Loader(stream)
    try:
        try:
            node = loader.get_single_node()
        except ComposerError as exc:
            _explain_composer_error(exc)
        if node is None:
            if selected:
                raise SelectiveLoaderError(
                        None, None,
                        "cannot select top-level keys from an empty document", None)
            return {}
        return _load_selected_document(loader, node, selected, 0)
    finally:
        loader.dispose()


def safe_load_all_selected(stream, selected_by_document, Loader=None):
    """Construct selected top-level values independently for each document.

    ``selected_by_document`` is a list containing one selection list per YAML
    document. Empty selections produce an empty mapping for that document.
    """
    Loader = _validate_loader(Loader)
    selected_by_document = list(selected_by_document)
    for document_index, selected in enumerate(selected_by_document):
        if isinstance(selected, TopLevelKey):
            selected_by_document[document_index] = [selected]
        else:
            selected_by_document[document_index] = list(selected)

    _rewind_stream(stream)
    loader = Loader(stream)
    try:
        document_index = 0
        while loader.check_node():
            if document_index >= len(selected_by_document):
                raise SelectiveLoaderError(
                        None, None,
                        "no selected entries were supplied for document %d"
                        % document_index, None)
            try:
                node = loader.get_node()
            except ComposerError as exc:
                _explain_composer_error(exc)
            yield _load_selected_document(
                    loader, node, selected_by_document[document_index], document_index)
            document_index += 1
        if document_index != len(selected_by_document):
            raise SelectiveLoaderError(
                    None, None,
                    "selection contains %d document(s), but the stream contains %d"
                    % (len(selected_by_document), document_index), None)
    finally:
        loader.dispose()
