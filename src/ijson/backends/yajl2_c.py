#
# Contributed by Rodrigo Tobar <rtobar@icrar.org>
#
# ICRAR - International Centre for Radio Astronomy Research
# (c) UWA - The University of Western Australia, 2016
# Copyright by UWA (in the framework of the ICRAR)
#
'''
Wrapper for _yajl2 C extension module
'''

from ijson import common, compat, utils
from . import _yajl2


_get_buf_size = lambda kwargs: kwargs.pop('buf_size', 64 * 1024)

@utils.coroutine
def basic_parse_basecoro(target, **kwargs):
    return _yajl2.basic_parse_basecoro(target.send, **kwargs)

def basic_parse_gen(file, **kwargs):
    f = compat.bytes_reader(file)
    buf_size = _get_buf_size(kwargs)
    return _yajl2.basic_parse(f, buf_size, **kwargs)

def basic_parse_async(file, **kwargs):
    buf_size = _get_buf_size(kwargs)
    return _yajl2.basic_parse_async(file, buf_size, **kwargs)

@utils.coroutine
def parse_basecoro(target, **kwargs):
    return _yajl2.parse_basecoro(target.send, **kwargs)

def parse_gen(file, **kwargs):
    f = compat.bytes_reader(file)
    buf_size = _get_buf_size(kwargs)
    return _yajl2.parse(f, buf_size, **kwargs)

def parse_async(file, **kwargs):
    buf_size = _get_buf_size(kwargs)
    return _yajl2.parse_async(file, buf_size, **kwargs)

@utils.coroutine
def kvitems_basecoro(target, prefix, map_type=None, fields=None, **kwargs):
    fields = common._pop_fields(kwargs, fields)
    map_type, fields = common._resolve_map_type_fields(map_type, fields)
    if fields is not None:
        return common.kvitems_fields_basecoro(target, prefix, fields, map_type=map_type)
    return _yajl2.kvitems_basecoro(target.send, prefix, map_type, **kwargs)

def kvitems_gen(file, prefix, map_type=None, fields=None, **kwargs):
    fields = common._pop_fields(kwargs, fields)
    map_type, fields = common._resolve_map_type_fields(map_type, fields)
    f = compat.bytes_reader(file)
    buf_size = _get_buf_size(kwargs)
    if fields is not None:
        return utils.coros2gen(
            common.file_source(f, buf_size=buf_size),
            *common._kvitems_pipeline(globals(), prefix, map_type, kwargs, fields)
        )
    return _yajl2.kvitems(f, buf_size, prefix, map_type, **kwargs)

def kvitems_async(file, prefix, map_type=None, fields=None, **kwargs):
    fields = common._pop_fields(kwargs, fields)
    map_type, fields = common._resolve_map_type_fields(map_type, fields)
    buf_size = _get_buf_size(kwargs)
    if fields is not None:
        from ijson import utils35
        return utils35.async_iterable(
            file, buf_size,
            *common._kvitems_pipeline(globals(), prefix, map_type, kwargs, fields)
        )
    return _yajl2.kvitems_async(file, buf_size, prefix, map_type, **kwargs)

@utils.coroutine
def items_basecoro(target, prefix, map_type=None, **kwargs):
    return _yajl2.items_basecoro(target.send, prefix, map_type, **kwargs)

def items_gen(file, prefix, map_type=None, **kwargs):
    f = compat.bytes_reader(file)
    buf_size = _get_buf_size(kwargs)
    return _yajl2.items(f, buf_size, prefix, map_type, **kwargs)

def items_async(file, prefix, map_type=None, **kwargs):
    buf_size = _get_buf_size(kwargs)
    return _yajl2.items_async(file, buf_size, prefix, map_type, **kwargs)

common.enrich_backend(globals())
