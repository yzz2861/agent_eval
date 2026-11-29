import pytest

from RestrictedPython import ClassConstructionContract
from RestrictedPython import ClassConstructionError
from RestrictedPython import compile_restricted_exec
from tests.helper import restricted_exec


def _recording_types(events):
    class RecordingMeta(type):
        def __new__(mcls, name, bases, namespace, **kwargs):
            events.append(('metaclass', name))
            return super().__new__(mcls, name, bases, namespace, **kwargs)

    class RecordingDescriptor:
        def __set_name__(self, owner, name):
            events.append(('descriptor', owner.__name__, name))

    class RecordingBase:
        def __init_subclass__(cls, **kwargs):
            events.append(('inheritance', cls.__name__))
            super().__init_subclass__(**kwargs)

    return RecordingMeta, RecordingDescriptor, RecordingBase


def test_class_contract_allows_inheritance_in_definition_order():
    events = []
    Meta, Descriptor, Base = _recording_types(events)
    contract = ClassConstructionContract(
        allowed_bases=Base,
        allowed_metaclasses=Meta,
        allowed_descriptor_sources=Descriptor,
    )
    restricted_globals = {
        '__metaclass__': Meta,
        '__class_contract__': contract,
        '__name__': 'class_contract',
        'ApprovedBase': Base,
        'base_descriptor': Descriptor(),
        'child_descriptor': Descriptor(),
    }

    source = '''
class Base(ApprovedBase):
    base_value = base_descriptor

class Child(Base):
    child_value = child_descriptor
'''
    restricted_exec(source, restricted_globals)

    assert events == [
        ('metaclass', 'Base'),
        ('descriptor', 'Base', 'base_value'),
        ('inheritance', 'Base'),
        ('metaclass', 'Child'),
        ('descriptor', 'Child', 'child_value'),
        ('inheritance', 'Child'),
    ]
    assert issubclass(restricted_globals['Child'], restricted_globals['Base'])


def test_class_body_runs_in_order_before_initialization_callbacks():
    events = []
    Meta, Descriptor, _Base = _recording_types(events)
    contract = ClassConstructionContract(
        allowed_metaclasses=(Meta,),
        allowed_descriptor_sources=(Descriptor,),
    )
    restricted_globals = {
        '__metaclass__': Meta,
        '__class_contract__': contract,
        '__name__': 'class_contract',
        '_getattr_': getattr,
        'descriptor': Descriptor(),
        'events': events,
    }

    restricted_exec('''
class Ordered:
    events.append(('body', 'first'))
    value = descriptor
    events.append(('body', 'last'))
''', restricted_globals)

    assert events == [
        ('body', 'first'),
        ('body', 'last'),
        ('metaclass', 'Ordered'),
        ('descriptor', 'Ordered', 'value'),
    ]


def test_class_contract_mapping_aliases_are_accepted():
    events = []
    Meta, Descriptor, _Base = _recording_types(events)
    restricted_globals = {
        '__metaclass__': Meta,
        '__class_contract__': {
            'metaclasses': (Meta,),
            'descriptor_sources': (Descriptor,),
        },
        '__name__': 'class_contract',
        'descriptor': Descriptor(),
    }

    restricted_exec('''
class Configured:
    value = descriptor
''', restricted_globals)

    assert events == [
        ('metaclass', 'Configured'),
        ('descriptor', 'Configured', 'value'),
    ]


def test_descriptor_allowlist_accepts_exact_objects_and_subclasses():
    events = []
    Meta, Descriptor, _Base = _recording_types(events)

    class DescriptorSubclass(Descriptor):
        pass

    exact_descriptor = Descriptor()
    contract = ClassConstructionContract(
        allowed_metaclasses=(Meta,),
        allowed_descriptor_sources=(exact_descriptor, Descriptor),
    )
    restricted_globals = {
        '__metaclass__': Meta,
        '__class_contract__': contract,
        '__name__': 'class_contract',
        'exact_descriptor': exact_descriptor,
        'descriptor': DescriptorSubclass(),
    }

    restricted_exec('''
class Allowed:
    first = exact_descriptor
    second = descriptor
''', restricted_globals)

    assert events == [
        ('metaclass', 'Allowed'),
        ('descriptor', 'Allowed', 'first'),
        ('descriptor', 'Allowed', 'second'),
    ]


def test_invalid_contract_is_rejected_before_initialization_callbacks():
    events = []
    Meta, _Descriptor, _Base = _recording_types(events)
    restricted_globals = {
        '__metaclass__': Meta,
        '__class_contract__': object(),
        '__name__': 'class_contract',
    }

    with pytest.raises(
            ClassConstructionError,
            match='Invalid class construction contract'):
        restricted_exec('''
class Rejected:
    pass
''', restricted_globals)

    assert events == []


def test_contract_rejects_non_class_allowed_bases():
    with pytest.raises(
            ClassConstructionError,
            match='Allowed base classes must be class objects'):
        ClassConstructionContract(allowed_bases=(object(),))


def test_rejected_descriptor_source_does_not_call_initialization_callbacks():
    events = []
    Meta, Descriptor, _Base = _recording_types(events)

    class UnapprovedDescriptor:
        def __set_name__(self, owner, name):
            events.append(('unapproved-descriptor', owner.__name__, name))

    contract = ClassConstructionContract(
        allowed_metaclasses=(Meta,),
        allowed_descriptor_sources=(Descriptor,),
    )
    restricted_globals = {
        '__metaclass__': Meta,
        '__class_contract__': contract,
        '__name__': 'class_contract',
        'unapproved': UnapprovedDescriptor(),
    }

    with pytest.raises(
            ClassConstructionError,
            match='Descriptor source is not allowed'):
        restricted_exec('''
class Rejected:
    value = unapproved
''', restricted_globals)

    assert events == []


def test_rejected_metaclass_is_checked_before_prepare_or_construction():
    events = []

    class UnapprovedMeta(type):
        @classmethod
        def __prepare__(mcls, name, bases, **kwargs):
            events.append(('prepare', name))
            return super().__prepare__(name, bases, **kwargs)

        def __new__(mcls, name, bases, namespace, **kwargs):
            events.append(('metaclass', name))
            return super().__new__(mcls, name, bases, namespace, **kwargs)

    contract = ClassConstructionContract(allowed_metaclasses=(type,))
    restricted_globals = {
        '__metaclass__': UnapprovedMeta,
        '__class_contract__': contract,
        '__name__': 'class_contract',
    }

    with pytest.raises(
            ClassConstructionError,
            match='Metaclass is not allowed'):
        restricted_exec('''
class Rejected:
    pass
''', restricted_globals)

    assert events == []


def test_rejected_base_is_checked_before_constructing_the_class():
    events = []
    Meta, _Descriptor, _Base = _recording_types(events)

    class UnapprovedBase:
        def __init_subclass__(cls, **kwargs):
            events.append(('unapproved-base', cls.__name__))
            super().__init_subclass__(**kwargs)

    contract = ClassConstructionContract(
        allowed_bases=(),
        allowed_metaclasses=(Meta,),
    )
    restricted_globals = {
        '__metaclass__': Meta,
        '__class_contract__': contract,
        '__name__': 'class_contract',
        'UnapprovedBase': UnapprovedBase,
    }

    with pytest.raises(
            ClassConstructionError,
            match='Base class is not allowed'):
        restricted_exec('''
class Rejected(UnapprovedBase):
    pass
''', restricted_globals)

    assert events == []


def test_non_class_base_is_rejected_before_mro_entries():
    events = []

    class Surrogate:
        def __mro_entries__(self, bases):
            events.append(('mro_entries', bases))
            return (object,)

    restricted_globals = {
        '__metaclass__': type,
        '__class_contract__': ClassConstructionContract(),
        '__name__': 'class_contract',
        'surrogate': Surrogate(),
    }

    with pytest.raises(
            ClassConstructionError,
            match='Base class is not allowed'):
        restricted_exec('''
class Rejected(surrogate):
    pass
''', restricted_globals)

    assert events == []


def test_class_body_exception_keeps_its_semantics_and_skips_callbacks():
    events = []
    Meta, Descriptor, _Base = _recording_types(events)
    contract = ClassConstructionContract(
        allowed_metaclasses=(Meta,),
        allowed_descriptor_sources=(Descriptor,),
    )
    restricted_globals = {
        '__metaclass__': Meta,
        '__class_contract__': contract,
        '__name__': 'class_contract',
        'descriptor': Descriptor(),
    }

    with pytest.raises(ValueError, match='^body failed$'):
        restricted_exec('''
class Rejected:
    value = descriptor
    raise ValueError("body failed")
''', restricted_globals)

    assert events == []


def test_repeated_class_construction_records_only_allowed_callbacks():
    events = []
    Meta, Descriptor, _Base = _recording_types(events)
    contract = ClassConstructionContract(
        allowed_metaclasses=(Meta,),
        allowed_descriptor_sources=(Descriptor,),
    )
    restricted_globals = {
        '__metaclass__': Meta,
        '__class_contract__': contract,
        '__name__': 'class_contract',
        'descriptor': Descriptor(),
    }

    restricted_exec('''
class Repeated:
    value = descriptor

class Repeated:
    value = descriptor

first = Repeated()
second = Repeated()
''', restricted_globals)

    assert events == [
        ('metaclass', 'Repeated'),
        ('descriptor', 'Repeated', 'value'),
        ('metaclass', 'Repeated'),
        ('descriptor', 'Repeated', 'value'),
    ]


@pytest.mark.parametrize(
    'source, error',
    [
        (
            'class Rejected(Base, option=True):\n    pass\n',
            'Line 1: The keyword argument "option" is not allowed.',
        ),
        (
            'class Rejected(*bases):\n    pass\n',
            'Line 1: Starred base classes are not allowed.',
        ),
        (
            'class Rejected(**kwargs):\n    pass\n',
            'Line 1: Class keyword arguments using "**" are not allowed.',
        ),
    ],
)
def test_compiler_rejects_unknown_class_construction_forms(source, error):
    result = compile_restricted_exec(source)

    assert result.code is None
    assert error in result.errors
