import io
import json
import uuid
from types import SimpleNamespace

from minidump.name_sources import (
    CONTAINER_TITLE,
    DEBUG_DESCRIPTION,
    MODULE_STREAM,
    build_module_name_crosswalk,
    parse_cv_record_bytes,
    parse_misc_record_bytes,
)
from minidump.streams.ModuleListStream import (
    MINIDUMP_LOCATION_DESCRIPTOR,
    MinidumpModule,
)


BASE = 0x7FF600000000
SIZE = 0x40000


def _location(size, rva):
    location = MINIDUMP_LOCATION_DESCRIPTOR()
    location.DataSize = size
    location.Rva = rva
    return location


def _module(**overrides):
    value = {
        'module_stream_name': 'C:\\browser\\browsercore.dll',
        'debug_description': 'C:\\build\\browsercore.pdb',
        'container_title': 'Browser Core',
        'baseaddress': BASE,
        'size': SIZE,
    }
    value.update(overrides)
    return value


def test_three_name_sources_are_kept_separately():
    crosswalk = build_module_name_crosswalk(
        [_module()],
        [{'start': BASE, 'end': BASE + SIZE}],
    )

    assert len(crosswalk.records) == 1
    assert {claim.material for claim in crosswalk.claims} == {
        MODULE_STREAM, DEBUG_DESCRIPTION, CONTAINER_TITLE,
    }
    assert crosswalk.records[0].name_sources == {
        MODULE_STREAM: 'C:\\browser\\browsercore.dll',
        DEBUG_DESCRIPTION: 'C:\\build\\browsercore.pdb',
        CONTAINER_TITLE: 'Browser Core',
    }
    assert all(claim.range_ok is True for claim in crosswalk.claims)
    assert all(claim.range_relation == 'exact' for claim in crosswalk.claims)


def test_missing_name_at_same_address_keeps_material_identity():
    crosswalk = build_module_name_crosswalk(
        [_module(module_stream_name=None)],
        [{'start': BASE, 'end': BASE + SIZE}],
    )

    address = BASE + 0x123
    claims = crosswalk.claims_at(address)
    assert len(claims) == 3
    assert crosswalk.names_at(address) == {
        MODULE_STREAM: None,
        DEBUG_DESCRIPTION: 'C:\\build\\browsercore.pdb',
        CONTAINER_TITLE: 'Browser Core',
    }
    assert crosswalk.missing_at(address) == [MODULE_STREAM]
    assert crosswalk.claims_at(address)[0].present is False
    assert crosswalk.claims_at(address)[0].material == MODULE_STREAM


def test_two_claims_at_one_address_do_not_borrow_each_others_names():
    modules = [
        _module(module_stream_name=None),
        _module(debug_description=None, container_title=None),
    ]
    crosswalk = build_module_name_crosswalk(
        modules,
        [{'start': BASE, 'end': BASE + SIZE}],
    )

    claims = crosswalk.claims_at(BASE + 0x20)
    assert len(claims) == 6
    assert crosswalk.names_at(BASE + 0x20)[MODULE_STREAM] is None
    assert [(claim.module_index, claim.material, claim.name) for claim in claims] == [
        (0, MODULE_STREAM, None),
        (0, DEBUG_DESCRIPTION, 'C:\\build\\browsercore.pdb'),
        (0, CONTAINER_TITLE, 'Browser Core'),
        (1, MODULE_STREAM, 'C:\\browser\\browsercore.dll'),
        (1, DEBUG_DESCRIPTION, None),
        (1, CONTAINER_TITLE, None),
    ]


def test_material_bundles_merge_by_range_but_do_not_fill_missing_names():
    source = {
        'module_stream': [
            {'baseaddress': BASE, 'size': SIZE, 'name': None},
        ],
        'debug_description': [
            {'baseaddress': BASE, 'size': SIZE, 'pdb_path': 'C:\\build\\a.pdb'},
        ],
        'container_title': [
            {'baseaddress': BASE, 'size': SIZE, 'title': 'A container title'},
        ],
    }
    crosswalk = build_module_name_crosswalk(source, {BASE: (BASE, SIZE)})

    assert len(crosswalk.records) == 1
    assert len(crosswalk.claims) == 3
    assert crosswalk.records[0].module_stream_name is None
    assert crosswalk.records[0].debug_description == 'C:\\build\\a.pdb'
    assert crosswalk.records[0].container_title == 'A container title'
    assert crosswalk.missing_at(BASE) == [MODULE_STREAM]
    assert {claim.material for claim in crosswalk.claims} == {
        MODULE_STREAM, DEBUG_DESCRIPTION, CONTAINER_TITLE,
    }


def test_material_local_name_does_not_leak_into_module_stream():
    source = {
        'debug_description': [
            {'baseaddress': BASE, 'size': SIZE, 'name': 'C:\\build\\a.pdb'},
        ],
        'container_title': [
            {'baseaddress': BASE, 'size': SIZE, 'name': 'Container A'},
        ],
    }
    crosswalk = build_module_name_crosswalk(source, {BASE: (BASE, SIZE)})

    assert crosswalk.records[0].module_stream_name is None
    assert crosswalk.records[0].debug_description == 'C:\\build\\a.pdb'
    assert crosswalk.records[0].container_title == 'Container A'
    assert crosswalk.missing_at(BASE) == [MODULE_STREAM]


def test_flat_claim_list_is_grouped_by_material_and_range():
    source = [
        {'material': 'module_stream', 'name': None,
         'baseaddress': BASE, 'size': SIZE},
        {'source': 'debug_description', 'description': 'C:\\build\\a.pdb',
         'baseaddress': BASE, 'size': SIZE},
        {'kind': 'container_title', 'title': 'A container title',
         'baseaddress': BASE, 'size': SIZE},
    ]
    crosswalk = build_module_name_crosswalk(source, {BASE: (BASE, SIZE)})

    assert len(crosswalk.records) == 1
    assert [claim.material for claim in crosswalk.claims] == [
        MODULE_STREAM, DEBUG_DESCRIPTION, CONTAINER_TITLE,
    ]
    assert crosswalk.records[0].module_stream_name is None
    assert crosswalk.records[0].debug_description == 'C:\\build\\a.pdb'
    assert crosswalk.records[0].container_title == 'A container title'


def test_range_mismatch_is_reported_per_claim():
    crosswalk = build_module_name_crosswalk(
        [_module()],
        [{'start': 0x1000, 'end': 0x2000}],
    )

    assert all(claim.range_ok is False for claim in crosswalk.claims)
    assert all(claim.range_relation == 'outside' for claim in crosswalk.claims)
    assert all(claim.verdict == 'range_mismatch' for claim in crosswalk.claims)


def test_cv_rsds_and_container_misc_title_are_decoded():
    guid = uuid.UUID('12345678-1234-5678-9abc-def012345678')
    cv = b'RSDS' + guid.bytes_le + (1).to_bytes(4, 'little') + b'C:\\build\\a.pdb\x00'
    debug = parse_cv_record_bytes(cv)
    assert debug.signature == 'RSDS'
    assert debug.pdb_path == 'C:\\build\\a.pdb'
    assert debug.pdb_name == 'a.pdb'
    assert debug.guid == str(guid)
    assert debug.age == 1

    payload = 'C:\\browser\\browsercore.dll'.encode('utf-16-le') + b'\x00\x00'
    misc = (
        (1).to_bytes(4, 'little')
        + (12 + len(payload)).to_bytes(4, 'little')
        + b'\x01\x00\x00\x00'
        + payload
    )
    title = parse_misc_record_bytes(misc)
    assert title.data_type == 1
    assert title.title == 'C:\\browser\\browsercore.dll'


def test_module_stream_parse_attaches_independent_name_sources():
    data = bytearray(0x400)
    name = 'C:\\browser\\browsercore.dll'.encode('utf-16-le')
    data[0x100:0x104] = len(name).to_bytes(4, 'little')
    data[0x104:0x104 + len(name)] = name

    cv = (
        b'RSDS'
        + uuid.UUID('12345678-1234-5678-9abc-def012345678').bytes_le
        + (2).to_bytes(4, 'little')
        + b'C:\\build\\browsercore.pdb\x00'
    )
    data[0x200:0x200 + len(cv)] = cv
    payload = 'C:\\browser\\browsercore.dll'.encode('utf-16-le') + b'\x00\x00'
    misc = (
        (1).to_bytes(4, 'little')
        + (12 + len(payload)).to_bytes(4, 'little')
        + b'\x01\x00\x00\x00'
        + payload
    )
    data[0x300:0x300 + len(misc)] = misc

    raw = SimpleNamespace(
        BaseOfImage=BASE,
        SizeOfImage=SIZE,
        CheckSum=0,
        TimeDateStamp=0,
        ModuleNameRva=0x100,
        VersionInfo=None,
        CvRecord=_location(len(cv), 0x200),
        MiscRecord=_location(len(misc), 0x300),
        ModuleName=None,
    )
    module = MinidumpModule.parse(raw, io.BytesIO(data))

    assert module.name == 'C:\\browser\\browsercore.dll'
    assert module.debug_description == 'C:\\build\\browsercore.pdb'
    assert module.pdb_name == 'browsercore.pdb'
    assert module.container_title == 'C:\\browser\\browsercore.dll'
    assert module.name_sources == {
        MODULE_STREAM: 'C:\\browser\\browsercore.dll',
        DEBUG_DESCRIPTION: 'C:\\build\\browsercore.pdb',
        CONTAINER_TITLE: 'C:\\browser\\browsercore.dll',
    }


def test_crosswalk_is_json_serializable_and_keeps_missing_values():
    crosswalk = build_module_name_crosswalk(
        [_module(debug_description=None, container_title=None)],
        [{'start': BASE, 'end': BASE + SIZE}],
    )
    payload = json.loads(crosswalk.to_json())

    assert payload['records'][0]['module_stream_name'] == 'C:\\browser\\browsercore.dll'
    assert payload['records'][0]['debug_description'] is None
    assert payload['records'][0]['container_title'] is None
    assert payload['summary']['by_material'][DEBUG_DESCRIPTION]['missing'] == 1
    assert payload['summary']['by_material'][CONTAINER_TITLE]['missing'] == 1
