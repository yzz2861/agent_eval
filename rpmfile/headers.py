"""
Created on Jan 10, 2014

@author: sean
"""

from __future__ import print_function, unicode_literals, absolute_import

import struct
import sys
from collections.abc import MutableMapping
from dataclasses import dataclass
from pprint import pprint

from .errors import RPMError

sigtags = {
    "headerimage": 61,
    "headersignatures": 62,
    "size": 1000,
    "lemd5_1": 1001,
    "pgp": 1002,
    "lemd5_2": 1003,
    "sigmd5": 1004,  # md5 in C code but collides with md5 here
    "gpg": 1005,
    "pgp5": 1006,
    "payloadsize": 1007,
    "reservedspace": 1008,
    "badsha1_1": 264,
    "badsha1_2": 265,
    "signature": 267,
    "rsaheader": 268,
    "md5": 269,  # sha1header in C code
    "longsigsize": 270,
    "longarchivesize": 271,
    "sha256": 273,
    "filesignatures": 274,
    "filesignaturelength": 275,
    "veritysignatures": 276,
    "veritysignaturealgo": 277,
}

tags = {
    "headerimage": 61,
    "headersignatures": 62,
    "headerimmutable": 63,
    "headerregions": 64,
    "headeri18ntable": 100,
    "sig_base": 256,
    "sigsize": 257,
    "siglemd5_1": 258,
    "sigpgp": 259,
    "siglemd5_2": 260,
    "sigmd5": 261,
    "siggpg": 262,
    "sigpgp5": 263,
    "badsha1_1": 264,
    "badsha1_2": 265,
    "pubkeys": 266,
    "signature": 267,  # dsaheader in C code
    "rsaheader": 268,
    "md5": 269,  # sha1header in C code
    "longsigsize": 270,
    "longarchivesize": 271,
    "sha256": 273,
    "veritysignatures": 276,
    "veritysignaturealgo": 277,
    "name": 1000,
    "version": 1001,
    "release": 1002,
    "serial": 1003,
    "summary": 1004,
    "description": 1005,
    "buildtime": 1006,
    "buildhost": 1007,
    "installtime": 1008,
    "size": 1009,
    "distribution": 1010,
    "vendor": 1011,
    "gif": 1012,
    "xpm": 1013,
    "copyright": 1014,
    "packager": 1015,
    "group": 1016,
    "changelog": 1017,
    "source": 1018,
    "patch": 1019,
    "url": 1020,
    "os": 1021,
    "arch": 1022,
    "prein": 1023,
    "postin": 1024,
    "preun": 1025,
    "postun": 1026,
    "oldfilenames": 1027,  # https://rpm.org/docs/4.19.x/manual/tags.html
    "filesizes": 1028,
    "filestates": 1029,
    "filemodes": 1030,
    "fileuids": 1031,
    "filegids": 1032,
    "filerdevs": 1033,
    "filemtimes": 1034,
    "filemd5s": 1035,
    "filelinktos": 1036,
    "fileflags": 1037,
    "root": 1038,
    "fileusername": 1039,
    "filegroupname": 1040,
    "exclude": 1041,
    "exclusive": 1042,
    "icon": 1043,
    "sourcerpm": 1044,
    "fileverifyflags": 1045,
    "archivesize": 1046,
    "provides": 1047,
    "requireflags": 1048,
    "requirename": 1049,
    "requireversion": 1050,
    "nosource": 1051,
    "nopatch": 1052,
    "conflictflags": 1053,
    "conflictname": 1054,
    "conflictversion": 1055,
    "defaultprefix": 1056,
    "buildroot": 1057,
    "installprefix": 1058,
    "excludearch": 1059,
    "excludeos": 1060,
    "exclusivearch": 1061,
    "exclusiveos": 1062,
    "autoreqprov": 1063,
    "rpmversion": 1064,
    "triggerscripts": 1065,
    "triggername": 1066,
    "triggerversion": 1067,
    "triggerflags": 1068,
    "triggerindex": 1069,
    "verifyscript": 1079,
    "changelogtime": 1080,
    "authors": 1081,
    "comments": 1082,
    "prereq": 1084,
    "preinprog": 1085,
    "postinprog": 1086,
    "preunprog": 1087,
    "postunprog": 1088,
    "buildarchs": 1089,
    "obsoletes": 1090,
    "verifyscriptprog": 1091,
    "triggerscriptprog": 1092,
    "docdir": 1093,
    "cookie": 1094,
    "filedevices": 1095,
    "fileinodes": 1096,
    "filelangs": 1097,
    "prefixes": 1098,
    "instprefixes": 1099,
    "triggerin": 1100,
    "triggerun": 1101,
    "triggerpostun": 1102,
    "autoreq": 1103,
    "autoprov": 1104,
    "capability": 1105,
    "sourcepackage": 1106,
    "oldorigfilenames": 1107,
    "buildprereq": 1108,
    "buildrequires": 1109,
    "buildconflicts": 1110,
    "buildmacros": 1111,
    "provideflags": 1112,
    "provideversion": 1113,
    "obsoleteflags": 1114,
    "obsoleteversion": 1115,
    "dirindexes": 1116,
    "basenames": 1117,
    "dirnames": 1118,
    "origdirindexes": 1119,
    "origbasenames": 1120,
    "origdirnames": 1121,
    "optflags": 1122,
    "disturl": 1123,
    "archive_format": 1124,
    "archive_compression": 1125,
    "payloadflags": 1126,
    "installcolor": 1127,
    "installtid": 1128,
    "removetid": 1129,
    "rhnplatform": 1131,
    "target": 1132,
    "patchesname": 1133,
    "patchesflags": 1134,
    "patchesversion": 1135,
    "cachectime": 1136,
    "cachepkgpath": 1137,
    "cachepkgsize": 1138,
    "cachepkgmtime": 1139,
    "filecolors": 1140,
    "fileclass": 1141,
    "classdict": 1142,
    "filedependsx": 1143,
    "filedependsn": 1144,
    "dependsdict": 1145,
    "sourcepkgid": 1146,
    "filecontexts": 1147,
    "fscontexts": 1148,
    "recontexts": 1149,
    "policies": 1150,
    "pretrans": 1151,
    "posttrans": 1152,
    "pretransprog": 1153,
    "posttransprog": 1154,
    "disttag": 1155,
    "oldsuggestsname": 1156,
    "oldsuggestsversion": 1157,
    "oldsuggestsflags": 1158,
    "oldenhancesname": 1159,
    "oldenhancesversion": 1160,
    "oldenhancesflags": 1161,
    "priority": 1162,
    "cvsid": 1163,
    "blinkpkgid": 1164,
    "blinkhdrid": 1165,
    "blinknevra": 1166,
    "flinkpkgid": 1167,
    "flinkhdrid": 1168,
    "flinknevra": 1169,
    "packageorigin": 1170,
    "triggerprein": 1171,
    "buildsuggests": 1172,
    "buildenhances": 1173,
    "scriptstates": 1174,
    "scriptmetrics": 1175,
    "buildcpuclock": 1176,
    "filedigestalgos": 1177,
    "variants": 1178,
    "xmajor": 1179,
    "xminor": 1180,
    "repotag": 1181,
    "keywords": 1182,
    "buildplatforms": 1183,
    "packagecolor": 1184,
    "packageprefcolor": 1185,
    "xattrsdict": 1186,
    "filexattrsx": 1187,
    "depattrsdict": 1188,
    "conflictattrsx": 1189,
    "obsoleteattrsx": 1190,
    "provideattrsx": 1191,
    "requireattrsx": 1192,
    "buildprovides": 1193,
    "buildobsoletes": 1194,
    "dbinstance": 1195,
    "nvra": 1196,
    "filenames": 5000,
    "fileprovide": 5001,
    "filerequire": 5002,
    "fsnames": 5003,
    "fssizes": 5004,
    "triggerconds": 5005,
    "triggertype": 5006,
    "origfilenames": 5007,
    "longfilesizes": 5008,
    "longsize": 5009,
    "filecaps": 5010,
    "filedigestalgo": 5011,
    "bugurl": 5012,
    "evr": 5013,
    "nvr": 5014,
    "nevr": 5015,
    "nevra": 5016,
    "headercolor": 5017,
    "verbose": 5018,
    "epochnum": 5019,
    "preinflags": 5020,
    "postinflags": 5021,
    "preunflags": 5022,
    "postunflags": 5023,
    "pretransflags": 5024,
    "posttransflags": 5025,
    "verifyscriptflags": 5026,
    "triggerscriptflags": 5027,
    "collections": 5029,
    "policynames": 5030,
    "policytypes": 5031,
    "policytypesindexes": 5032,
    "policyflags": 5033,
    "vcs": 5034,
    "ordername": 5035,
    "orderversion": 5036,
    "orderflags": 5037,
    "mssfmanifest": 5038,
    "mssfdomain": 5039,
    "instfilenames": 5040,
    "requirenevrs": 5041,
    "providenevrs": 5042,
    "obsoletenevrs": 5043,
    "conflictnevrs": 5044,
    "filenlinks": 5045,
    "recommendname": 5046,
    "recommendversion": 5047,
    "recommendflags": 5048,
    "suggestname": 5049,
    "suggestversion": 5050,
    "suggestflags": 5051,
    "supplementname": 5052,
    "supplementversion": 5053,
    "supplementflags": 5054,
    "enhancename": 5055,
    "enhanceversion": 5056,
    "enhanceflags": 5057,
    "recommendnevrs": 5058,
    "suggestnevrs": 5059,
    "supplementnevrs": 5060,
    "enhancenevrs": 5061,
    "encoding": 5062,
    "filetriggerin": 5063,
    "filetriggerun": 5064,
    "filetriggerpostun": 5065,
    "filetriggerscripts": 5066,
    "filetriggerscriptprog": 5067,
    "filetriggerscriptflags": 5068,
    "filetriggername": 5069,
    "filetriggerindex": 5070,
    "filetriggerversion": 5071,
    "filetriggerflags": 5072,
    "transfiletriggerin": 5073,
    "transfiletriggerun": 5074,
    "transfiletriggerpostun": 5075,
    "transfiletriggerscripts": 5076,
    "transfiletriggerscriptprog": 5077,
    "transfiletriggerscriptflags": 5078,
    "transfiletriggername": 5079,
    "transfiletriggerindex": 5080,
    "transfiletriggerversion": 5081,
    "transfiletriggerflags": 5082,
    "removepathpostfixes": 5083,
    "filetriggerpriorities": 5084,
    "transfiletriggerpriorities": 5085,
    "filetriggerconds": 5086,
    "filetriggertype": 5087,
    "transfiletriggerconds": 5088,
    "transfiletriggertype": 5089,
    "filesignatures": 5090,
    "filesignaturelength": 5091,
    "payloaddigest": 5092,
    "payloaddigestalgo": 5093,
    "autoinstalled": 5094,
    "identity": 5095,
    "modularitylabel": 5096,
    "payloaddigestalt": 5097,
    "archsuffix": 5098,
    "spec": 5099,
    "translationurl": 5100,
    "upstreamreleases": 5101,
    "loaddigestalt": 5097,
    "upstreamleases": 5101,
    "sourcelicense": 5102,
    "preuntrans": 5103,
    "postuntrans": 5104,
    "preuntransprog": 5105,
    "postuntransprog": 5106,
    "preuntransflags": 5107,
    "postuntransflags": 5108,
    "sysusers": 5109,
}

rtags = dict([(value, key) for (key, value) in tags.items()])
rsigtags = dict([(value, key) for (key, value) in sigtags.items()])

RPMTAG_HEADERI18NTABLE = 100
RPMTAG_SUMMARY = 1004
RPMTAG_DESCRIPTION = 1005
DEFAULT_ORIGINAL_LANGUAGE = b"C"


@dataclass(frozen=True)
class HeaderLocation:
    tag: int
    tag_name: str
    header_start: int
    header_end: int
    store_start: int
    store_end: int
    entry_offset: int
    entry_count: int
    data_start: int
    data_end: int
    value_offset: int | None = None
    value_size: int | None = None

    @property
    def value_start(self):
        if self.value_offset is None:
            return None
        return self.store_start + self.value_offset

    @property
    def value_end(self):
        if self.value_offset is None or self.value_size is None:
            return None
        return self.store_start + self.value_offset + self.value_size

    def as_dict(self):
        return {
            "tag": self.tag,
            "tag_name": self.tag_name,
            "header_start": self.header_start,
            "header_end": self.header_end,
            "store_start": self.store_start,
            "store_end": self.store_end,
            "entry_offset": self.entry_offset,
            "entry_count": self.entry_count,
            "data_start": self.data_start,
            "data_end": self.data_end,
            "value_offset": self.value_offset,
            "value_size": self.value_size,
            "value_start": self.value_start,
            "value_end": self.value_end,
        }


@dataclass(frozen=True)
class LocalizedHeader:
    tag: int
    tag_name: str
    value: bytes | None
    language: bytes | None
    original_value: bytes | None
    original_language: bytes | None
    requested_languages: tuple[bytes, ...]
    fallback_languages: tuple[bytes, ...]
    translations: dict[bytes, bytes]
    unconfirmed_languages: tuple[bytes | None, ...]
    location: HeaderLocation

    @property
    def is_original(self):
        return self.language is not None and self.language == self.original_language

    @property
    def confirmed_languages(self):
        return tuple(self.translations)

    @property
    def title(self):
        return self.value

    @property
    def available_translations(self):
        return self.translations

    @property
    def languages(self):
        return tuple(self.translations) + self.unconfirmed_languages

    def as_dict(self):
        return {
            "tag": self.tag,
            "tag_name": self.tag_name,
            "value": self.value,
            "language": self.language,
            "original_value": self.original_value,
            "original_language": self.original_language,
            "requested_languages": self.requested_languages,
            "fallback_languages": self.fallback_languages,
            "translations": self.translations,
            "unconfirmed_languages": self.unconfirmed_languages,
            "location": self.location.as_dict(),
        }


@dataclass(frozen=True)
class _HeaderEntry:
    tag: int
    key: str
    type: int
    offset: int
    count: int


def _as_bytes(value):
    if value is None:
        return None
    if isinstance(value, str):
        return value.encode()
    return value


def _language_tuple(value):
    if value is None:
        return ()
    if isinstance(value, (bytes, str)):
        value = (value,)
    return tuple(item for item in (_as_bytes(candidate) for candidate in value) if item)


def _split_strings(data, count):
    values = []
    complete = []
    position = 0
    for _ in range(count):
        end = data.find(b"\x00", position)
        if end < 0:
            if position < len(data):
                values.append(data[position:])
                complete.append(False)
            else:
                values.append(None)
                complete.append(False)
            break
        values.append(data[position:end])
        complete.append(True)
        position = end + 1

    while len(values) < count:
        values.append(None)
        complete.append(False)
    return values, tuple(complete)


class LazyHeaders(MutableMapping):
    def __init__(
        self, fileobj, header_range, store_start, store_end, entries, tag_names
    ):
        self._fileobj = fileobj
        self._header_range = header_range
        self._store_start = store_start
        self._store_end = store_end
        self._entries = entries
        self._tag_names = tag_names
        self._cache = {}
        self._data_cache = {}

    @property
    def header_range(self):
        return self._header_range

    @property
    def store_start(self):
        return self._store_start

    @property
    def store_end(self):
        return self._store_end

    def __getitem__(self, key):
        if key not in self._cache:
            self._cache[key] = self._load_value(self._entries[key])
        return self._cache[key]

    def __setitem__(self, key, value):
        self._entries[key] = value
        self._cache[key] = value
        self._data_cache.pop(key, None)

    def __delitem__(self, key):
        del self._entries[key]
        self._cache.pop(key, None)
        self._data_cache.pop(key, None)

    def __iter__(self):
        return iter(self._entries)

    def __len__(self):
        return len(self._entries)

    def get_entry(self, key):
        if isinstance(key, int):
            key = self._tag_names.get(key, key)
        return self._entries[key]

    def location(self, key, value_index=None):
        if isinstance(key, int):
            key = self._tag_names.get(key, key)
        entry = self._entries[key]
        data_end_offset = self._location_end_offset(entry)
        value_offset = entry.offset
        value_size = None
        if entry.type in (6, 8, 9) and value_index is not None:
            data, data_end_offset = self._read_entry_data(entry)
            values, complete = _split_strings(data, value_index + 1)
            if complete[value_index]:
                position = 0
                for current_index, value in enumerate(values[: value_index + 1]):
                    if current_index == value_index:
                        value_offset = entry.offset + position
                        value_size = len(value)
                    position += len(value) + 1
        elif entry.type in (6, 8, 9):
            value_size = data_end_offset - entry.offset
        else:
            value_size = data_end_offset - entry.offset

        return HeaderLocation(
            entry.tag,
            entry.key,
            self._header_range[0],
            self._header_range[1],
            self._store_start,
            self._store_end,
            entry.offset,
            entry.count,
            self._store_start + entry.offset,
            self._store_start + data_end_offset,
            value_offset,
            value_size,
        )

    def _entry_end_offset(self, entry):
        if entry.type in (3, 4):
            return entry.offset + entry.count * (2 if entry.type == 3 else 4)
        if entry.type == 7:
            return entry.offset + entry.count
        later_offsets = [
            candidate.offset
            for candidate in self._entries.values()
            if candidate.offset > entry.offset
        ]
        if later_offsets:
            return min(later_offsets)
        return self._store_end - self._store_start

    def _location_end_offset(self, entry):
        if entry.type == 7:
            return entry.offset + entry.count
        return self._entry_end_offset(entry)

    def _read_string_data(self, entry, max_end=None):
        limit = self._entry_end_offset(entry)
        if max_end is not None:
            limit = min(limit, max_end)
        data_start = self._store_start + entry.offset
        self._fileobj.seek(data_start)
        read_size = limit - entry.offset
        if read_size < 0:
            raise RPMError("out of range")
        if read_size == 0 and entry.count > 0:
            raise RPMError("out of range")
        data = self._fileobj.read(read_size)
        if len(data) > read_size:
            data = data[:read_size]
        position = 0
        for _ in range(entry.count):
            end = data.find(b"\x00", position)
            if end < 0:
                return data, limit
            position = end + 1
        return data[:position], entry.offset + position

    def read_string_array(self, key):
        if isinstance(key, int):
            key = self._tag_names.get(key, key)
        entry = self._entries[key]
        data, _ = self._read_entry_data(entry)
        values, complete = _split_strings(data, entry.count)
        return values, complete

    def read_languages(self):
        values, complete = self.read_string_array("headeri18ntable")
        return tuple(
            value for value, is_complete in zip(values, complete) if is_complete
        )

    read_language_list = read_languages

    def language_names(self):
        values, _ = self.read_string_array("headeri18ntable")
        return values

    def read_i18n(
        self,
        key,
        languages=None,
        fallback_languages=None,
        original_language=DEFAULT_ORIGINAL_LANGUAGE,
    ):
        requested = _language_tuple(languages)
        fallback = _language_tuple(fallback_languages)
        original_language = _as_bytes(original_language)
        language_entry = self.get_entry(RPMTAG_HEADERI18NTABLE)
        language_data, _ = self._read_entry_data(language_entry)
        language_names, language_complete = _split_strings(
            language_data, language_entry.count
        )
        language_count = language_entry.count

        entry = self.get_entry(key)
        translation_data, _ = self._read_entry_data(entry)
        translation_values, translation_complete = _split_strings(
            translation_data, entry.count
        )

        translations = {}
        unconfirmed = []
        for index, language in enumerate(language_names):
            if language is None or not language_complete[index]:
                unconfirmed.append(language)
                continue
            if index >= len(translation_complete) or not translation_complete[index]:
                unconfirmed.append(language)
                continue
            translations[language] = translation_values[index]

        if len(language_names) < language_count:
            unconfirmed.extend([None] * (language_count - len(language_names)))

        if len(translation_values) > len(language_names):
            unconfirmed.extend(
                b"#%d" % index
                for index in range(len(language_names), len(translation_values))
            )

        if original_language in language_names:
            original_index = language_names.index(original_language)
        elif language_names:
            original_index = 0
            original_language = language_names[0]
        else:
            original_index = None
            original_language = None

        original_value = None
        if original_index is not None and original_index < len(translation_values):
            original_value = translation_values[original_index]
        if original_language not in translations:
            original_value = None

        candidates = requested + fallback
        if original_language is not None:
            candidates += (original_language,)
        selected_language = next(
            (language for language in candidates if language in translations), None
        )
        selected_value = (
            translations.get(selected_language) if selected_language else None
        )
        selected_index = (
            language_names.index(selected_language)
            if selected_language in language_names
            else None
        )
        location = self.location(key, selected_index)

        return LocalizedHeader(
            entry.tag,
            entry.key,
            selected_value,
            selected_language,
            original_value,
            original_language,
            requested,
            fallback,
            translations,
            tuple(unconfirmed),
            location,
        )

    def _load_value(self, entry):
        data, _ = self._read_entry_data(entry)
        if entry.type == 3:
            end = 2 * entry.count
            values = struct.unpack(b"!" + b"H" * entry.count, data[:end])
            return values[0] if entry.count == 1 else values
        if entry.type == 4:
            end = 4 * entry.count
            values = struct.unpack(b"!" + b"I" * entry.count, data[:end])
            return values[0] if entry.count == 1 else values
        if entry.type == 6:
            return _split_strings(data, 1)[0][0]
        if entry.type == 7:
            return data[: entry.count]
        if entry.type == 8:
            return _split_strings(data, entry.count)[0]
        if entry.type == 9:
            return _split_strings(data, entry.count)[0][0]
        return "could not extract %s" % entry.type

    def _read_entry_data(self, entry):
        cache_key = entry.key
        if cache_key in self._data_cache:
            return self._data_cache[cache_key]
        data_start = self._store_start + entry.offset
        if entry.type in (3, 4):
            width = 2 if entry.type == 3 else 4
            size = width * entry.count
        elif entry.type == 7:
            size = entry.count
        elif entry.type in (6, 8, 9):
            return self._read_string_data(
                entry, self._store_end - self._store_start
            )
        else:
            size = self._entry_end_offset(entry) - entry.offset

        end = data_start + size
        if data_start < self._store_start or size < 0:
            raise RPMError("out of range")
        if end > self._store_end:
            raise RPMError("out of range")
        self._fileobj.seek(data_start)
        data = self._fileobj.read(size)
        if len(data) != size:
            raise RPMError("unexpected end of header store")
        result = data, entry.offset + size
        self._data_cache[cache_key] = result
        return result


class RPMHeaders(MutableMapping):
    def __init__(self, signature_headers, main_headers):
        self._signature_headers = signature_headers
        self._main_headers = main_headers

    def _headers_for(self, key):
        if isinstance(key, int):
            main_key = self._main_headers._tag_names.get(key)
            if main_key in self._main_headers._entries:
                return self._main_headers
            signature_key = self._signature_headers._tag_names.get(key)
            if signature_key in self._signature_headers._entries:
                return self._signature_headers
            raise KeyError(key)
        if key in self._main_headers._entries:
            return self._main_headers
        if key in self._signature_headers._entries:
            return self._signature_headers
        raise KeyError(key)

    def __getitem__(self, key):
        return self._headers_for(key)[key]

    def __setitem__(self, key, value):
        self._main_headers[key] = value

    def __delitem__(self, key):
        target = self._headers_for(key)
        del target[key]

    def get_entry(self, key):
        return self._headers_for(key).get_entry(key)

    @property
    def main_headers(self):
        return self._main_headers

    @property
    def signature_headers(self):
        return self._signature_headers

    def __iter__(self):
        keys = set(self._signature_headers)
        keys.update(self._main_headers)
        return iter(keys)

    def __len__(self):
        return len(set(self._signature_headers).union(self._main_headers))

    @property
    def store_start(self):
        return self._main_headers.store_start

    @property
    def store_end(self):
        return self._main_headers.store_end

    def read_i18n(self, *args, **kwargs):
        return self._main_headers.read_i18n(*args, **kwargs)

    def read_string_array(self, *args, **kwargs):
        return self._main_headers.read_string_array(*args, **kwargs)

    def read_languages(self):
        return self._main_headers.read_languages()

    read_language_list = read_languages

    def language_names(self):
        return self._main_headers.language_names()

    def location(self, *args, **kwargs):
        return self._headers_for(args[0]).location(*args, **kwargs)


def extract_string(offset, count, store):
    if count > 1:
        return extract_array(offset, count, store)
    assert count == 1
    idx = store[offset:].index(b"\x00")
    end = offset + idx
    if len(store) < end:
        raise RPMError("out of range")
    return store[offset:end]


def extract_i18nstring(offset, count, store):
    # rpm string header entries can have multiple versions, one for each locale.
    # the locale names are defined in the i18n table header entry. For the sake of
    # simplicity, take only one locale to use
    values, _ = _split_strings(store[offset:], count)
    return values[0]


def extract_array(offset, count, store):
    return store[offset:].split(b"\x00", count)[:-1]


def extract_bin(offset, count, store):
    end = offset + count
    if len(store) < end:
        raise RPMError("out of range")
    return store[offset:end]


def extract_int32(offset, count, store):
    end = offset + 4 * count
    if len(store) < end:
        raise RPMError("out of range")
    values = struct.unpack(b"!" + b"I" * count, store[offset:end])
    if count == 1:
        values = values[0]
    return values


def extract_int16(offset, count, store):
    end = offset + 2 * count
    if len(store) < end:
        raise RPMError("out of range")
    values = struct.unpack(b"!" + b"H" * count, store[offset:end])
    if count == 1:
        values = values[0]
    return values


ty_map = {
    3: extract_int16,
    4: extract_int32,
    6: extract_string,
    7: extract_bin,
    8: extract_array,
    9: extract_i18nstring,
}


def extract_data(ty, offset, count, store):
    extract = ty_map.get(ty)
    if extract:
        return extract(offset, count, store)
    else:
        return "could not extract %s" % ty


def _readheader(fileobj, is_signature):
    char = fileobj.read(1)
    while char != b"\x8e":
        char = fileobj.read(1)

        if char is None or char == b"":
            raise RPMError("reached end of file without finding magic char \x8e")

    magic = b"\x8e" + fileobj.read(2)
    from binascii import hexlify

    assert hexlify(magic) == b"8eade8", hexlify(magic)
    version = ord(fileobj.read(1))

    header_start = fileobj.tell() - 4  # -4 for magic

    _ = fileobj.read(4)

    (num_entries,) = struct.unpack(b"!i", fileobj.read(4))
    (header_structure_size,) = struct.unpack(b"!i", fileobj.read(4))
    if num_entries < 0 or header_structure_size < 0:
        raise RPMError("invalid header size")
    if num_entries > 1024 * 1024:
        raise RPMError("out of range")

    header = struct.Struct(b"!iiii")

    entries = {}
    tagsdict = rsigtags if is_signature else rtags
    for _ in range(num_entries):
        tag, ty, offset, count = header.unpack(fileobj.read(header.size))
        if count < 0 or not 0 <= offset:
            raise RPMError("offset overhead")
        if header_structure_size > 1024 * 1024 and offset >= header_structure_size:
            raise RPMError("out of range")
        key = tagsdict.get(tag, tag)
        entries[key] = _HeaderEntry(tag, key, ty, offset, count)

    store_start = fileobj.tell()
    store_end = store_start + header_structure_size
    header_end = store_end
    headers = LazyHeaders(
        fileobj,
        (header_start, header_end),
        store_start,
        store_end,
        entries,
        tagsdict,
    )
    return headers.header_range, headers


def get_headers(fileobj):
    lead = struct.Struct(b"!4sBBhh66shh16s")
    fileobj.read(lead.size)

    # signature header
    first_range, first_headers = _readheader(fileobj, True)
    # main header
    second_range, second_headers = _readheader(fileobj, False)

    headers = RPMHeaders(first_headers, second_headers)

    return second_range, headers


def main():
    with open(sys.argv[1]) as fileobj:
        headers = get_headers(fileobj)
        pprint(headers)


if __name__ == "__main__":
    main()
