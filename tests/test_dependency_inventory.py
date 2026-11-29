import struct
import unittest
import uuid

import LnkParse3


LINK_CLSID = uuid.UUID("00021401-0000-0000-C000-000000000046").bytes_le

HAS_RELATIVE_PATH = 0x00000008
HAS_WORKING_DIR = 0x00000010
HAS_ICON_LOCATION = 0x00000040
IS_UNICODE = 0x00000080
HAS_EXP_STRING = 0x00000200
HAS_EXP_ICON = 0x00004000


def _string_data(text, unicode_strings):
    encoded = text.encode("utf-16le" if unicode_strings else "cp1252")
    return struct.pack("<H", len(text)) + encoded


def _location_block(signature, text):
    ansi = text.encode("cp1252") + b"\x00"
    unicode = text.encode("utf-16le") + b"\x00\x00"
    ansi = ansi.ljust(260, b"\x00")
    unicode = unicode.ljust(520, b"\x00")
    return struct.pack("<II", 0x00000314, signature) + ansi + unicode


def build_lnk(
    relative_path="C:\\Users\\alice\\AppData\\Local\\app.exe",
    working_directory=None,
    icon_location=None,
    environment_target=None,
    icon_environment_target=None,
):
    flags = IS_UNICODE | HAS_RELATIVE_PATH
    strings = [_string_data(relative_path, True)]

    if working_directory is not None:
        flags |= HAS_WORKING_DIR
        strings.append(_string_data(working_directory, True))

    if icon_location is not None:
        flags |= HAS_ICON_LOCATION
        strings.append(_string_data(icon_location, True))

    extras = []
    if environment_target is not None:
        flags |= HAS_EXP_STRING
        extras.append(_location_block(0xA0000001, environment_target))
    if icon_environment_target is not None:
        flags |= HAS_EXP_ICON
        extras.append(_location_block(0xA0000007, icon_environment_target))

    header = struct.pack(
        "<I16sIIQQQiiIHHII",
        0x0000004C,
        LINK_CLSID,
        flags,
        0x00000020,
        0,
        0,
        0,
        0,
        -1,
        1,
        0,
        0,
        0,
        0,
    )
    return header + b"".join(strings) + b"".join(extras) + b"\x00\x00\x00\x00"


class TestStaticDependencyInventory(unittest.TestCase):
    def _inventory(self, data):
        lnk = LnkParse3.lnk_file(indata=data)
        self.assertEqual(lnk.size, len(data))
        return lnk.static_dependency_inventory()

    def test_local_target_with_external_icon_separates_preview_and_execution(self):
        data = build_lnk(
            working_directory="C:\\Users\\alice\\AppData\\Local",
            icon_location="https://cdn.example.test/app.ico",
            environment_target="%APPDATA%\\app\\app.exe",
            icon_environment_target="%USERPROFILE%\\icons\\app.ico",
        )

        inventory = self._inventory(data)

        self.assertEqual(
            inventory["target"]["candidates"][0]["raw"],
            "C:\\Users\\alice\\AppData\\Local\\app.exe",
        )
        self.assertEqual(
            inventory["working_directory"]["candidates"][0]["raw"],
            "C:\\Users\\alice\\AppData\\Local",
        )
        self.assertEqual(
            inventory["target"]["candidates"][0]["reference"]["kind"], "local_absolute"
        )
        self.assertEqual(inventory["risk_evidence"]["execution"]["status"], "local")
        self.assertFalse(inventory["risk_evidence"]["execution"]["explicit_external_reference"])

        self.assertEqual(inventory["risk_evidence"]["preview"]["status"], "explicit_external")
        self.assertTrue(inventory["risk_evidence"]["preview"]["explicit_external_reference"])
        self.assertIn("preview-time", inventory["risk_evidence"]["preview"]["decision_basis"])
        self.assertIn("execution-time", inventory["risk_evidence"]["execution"]["decision_basis"])
        self.assertIn(
            "https://cdn.example.test/app.ico",
            [candidate["raw"] for candidate in inventory["icon"]["candidates"]],
        )
        self.assertIn(
            "https://cdn.example.test/app.ico",
            [candidate["raw"] for candidate in inventory["external_locations"]["candidates"]],
        )
        self.assertTrue(inventory["icon"]["contradictory"])

        preview_sources = {
            item["source"] for item in inventory["risk_evidence"]["preview"]["evidence"]
        }
        execution_sources = {
            item["source"] for item in inventory["risk_evidence"]["execution"]["evidence"]
        }
        self.assertNotEqual(preview_sources, execution_sources)
        self.assertTrue(preview_sources.isdisjoint(execution_sources))
        self.assertIn("string_data.working_directory", execution_sources)

    def test_environment_placeholders_are_retained_unresolved(self):
        data = build_lnk(
            icon_location="%USERPROFILE%\\icons\\app.ico",
            environment_target="%APPDATA%\\app\\app.exe",
        )

        inventory = self._inventory(data)

        self.assertFalse(inventory["analysis"]["environment_expanded"])
        self.assertFalse(inventory["analysis"]["network_paths_resolved"])
        icon_candidate = inventory["icon"]["candidates"][0]
        self.assertEqual(icon_candidate["raw"], "%USERPROFILE%\\icons\\app.ico")
        self.assertEqual(icon_candidate["reference"]["kind"], "environment_placeholder")
        self.assertEqual(icon_candidate["reference"]["environment_placeholders"], ["%USERPROFILE%"])
        self.assertEqual(icon_candidate["reference"]["external_reference"], "possible")
        self.assertEqual(inventory["risk_evidence"]["preview"]["status"], "possible_external")

        declarations = inventory["external_locations"]["candidates"]
        self.assertTrue(
            any(
                candidate["source"].startswith("extra.ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK")
                and candidate["raw"] == "%APPDATA%\\app\\app.exe"
                for candidate in declarations
            )
        )

    def test_missing_icon_fields_do_not_invent_an_icon_source(self):
        data = build_lnk(
            working_directory="C:\\Users\\alice\\AppData\\Local",
            environment_target="%APPDATA%\\app\\app.exe",
        )

        inventory = self._inventory(data)

        self.assertFalse(inventory["icon"]["present"])
        self.assertEqual(inventory["icon"]["candidates"], [])
        self.assertEqual(inventory["risk_evidence"]["preview"]["status"], "absent")
        self.assertFalse(inventory["risk_evidence"]["preview"]["explicit_external_reference"])
        self.assertEqual(inventory["risk_evidence"]["execution"]["status"], "local")
        self.assertIn("string_data.icon_location", inventory["icon"]["missing_sources"])
        self.assertIn(
            "extra.ICON_LOCATION_BLOCK.target_unicode", inventory["icon"]["missing_sources"]
        )


if __name__ == "__main__":
    unittest.main()
