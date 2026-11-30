import struct
import unittest

from export_test import PE_32, PE_64

import pefile


IMAGE_BASE = 0x400000
SECTION_RVA = 0x1000


def _create_import_and_delay_pe(delay_address_form="RVA"):
    """Build a PE32 with the same DLL in the import and delay import tables."""

    dos_header = bytearray(64)
    dos_header[0:2] = b"MZ"
    dos_header[60:64] = struct.pack("<I", 64)

    file_header = (
        struct.pack("<H", 0x014C)  # Machine = I386
        + struct.pack("<H", 1)  # NumberOfSections
        + struct.pack("<I", 0)  # TimeDateStamp
        + struct.pack("<I", 0)  # PointerToSymbolTable
        + struct.pack("<I", 0)  # NumberOfSymbols
        + struct.pack("<H", 0xE0)  # SizeOfOptionalHeader
        + struct.pack("<H", 0x0102)  # Characteristics
    )

    data_directories = bytearray(128)
    struct.pack_into("<II", data_directories, 1 * 8, 0x1100, 0x28)
    struct.pack_into("<II", data_directories, 13 * 8, 0x1140, 0x20)

    optional_header = (
        struct.pack("<H", 0x010B)  # Magic PE32
        + struct.pack("<BB", 14, 0)  # LinkerVersion
        + struct.pack("<I", 0x1000)  # SizeOfCode
        + struct.pack("<II", 0, 0)  # SizeOfInitializedData, SizeOfUninitializedData
        + struct.pack("<I", SECTION_RVA)  # AddressOfEntryPoint
        + struct.pack("<II", SECTION_RVA, 0)  # BaseOfCode, BaseOfData
        + struct.pack("<I", IMAGE_BASE)
        + struct.pack("<II", 0x1000, 0x200)  # SectionAlignment, FileAlignment
        + struct.pack("<HHHHHH", 6, 0, 0, 0, 6, 0)  # OS/Image/Subsystem versions
        + struct.pack("<I", 0)  # Win32VersionValue
        + struct.pack("<I", 0x2000)  # SizeOfImage
        + struct.pack("<I", 0x200)  # SizeOfHeaders
        + struct.pack("<I", 0)  # CheckSum
        + struct.pack("<H", 2)  # Subsystem GUI
        + struct.pack("<H", 0x8100)  # DllCharacteristics
        + struct.pack("<IIII", 0x100000, 0x1000, 0x100000, 0x1000)
        + struct.pack("<II", 0, 16)  # LoaderFlags, NumberOfRvaAndSizes
        + bytes(data_directories)
    )
    assert len(optional_header) == 0xE0

    section_header = (
        b".text\x00\x00\x00"
        + struct.pack("<I", 0x1000)  # VirtualSize
        + struct.pack("<I", SECTION_RVA)  # VirtualAddress
        + struct.pack("<I", 0x1000)  # SizeOfRawData
        + struct.pack("<I", 0x400)  # PointerToRawData
        + struct.pack("<IIHHI", 0, 0, 0, 0, 0x60000020)
    )

    headers = bytes(dos_header) + b"PE\x00\x00" + file_header + optional_header
    headers += section_header
    headers = headers.ljust(0x400, b"\x00")

    # A varied fill keeps the synthetic image from looking like a zero-filled
    # truncated file while the structures below overwrite the bytes they use.
    section_data = bytearray((bytes(range(1, 256)) + b"\x00") * 16)

    def put(rva, data):
        offset = rva - SECTION_RVA
        section_data[offset : offset + len(data)] = data

    think_name_rva = 0x11B0
    dll_name_rva = 0x11A0
    put(0x1120, b"\x00" * 0x20)  # End of the load-time import descriptors.
    put(0x1160, b"\x00" * 0x20)  # End of the delay import descriptors.
    put(0x1100, struct.pack("<IIIII", 0x1180, 0, 0, dll_name_rva, 0x1190))

    delay_gr_attrs = 1
    delay_name = dll_name_rva
    delay_phmod = 0x11E0
    delay_iat = 0x11D0
    delay_int = 0x11C0
    delay_bound_iat = 0x11F0
    delay_unload_iat = 0x1220
    delay_thunk = think_name_rva
    if delay_address_form == "VA":
        delay_gr_attrs = 0
        delay_name = IMAGE_BASE + dll_name_rva
        delay_phmod = IMAGE_BASE + 0x11E0
        delay_iat = IMAGE_BASE + 0x11D0
        delay_int = IMAGE_BASE + 0x11C0
        delay_bound_iat = IMAGE_BASE + 0x11F0
        delay_unload_iat = IMAGE_BASE + 0x1220
        delay_thunk = IMAGE_BASE + think_name_rva

    put(
        0x1140,
        struct.pack(
            "<IIIIIIII",
            delay_gr_attrs,
            delay_name,
            delay_phmod,
            delay_iat,
            delay_int,
            delay_bound_iat,
            delay_unload_iat,
            0,
        ),
    )
    put(dll_name_rva, b"same.dll\x00")
    put(think_name_rva, struct.pack("<H", 0) + b"Func\x00")
    put(0x1180, struct.pack("<II", think_name_rva, 0))
    put(0x1190, struct.pack("<II", think_name_rva, 0))
    put(0x11C0, struct.pack("<II", delay_thunk, 0))
    put(0x11D0, struct.pack("<II", delay_thunk, 0))

    return headers + bytes(section_data)


class TestImportReport(unittest.TestCase):
    def test_same_named_dependencies_keep_distinct_identities(self):
        pe = pefile.PE(data=_create_import_and_delay_pe())
        report = pe.get_import_report()

        self.assertEqual(len(report), 2)
        self.assertEqual(report[0]["dll"], b"same.dll")
        self.assertEqual(report[1]["dll"], b"same.dll")
        self.assertNotEqual(report[0]["identity"], report[1]["identity"])

        load_time = report[0]
        delay_load = report[1]
        self.assertEqual(load_time["load_kind"], "import")
        self.assertTrue(load_time["loaded_at_startup"])
        self.assertFalse(load_time["delay_load"])

        self.assertEqual(delay_load["load_kind"], "delay-import")
        self.assertFalse(delay_load["loaded_at_startup"])
        self.assertTrue(delay_load["delay_load"])

        self.assertEqual(load_time["imports"][0]["name"], b"Func")
        self.assertEqual(delay_load["imports"][0]["name"], b"Func")

    def test_delay_report_is_not_merged_into_load_time_imports(self):
        pe = pefile.PE(data=_create_import_and_delay_pe())
        dump = pe.dump_dict()

        self.assertEqual(len(dump["Imported symbols"]), 1)
        self.assertEqual(len(dump["Delay Imported symbols"]), 1)
        self.assertTrue(dump["Imported symbols"][0][0]["LoadedAtStartup"])
        self.assertFalse(dump["Delay Imported symbols"][0][0]["LoadedAtStartup"])
        self.assertEqual(len(dump["Imported dependencies"]), 2)

    def test_legacy_delay_fields_keep_declared_vas_and_effective_rvas(self):
        pe = pefile.PE(data=_create_import_and_delay_pe(delay_address_form="VA"))
        module = pe.DIRECTORY_ENTRY_DELAY_IMPORT[0]

        self.assertEqual(module.address_form, "VA")
        self.assertTrue(module.legacy_address_form)
        self.assertEqual(module.struct.szName, IMAGE_BASE + 0x11A0)
        self.assertEqual(module.struct.pIAT, IMAGE_BASE + 0x11D0)
        self.assertEqual(module.struct.pINT, IMAGE_BASE + 0x11C0)
        self.assertEqual(module.struct.phmod, IMAGE_BASE + 0x11E0)
        self.assertEqual(module.struct.pBoundIAT, IMAGE_BASE + 0x11F0)
        self.assertEqual(module.struct.pUnloadIAT, IMAGE_BASE + 0x1220)

        self.assertEqual(module.effective_struct.szName, 0x11A0)
        self.assertEqual(module.effective_struct.pIAT, 0x11D0)
        self.assertEqual(module.effective_struct.pINT, 0x11C0)
        self.assertEqual(module.effective_struct.phmod, 0x11E0)
        self.assertEqual(module.effective_struct.pBoundIAT, 0x11F0)
        self.assertEqual(module.effective_struct.pUnloadIAT, 0x1220)

        report = pe.get_import_report()
        delay_report = report[1]
        self.assertEqual(delay_report["address_form"], "VA")
        self.assertTrue(delay_report["legacy_address_form"])
        self.assertEqual(
            delay_report["declared_addresses"]["pIAT"], IMAGE_BASE + 0x11D0
        )
        self.assertEqual(delay_report["effective_addresses"]["pIAT"], 0x11D0)
        self.assertEqual(
            delay_report["declared_addresses"]["pUnloadIAT"],
            IMAGE_BASE + 0x1220,
        )
        self.assertEqual(
            delay_report["effective_addresses"]["pUnloadIAT"], 0x1220
        )
        self.assertEqual(
            delay_report["image_address_range"], (IMAGE_BASE, IMAGE_BASE + 0x2000)
        )
        self.assertEqual(
            delay_report["imports"][0]["declared_address"],
            IMAGE_BASE + 0x11B0,
        )
        self.assertEqual(delay_report["imports"][0]["address_form"], "VA")
        self.assertFalse(delay_report["loaded_at_startup"])


class TestImportRepetitionLimit(unittest.TestCase):
    def parse_repeated_imports(self, data, count, **options):
        with pefile.PE(data=bytes(data), fast_load=True, **options) as pe:
            size = 4 if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE else 8
            rva = pe.sections[0].VirtualAddress
            address = rva + 400
            table_data = address.to_bytes(size, "little") * count + bytes(size)
            self.assertTrue(pe.set_bytes_at_rva(rva, table_data))
            self.assertTrue(pe.set_bytes_at_rva(address, b"\x00\x00repeated_import\x00"))
            table = pe.get_import_table(rva)
            if table:
                self.assertTrue(all(entry.AddressOfData == address for entry in table))
            imports = pe.parse_imports(rva, rva, 0)
            self.assertEqual(len(imports), len(table))
            if imports:
                self.assertTrue(all(entry.name == b"repeated_import" for entry in imports))
            return imports

    def test_default_limit(self):
        for data in (PE_32, PE_64):
            with self.subTest(bits=32 if data is PE_32 else 64):
                self.assertEqual(len(self.parse_repeated_imports(data, 15)), 15)
                self.assertEqual(self.parse_repeated_imports(data, 19), [])

    def test_higher_limit(self):
        for data in (PE_32, PE_64):
            with self.subTest(bits=32 if data is PE_32 else 64):
                self.assertEqual(
                    len(self.parse_repeated_imports(data, 19, max_repeated_import_addresses=20)),
                    19,
                )
                self.assertEqual(
                    self.parse_repeated_imports(data, 21, max_repeated_import_addresses=20),
                    [],
                )

    def test_lower_limit(self):
        for data in (PE_32, PE_64):
            with self.subTest(bits=32 if data is PE_32 else 64):
                self.assertEqual(
                    self.parse_repeated_imports(data, 4, max_repeated_import_addresses=2),
                    [],
                )

    def test_limit_is_per_instance(self):
        for data in (PE_32, PE_64):
            self.assertEqual(
                len(self.parse_repeated_imports(data, 19, max_repeated_import_addresses=20)),
                19,
            )
            self.assertEqual(self.parse_repeated_imports(data, 19), [])


if __name__ == "__main__":
    unittest.main()
