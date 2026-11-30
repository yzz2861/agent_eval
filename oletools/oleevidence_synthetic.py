#!/usr/bin/env python
"""
Synthetic OLE/OOXML fixtures for oletools.oleevidence tests and demos.

The fixtures contain no Office code and are generated from ordinary bytes.
They deliberately place the same attachment in two independent chart parts so
the evidence report must keep two locations for one SHA-256 digest.
"""

from __future__ import print_function

import os
import struct
import zipfile


FREESECT = 0xFFFFFFFF
ENDOFCHAIN = 0xFFFFFFFE
FATSECT = 0xFFFFFFFD
NOSTREAM = 0xFFFFFFFF
SECTOR_SIZE = 512
MINI_SECTOR_SIZE = 64
MINI_STREAM_CUTOFF = 4096
OLE_MAGIC = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"


def make_ole10native(payload, filename="attachment.bin",
                     source_path="C:\\cases\\attachment.bin"):
    """Build a minimal \\x01Ole10Native stream around payload bytes."""
    header = struct.pack("<I", len(payload))
    header += struct.pack("<H", 2)
    header += filename.encode("latin-1", "replace") + b"\x00"
    header += source_path.encode("latin-1", "replace") + b"\x00"
    header += b"\x00" * 8
    header += b"C:\\cases\\temp\x00"
    header += struct.pack("<I", len(payload))
    return header + payload


def build_cfb(streams):
    """Build a small Compound File Binary file from {path_tuple: bytes}.

    This writer intentionally supports only what the synthetic fixtures need:
    version 3, 512-byte sectors, 64-byte mini sectors, nested storages and
    streams.  It is not a general-purpose CFB writer.
    """
    streams = dict((tuple(path), bytes(data)) for path, data in streams.items())

    storages = set()
    for path in streams:
        for length in range(1, len(path)):
            storages.add(path[:length])

    children = {(): []}
    for storage in storages:
        children.setdefault(storage, [])
    for path in sorted(storages, key=lambda item: (len(item), item)):
        children.setdefault(path[:-1], []).append(("storage", path, None))
    for path, data in streams.items():
        children.setdefault(path[:-1], []).append(("stream", path, data))

    for parent in list(children):
        seen = set()
        unique = []
        for item in children[parent]:
            if item[1] in seen:
                continue
            seen.add(item[1])
            unique.append(item)
        children[parent] = unique

    order = [()]

    def walk(parent):
        for _kind, path, _data in children.get(parent, []):
            order.append(path)
            walk(path)

    walk(())
    sid = dict((path, index) for index, path in enumerate(order))
    info = {}
    for path in order:
        if path == ():
            info[path] = ("root", (), b"")
        else:
            kind, _path, data = next(item for item in children[path[:-1]]
                                     if item[1] == path)
            info[path] = (kind, path, data or b"")

    mini_stream = bytearray()
    mini_fat = []
    large_streams = []
    starts = {}
    for path in order[1:]:
        kind, _path, data = info[path]
        if kind != "stream":
            starts[path] = ENDOFCHAIN
            continue
        if not data:
            starts[path] = ENDOFCHAIN
        elif len(data) < MINI_STREAM_CUTOFF:
            count = (len(data) + MINI_SECTOR_SIZE - 1) // MINI_SECTOR_SIZE
            start = len(mini_fat)
            starts[path] = start
            mini_stream.extend(data)
            mini_stream.extend(b"\x00" * (count * MINI_SECTOR_SIZE - len(data)))
            for index in range(count):
                mini_fat.append(start + index + 1 if index < count - 1
                                else ENDOFCHAIN)
        else:
            large_streams.append((path, data))
            starts[path] = None

    entry_count = len(order)
    directory_size = ((entry_count * 128 + SECTOR_SIZE - 1) // SECTOR_SIZE) * SECTOR_SIZE
    directory_sectors = directory_size // SECTOR_SIZE

    mini_fat_bytes = b""
    if mini_fat:
        mini_fat_bytes = b"".join(struct.pack("<I", item) for item in mini_fat)
        padding = (SECTOR_SIZE - len(mini_fat_bytes) % SECTOR_SIZE) % SECTOR_SIZE
        mini_fat_bytes += b"\xFF" * padding
    mini_fat_sectors = len(mini_fat_bytes) // SECTOR_SIZE

    mini_stream_bytes = bytes(mini_stream)
    mini_stream_sectors = ((len(mini_stream_bytes) + SECTOR_SIZE - 1) //
                           SECTOR_SIZE)
    large_sectors = sum((len(data) + SECTOR_SIZE - 1) // SECTOR_SIZE
                        for _path, data in large_streams)

    data_sectors = (directory_sectors + mini_fat_sectors +
                    mini_stream_sectors + large_sectors)
    fat_sectors = 1
    while fat_sectors * 128 < data_sectors + fat_sectors:
        fat_sectors += 1
    if fat_sectors > 109:
        raise ValueError("synthetic CFB is too large for a version-3 DIFAT")

    next_sector = fat_sectors
    directory_start = next_sector
    next_sector += directory_sectors
    mini_fat_start = next_sector if mini_fat_sectors else ENDOFCHAIN
    next_sector += mini_fat_sectors
    mini_stream_start = next_sector if mini_stream_sectors else ENDOFCHAIN
    next_sector += mini_stream_sectors
    for path, data in large_streams:
        starts[path] = next_sector
        next_sector += (len(data) + SECTOR_SIZE - 1) // SECTOR_SIZE

    fat = [FREESECT] * (fat_sectors * 128)
    for index in range(fat_sectors):
        fat[index] = FATSECT

    def mark_chain(start, count):
        for index in range(count):
            fat[start + index] = (start + index + 1 if index < count - 1
                                  else ENDOFCHAIN)

    mark_chain(directory_start, directory_sectors)
    if mini_fat_sectors:
        mark_chain(mini_fat_start, mini_fat_sectors)
    if mini_stream_sectors:
        mark_chain(mini_stream_start, mini_stream_sectors)
    for path, data in large_streams:
        count = (len(data) + SECTOR_SIZE - 1) // SECTOR_SIZE
        if count:
            mark_chain(starts[path], count)

    def pack_entry(name, entry_type, left, right, child, start, size):
        name_bytes = name.encode("utf-16le") + b"\x00\x00"
        if len(name_bytes) > 64:
            raise ValueError("OLE directory name too long: %r" % name)
        name_bytes = name_bytes.ljust(64, b"\x00")
        return struct.pack("<64sHBBIII16sIQQIQ", name_bytes,
                           len(name.encode("utf-16le")) + 2, entry_type, 1,
                           left, right, child, b"\x00" * 16, 0, 0, 0,
                           start, size)

    entries = []
    for path in order:
        if path == ():
            name = "Root Entry"
            entry_type = 5
            start = mini_stream_start
            size = len(mini_stream_bytes)
        else:
            kind, _path, data = info[path]
            name = path[-1]
            entry_type = 1 if kind == "storage" else 2
            start = starts[path]
            size = 0 if kind == "storage" else len(data)
        kids = children.get(path, [])
        child = sid[kids[0][1]] if kids else NOSTREAM
        entries.append([name, entry_type, NOSTREAM, NOSTREAM, child, start, size])

    for path in order:
        kids = children.get(path, [])
        for index, item in enumerate(kids):
            entries[sid[item[1]]][3] = (sid[kids[index + 1][1]]
                                        if index + 1 < len(kids) else NOSTREAM)

    directory = b"".join(pack_entry(*entry) for entry in entries)
    directory = directory.ljust(directory_size, b"\x00")

    header = bytearray(512)
    header[0:8] = OLE_MAGIC
    struct.pack_into("<HHHHHH", header, 24, 0x003E, 3, 0xFFFE, 9, 6, 0)
    struct.pack_into("<IIIIIIIIII", header, 36, 0, 0, fat_sectors,
                     directory_start, 0, MINI_STREAM_CUTOFF, mini_fat_start,
                     mini_fat_sectors, ENDOFCHAIN, 0)
    difat = list(range(fat_sectors)) + [FREESECT] * (109 - fat_sectors)
    struct.pack_into("<109I", header, 76, *difat)

    output = bytearray(header)
    output.extend(b"".join(struct.pack("<I", item) for item in fat))
    output.extend(directory)
    if mini_fat_sectors:
        output.extend(mini_fat_bytes)
    if mini_stream_sectors:
        padding = mini_stream_sectors * SECTOR_SIZE - len(mini_stream_bytes)
        output.extend(mini_stream_bytes)
        output.extend(b"\x00" * padding)
    for _path, data in large_streams:
        padding = ((len(data) + SECTOR_SIZE - 1) // SECTOR_SIZE) * SECTOR_SIZE - len(data)
        output.extend(data)
        output.extend(b"\x00" * padding)
    return bytes(output)


def build_attachment_ole(payload=None, package_payload=None):
    """Build the attachment that will be duplicated between charts."""
    if payload is None:
        payload = (b"%PDF-1.4\n"
                   b"% synthetic attachment, not a real PDF\n"
                   b"same bytes in both charts\n")
    if package_payload is None:
        package_payload = b"shared package payload v1\n"
    return build_cfb({
        ("Payload",): payload,
        ("ObjectPool", "Embedding", "\x01Ole10Native"):
            make_ole10native(package_payload,
                             filename="shared-package.bin",
                             source_path="C:\\cases\\shared-package.bin"),
        ("ObjectPool", "Embedding", "\x01CompObj"): b"synthetic-compobj",
    })


def build_two_chart_ole(path, attachment=None):
    """Write an OLE workbook with the same attachment in Chart1 and Chart2."""
    if attachment is None:
        attachment = build_attachment_ole()
    data = build_cfb({
        ("Workbook",): b"synthetic OLE workbook\n",
        ("Charts", "Chart1", "\x01Ole10Native"):
            make_ole10native(attachment, filename="chart1-attachment.ole",
                             source_path="C:\\cases\\chart1-attachment.ole"),
        ("Charts", "Chart2", "\x01Ole10Native"):
            make_ole10native(attachment, filename="chart2-attachment.ole",
                             source_path="C:\\cases\\chart2-attachment.ole"),
    })
    with open(path, "wb") as stream:
        stream.write(data)
    return path


def _relationship_xml(items):
    lines = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
             '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">']
    for rel_id, rel_type, target in items:
        lines.append('<Relationship Id="%s" Type="%s" Target="%s"/>' % (
            rel_id, rel_type, target))
    lines.append("</Relationships>")
    return "\n".join(lines).encode("utf-8")


REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"


def build_two_chart_xlsx(path, attachment=None):
    """Write a synthetic OOXML workbook with two charts and two copies."""
    if attachment is None:
        attachment = build_attachment_ole()

    content_types = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="bin" ContentType="application/vnd.openxmlformats-officedocument.oleObject"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
</Types>""".encode("utf-8")

    workbook = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="%s">
  <sheets><sheet name="Case" sheetId="1" r:id="rId3"/></sheets>
</workbook>""" % REL_NS

    chart_template = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:r="%s">
  <c:chart><c:plotArea><c:layout/></c:plotArea></c:chart>
  <c:userShapes r:id="rId1"/>
</c:chartSpace>""" % REL_NS

    drawing_template = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" xmlns:r="%s">
  <xdr:oneCellAnchor><xdr:from><xdr:col>0</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>0</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:from><xdr:ext cx="100" cy="100"/><xdr:graphicFrame><xdr:nvGraphicFramePr><xdr:cNvPr id="2" name="Object"/><xdr:cNvGraphicFramePr/></xdr:nvGraphicFramePr><xdr:xfrm/><a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.openxmlformats.org/presentationml/2006/ole"><ole:oleObject xmlns:ole="http://schemas.openxmlformats.org/presentationml/2006/ole" r:id="rId1"/></a:graphicData></a:graphic></xdr:graphicFrame><xdr:clientData/></xdr:oneCellAnchor>
</xdr:wsDr>""" % REL_NS

    chart1 = chart_template.replace("<c:chart>", "<c:chart><!-- chart 1 -->")
    chart2 = chart_template.replace("<c:chart>", "<c:chart><!-- chart 2 -->")
    drawing1 = drawing_template.replace("<xdr:wsDr ", '<xdr:wsDr data-synthetic="1" ')
    drawing2 = drawing_template.replace("<xdr:wsDr ", '<xdr:wsDr data-synthetic="2" ')

    worksheet = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData/>
</worksheet>"""

    members = [
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", _relationship_xml([
            ("rId1", REL_NS + "/officeDocument", "xl/workbook.xml")])),
        ("xl/workbook.xml", workbook.encode("utf-8")),
        ("xl/_rels/workbook.xml.rels", _relationship_xml([
            ("rId1", REL_NS + "/chart", "charts/chart1.xml"),
            ("rId2", REL_NS + "/chart", "charts/chart2.xml"),
            ("rId3", REL_NS + "/worksheet", "worksheets/sheet1.xml")])),
        ("xl/charts/chart1.xml", chart1.encode("utf-8")),
        ("xl/charts/chart2.xml", chart2.encode("utf-8")),
        ("xl/charts/_rels/chart1.xml.rels", _relationship_xml([
            ("rId1", REL_NS + "/drawing", "../drawings/drawing1.xml")])),
        ("xl/charts/_rels/chart2.xml.rels", _relationship_xml([
            ("rId1", REL_NS + "/drawing", "../drawings/drawing2.xml")])),
        ("xl/drawings/drawing1.xml", drawing1.encode("utf-8")),
        ("xl/drawings/drawing2.xml", drawing2.encode("utf-8")),
        ("xl/drawings/_rels/drawing1.xml.rels", _relationship_xml([
            ("rId1", REL_NS + "/oleObject", "../embeddings/oleObject1.bin")])),
        ("xl/drawings/_rels/drawing2.xml.rels", _relationship_xml([
            ("rId1", REL_NS + "/oleObject", "../embeddings/oleObject2.bin")])),
        ("xl/worksheets/sheet1.xml", worksheet.encode("utf-8")),
        ("xl/embeddings/oleObject1.bin", attachment),
        ("xl/embeddings/oleObject2.bin", attachment),
    ]

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in members:
            archive.writestr(name, data)
    return path


def build_demo_case(output_dir):
    """Create both synthetic formats and return their paths."""
    if not os.path.isdir(output_dir):
        os.makedirs(output_dir)
    attachment = build_attachment_ole()
    xlsx_path = os.path.join(output_dir, "synthetic-two-charts.xlsx")
    ole_path = os.path.join(output_dir, "synthetic-two-charts.ole")
    build_two_chart_xlsx(xlsx_path, attachment)
    build_two_chart_ole(ole_path, attachment)
    return {"xlsx": xlsx_path, "ole": ole_path, "attachment": attachment}
