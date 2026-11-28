from __future__ import annotations

import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

from defusedxml import ElementTree as ET

from dissect.eventlog.provenance import (
    map_xml_element,
    parse_xml_export,
    xml_event_elements,
    xml_event_to_collection,
)
from dissect.eventlog.utils import KeyValueCollection

if TYPE_CHECKING:
    from collections.abc import Iterator
    from xml.etree.ElementTree import Element

CHAR_TRANSLATION = {num: 48 + num for num in range(10)}


class WevtutilWrapper:
    path = None
    count = 0

    def __init__(self, path: str | Path):
        self.path = path

    def __iter__(self) -> Iterator[KeyValueCollection]:
        p = subprocess.Popen(
            ["wevtutil", "qe", "/lf:true", self.path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        p.stdin.close()

        buffer = ""

        for line in p.stdout:
            buffer += line

            if "</Event>" not in buffer:
                continue

            buffer = buffer.replace(" xmlns='http://schemas.microsoft.com/win/2004/08/events/event'", "")
            buffer = buffer.translate(CHAR_TRANSLATION)
            for character in [0xB, 0xC, 0xE, 0xF]:
                buffer = buffer.replace(chr(character), str(character))

            buffer = buffer.decode("windows-1252").encode("utf-8")

            try:
                element: Element = ET.fromstring(buffer)
            except ET.ParseError:
                buffer = ""
                continue

            result = KeyValueCollection()
            self.fullmap(element, [], result)

            yield result
            self.count += 1

            buffer = ""

    def fullmap(
        self, element: Element, path: list[Element], value_collection: KeyValueCollection
    ) -> KeyValueCollection:
        map_xml_element(element, path, value_collection, source=str(self.path))
        return value_collection

    def parse_event(self, element: Element) -> KeyValueCollection:
        """Parse one XML event element and attach field-level provenance."""
        return xml_event_to_collection(element, source=str(self.path))

    def field_dependencies(self, element: Element) -> dict[str, object]:
        """Return field dependencies for one XML event element."""
        return self.parse_event(element).field_dependencies

    @classmethod
    def parse_xml(cls, data: str | bytes) -> list[KeyValueCollection]:
        """Parse one or more XML events from an offline export."""
        return [xml_event_to_collection(element) for element in xml_event_elements(data)]

    @classmethod
    def from_export(cls, path: str | Path) -> list[KeyValueCollection]:
        """Parse an XML export file produced by ``wevtutil qe /f:xml``."""
        return [xml_event_to_collection(element, source=str(path)) for element in xml_event_elements(Path(path))]

    @classmethod
    def provenance(cls, data: str | bytes | Path) -> list[object]:
        """Return provenance-aware event objects for an XML export."""
        return list(parse_xml_export(data))
