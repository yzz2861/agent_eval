#!/usr/bin/python
#    This file is part of python-evtx.
#
#   Copyright 2012, 2013 Willi Ballenthin <william.ballenthin@mandiant.com>
#                    while at Mandiant <http://www.mandiant.com>
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
from __future__ import absolute_import

import datetime
import re
import xml.sax.saxutils
import xml.etree.ElementTree

import Evtx.Nodes as e_nodes

XML_HEADER = '<?xml version="1.1" encoding="utf-8" standalone="yes" ?>\n'
EVENT_XML_NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"


class UnexpectedElementException(Exception):
    def __init__(self, msg):
        super(UnexpectedElementException, self).__init__(msg)


# ref: https://www.w3.org/TR/xml11/#charsets
RESTRICTED_CHARS = re.compile("[\x01-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f]")


def escape_attr(s):
    """
    escape the given string such that it can be placed in an XML attribute, like:

        <foo bar='$value'>

    Args:
      s (str): the string to escape.

    Returns:
      str: the escaped string.
    """
    esc = xml.sax.saxutils.quoteattr(s)
    esc = esc.encode("ascii", "xmlcharrefreplace").decode("ascii")
    esc = RESTRICTED_CHARS.sub("", esc)
    return esc


def escape_value(s):
    """
    escape the given string such that it can be placed in an XML value location, like:

        <foo>
          $value
        </foo>

    Args:
      s (str): the string to escape.

    Returns:
      str: the escaped string.
    """
    esc = xml.sax.saxutils.escape(s)
    esc = esc.encode("ascii", "xmlcharrefreplace").decode("ascii")
    esc = RESTRICTED_CHARS.sub("", esc)
    return esc


# ref: https://www.w3.org/TR/xml/#NT-NameStartChar
# but we are going to require a even stricter subset.
NAME_PATTERN = re.compile(r"[a-zA-Z_][a-zA-Z_\-]*")


def validate_name(s):
    """
    ensure the given name can be used as an XML entity name, such as tag or attribute name.

    Args:
      s (str): the string to validate.

    Raises:
      RuntimeError: if the string is not suitable to be an XML name.
    """
    if not NAME_PATTERN.match(s):
        raise RuntimeError("invalid xml name: %s" % (s))
    return s


def render_root_node_with_subs(root_node, subs):
    """
    render the given root node using the given substitutions into XML.

    Args:
      root_node (e_nodes.RootNode): the node to render.
      subs (list[str]): the substitutions that maybe included in the XML.

    Returns:
      str: the rendered XML document.
    """

    def rec(node, acc):
        if isinstance(node, e_nodes.EndOfStreamNode):
            pass  # intended
        elif isinstance(node, e_nodes.OpenStartElementNode):
            acc.append("<")
            acc.append(node.tag_name())
            for child in node.children():
                if isinstance(child, e_nodes.AttributeNode):
                    acc.append(" ")
                    acc.append(validate_name(child.attribute_name().string()))
                    acc.append('="')
                    # TODO: should use xml.sax.saxutils.quoteattr here
                    # but to do so, we'd need to ensure we're not double-quoting this value.
                    rec(child.attribute_value(), acc)
                    acc.append('"')
            acc.append(">")
            for child in node.children():
                rec(child, acc)
            acc.append("</")
            acc.append(validate_name(node.tag_name()))
            acc.append(">\n")
        elif isinstance(node, e_nodes.CloseStartElementNode):
            pass  # intended
        elif isinstance(node, e_nodes.CloseEmptyElementNode):
            pass  # intended
        elif isinstance(node, e_nodes.CloseElementNode):
            pass  # intended
        elif isinstance(node, e_nodes.ValueNode):
            acc.append(escape_value(node.children()[0].string()))
        elif isinstance(node, e_nodes.AttributeNode):
            pass  # intended
        elif isinstance(node, e_nodes.CDataSectionNode):
            acc.append("<![CDATA[")
            # TODO: is this correct escaping???
            acc.append(escape_value(node.cdata()))
            acc.append("]]>")
        elif isinstance(node, e_nodes.EntityReferenceNode):
            acc.append(escape_value(node.entity_reference()))
        elif isinstance(node, e_nodes.ProcessingInstructionTargetNode):
            acc.append(escape_value(node.processing_instruction_target()))
        elif isinstance(node, e_nodes.ProcessingInstructionDataNode):
            acc.append(escape_value(node.string()))
        elif isinstance(node, e_nodes.TemplateInstanceNode):
            raise UnexpectedElementException("TemplateInstanceNode")
        elif isinstance(node, e_nodes.NormalSubstitutionNode):
            sub = subs[node.index()]

            if isinstance(sub, e_nodes.BXmlTypeNode):
                sub = render_root_node(sub.root())
            else:
                sub = escape_value(sub.string())

            acc.append(sub)
        elif isinstance(node, e_nodes.ConditionalSubstitutionNode):
            sub = subs[node.index()]

            if isinstance(sub, e_nodes.BXmlTypeNode):
                sub = render_root_node(sub.root())
            else:
                sub = escape_value(sub.string())

            acc.append(sub)
        elif isinstance(node, e_nodes.StreamStartNode):
            pass  # intended

    acc = []
    for c in root_node.template().children():
        rec(c, acc)
    return "".join(acc)


def render_root_node(root_node):
    subs = []
    for sub in root_node.substitutions():
        if isinstance(sub, str):
            raise RuntimeError("string sub?")

        if sub is None:
            raise RuntimeError("null sub?")

        subs.append(sub)

    return render_root_node_with_subs(root_node, subs)


def evtx_record_xml_view(record, cache=None):
    """
    render the given record into an XML document.

    Args:
      record (Evtx.Record): the record to render.

    Returns:
      str: the rendered XML document.
    """
    return render_root_node(record.root())


def evtx_chunk_xml_view(chunk):
    """
    Generate XML representations of the records in an EVTX chunk.

    Does not include the XML <?xml... header.
    Records are ordered by chunk.records()

    Args:
      chunk (Evtx.Chunk): the chunk to render.

    Yields:
      tuple[str, Evtx.Record]: the rendered XML document and the raw record.
    """
    for record in chunk.records():
        record_str = evtx_record_xml_view(record)
        yield record_str, record


def evtx_file_xml_view(file_header):
    """
    Generate XML representations of the records in an EVTX file.

    Does not include the XML <?xml... header.
    Records are ordered by file_header.chunks(), and then by chunk.records()

    Args:
      chunk (Evtx.FileHeader): the file header to render.

    Yields:
      tuple[str, Evtx.Record]: the rendered XML document and the raw record.
    """
    for chunk in file_header.chunks():
        for record in chunk.records():
            record_str = evtx_record_xml_view(record)
            yield record_str, record


def _isoformat(value):
    if value is None:
        return None
    return value.isoformat()


def _find_event_text(element, tag):
    node = element.find(".//{%s}%s" % (EVENT_XML_NAMESPACE, tag))
    if node is None or node.text is None:
        return None
    return node.text.strip() or None


def _parse_original_timestamp(value):
    if value is None:
        return None, None

    normalized = value.replace("Z", "+00:00")
    try:
        return datetime.datetime.fromisoformat(normalized), None
    except ValueError:
        return None, "invalid timestamp: {}".format(value)


def _record_evidence(record, receipt_index):
    result = {
        "receipt_index": receipt_index,
        "record_number": record.record_num(),
        "chunk_offset": record._chunk.offset(),
        "record_offset": record.offset(),
        "event_record_id": None,
        "original_time": None,
        "packaging_time": _isoformat(record.timestamp()),
        "packaging_ordering": {
            "axis": "packaging_time",
            "provable": False,
            "basis": "the wrapper timestamp can be compared, but receipt order is proved by record numbers",
        },
        "receipt_ordering": {
            "axis": "receipt",
            "provable": True,
            "basis": "record_numbers are monotonically increasing in the parsed EVTX stream",
        },
        "original_ordering": {
            "axis": "original_event_time",
            "provable": False,
            "basis": "the record body supplies SystemTime but does not by itself prove receipt order",
        },
        "parse_errors": [],
    }

    try:
        event = xml.etree.ElementTree.fromstring(record.xml())
    except Exception as exc:
        result["parse_errors"].append(str(exc))
        return result

    result["event_record_id"] = _find_event_text(event, "EventRecordID")
    time_created = event.find(".//{%s}TimeCreated" % EVENT_XML_NAMESPACE)
    system_time = time_created.get("SystemTime") if time_created is not None else None
    original_time, error = _parse_original_timestamp(system_time)
    result["original_time"] = _isoformat(original_time)
    if error is not None:
        result["parse_errors"].append(error)

    return result


def _missing_record_intervals(records):
    intervals = []
    previous_number = None

    for record in records:
        current_number = record.record_num()
        if previous_number is not None and current_number > previous_number + 1:
            intervals.append(
                {
                    "after_record_number": previous_number,
                    "before_record_number": current_number,
                    "missing_record_numbers": list(range(previous_number + 1, current_number)),
                    "axis": "receipt",
                    "basis": "a non-unit increment between parsed record numbers proves missing receipt records",
                }
            )
        previous_number = current_number

    return intervals


def _duplicate_event_evidence(records_view):
    grouped = {}
    for record in records_view:
        event_record_id = record["event_record_id"]
        if event_record_id is None:
            continue
        grouped.setdefault(event_record_id, []).append(
            {
                "receipt_index": record["receipt_index"],
                "record_number": record["record_number"],
            }
        )

    return [
        {
            "event_record_id": event_record_id,
            "receipts": receipts,
            "receipt_record_numbers": [receipt["record_number"] for receipt in receipts],
            "ordering": {
                "axis": "receipt",
                "provable": True,
                "basis": "the receipt record numbers establish the order in which duplicate event bodies were received",
            },
        }
        for event_record_id, receipts in grouped.items()
        if len(receipts) > 1
    ]


def evtx_evidence_view(file_header):
    """
    Build an offline, JSON-serializable evidence view of an EVTX file.

    The view keeps the event body's original SystemTime separate from the
    record header's packaging timestamp. Receipt ordering is only asserted on
    the parsed record-number axis; gaps in that axis are reported separately.

    Args:
      file_header (Evtx.FileHeader): the file header to inspect.

    Returns:
      dict: evidence records, missing receipt-record intervals, and duplicate
        event receipts with the ordering axis that supports each claim.
    """
    if hasattr(file_header, "records"):
        records = list(file_header.records())
    elif hasattr(file_header, "chunks"):
        records = [record for chunk in file_header.chunks() for record in chunk.records()]
    else:
        records = list(file_header)
    record_evidence = [_record_evidence(record, index) for index, record in enumerate(records)]

    return {
        "schema_version": "1.0",
        "axes": {
            "original_event_time": {
                "source": "Event/System/TimeCreated/@SystemTime",
                "meaning": "time asserted by the event body",
                "receipt_order_provable": False,
            },
            "packaging_time": {
                "source": "EVTX record header timestamp",
                "meaning": "time stored with the received record wrapper",
                "receipt_order_provable": False,
            },
            "receipt": {
                "source": "parsed EVTX record numbers and stream position",
                "meaning": "order in which receipt records appear in the EVTX stream",
                "order_provable": True,
            },
        },
        "records": record_evidence,
        "missing_record_intervals": _missing_record_intervals(records),
        "duplicate_event_receipts": _duplicate_event_evidence(record_evidence),
    }


def evtx_template_readable_view(root_node, cache=None):
    def rec(node, acc):
        if isinstance(node, e_nodes.EndOfStreamNode):
            pass  # intended
        elif isinstance(node, e_nodes.OpenStartElementNode):
            acc.append("<")
            acc.append(node.tag_name())
            for child in node.children():
                if isinstance(child, e_nodes.AttributeNode):
                    acc.append(" ")
                    acc.append(child.attribute_name().string())
                    acc.append('="')
                    rec(child.attribute_value(), acc)
                    acc.append('"')
            acc.append(">")
            for child in node.children():
                rec(child, acc)
            acc.append("</")
            acc.append(node.tag_name())
            acc.append(">\n")
        elif isinstance(node, e_nodes.CloseStartElementNode):
            pass  # intended
        elif isinstance(node, e_nodes.CloseEmptyElementNode):
            pass  # intended
        elif isinstance(node, e_nodes.CloseElementNode):
            pass  # intended
        elif isinstance(node, e_nodes.ValueNode):
            acc.append(node.children()[0].string())
        elif isinstance(node, e_nodes.AttributeNode):
            pass  # intended
        elif isinstance(node, e_nodes.CDataSectionNode):
            acc.append("<![CDATA[")
            acc.append(node.cdata())
            acc.append("]]>")
        elif isinstance(node, e_nodes.EntityReferenceNode):
            acc.append(node.entity_reference())
        elif isinstance(node, e_nodes.ProcessingInstructionTargetNode):
            acc.append(node.processing_instruction_target())
        elif isinstance(node, e_nodes.ProcessingInstructionDataNode):
            acc.append(node.string())
        elif isinstance(node, e_nodes.TemplateInstanceNode):
            raise UnexpectedElementException("TemplateInstanceNode")
        elif isinstance(node, e_nodes.NormalSubstitutionNode):
            acc.append("[Normal Substitution(index={}, type={})]".format(node.index(), node.type()))
        elif isinstance(node, e_nodes.ConditionalSubstitutionNode):
            acc.append("[Conditional Substitution(index={}, type={})]".format(node.index(), node.type()))
        elif isinstance(node, e_nodes.StreamStartNode):
            pass  # intended

    acc = []
    for c in root_node.template().children():
        rec(c, acc)
    return "".join(acc)
