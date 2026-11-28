from __future__ import print_function

import io
import os
import sys
import unittest
import warnings
from unittest import mock

from xml.etree import ElementTree as orig_elementtree
from xml.etree.ElementTree import Element as ElementBeforeImport
from xml.sax.saxutils import XMLGenerator
from xml.sax import SAXParseException
from pyexpat import ExpatError

from defusedxml import ElementTree, minidom, pulldom, sax, xmlrpc, expatreader, intake
from defusedxml import defuse_stdlib
from defusedxml import (
    DTDForbidden,
    EntitiesForbidden,
    ExternalReferenceForbidden,
    NotSupportedError,
)

from xml.etree.ElementTree import Element as ElementAfterImport

if sys.version_info < (3, 7):
    warnings.filterwarnings("once", category=DeprecationWarning)


with warnings.catch_warnings(record=True) as cetree_warnings:
    from defusedxml import cElementTree


try:
    import gzip
except ImportError:
    gzip = None


try:
    with warnings.catch_warnings(record=True) as lxml_warnings:
        from defusedxml import lxml
    from lxml import etree as lxml_etree

    LXML3 = lxml.LXML3
except ImportError:
    lxml = None
    lxml_etree = None
    LXML3 = False
    lxml_warnings = None


warnings.filterwarnings("always", category=DeprecationWarning, module=r"defusedxml\..*")


HERE = os.path.dirname(os.path.abspath(__file__))

# prevent web access
# based on Debian's rules, Port 9 is discard
os.environ["http_proxy"] = "http://127.0.9.1:9"
os.environ["https_proxy"] = os.environ["http_proxy"]
os.environ["ftp_proxy"] = os.environ["http_proxy"]


class DefusedTestCase(unittest.TestCase):
    content_binary = False

    xml_dtd = os.path.join(HERE, "xmltestdata", "dtd.xml")
    xml_external = os.path.join(HERE, "xmltestdata", "external.xml")
    xml_external_file = os.path.join(HERE, "xmltestdata", "external_file.xml")
    xml_quadratic = os.path.join(HERE, "xmltestdata", "quadratic.xml")
    xml_simple = os.path.join(HERE, "xmltestdata", "simple.xml")
    xml_simple_ns = os.path.join(HERE, "xmltestdata", "simple-ns.xml")
    xml_bomb = os.path.join(HERE, "xmltestdata", "xmlbomb.xml")
    xml_bomb2 = os.path.join(HERE, "xmltestdata", "xmlbomb2.xml")
    xml_cyclic = os.path.join(HERE, "xmltestdata", "cyclic.xml")
    xml_dtd_element = os.path.join(HERE, "xmltestdata", "dtd_element.xml")
    xml_schema_include = os.path.join(HERE, "xmltestdata", "schema-include.xsd")

    def get_content(self, xmlfile):
        mode = "rb" if self.content_binary else "r"
        with io.open(xmlfile, mode) as f:
            data = f.read()
        return data


class BaseTests(DefusedTestCase):
    module = None
    dtd_external_ref = False

    external_ref_exception = ExternalReferenceForbidden
    cyclic_error = None
    iterparse = None

    def test_simple_parse(self):
        self.parse(self.xml_simple)
        self.parseString(self.get_content(self.xml_simple))
        if self.iterparse:
            self.iterparse(self.xml_simple)

    def test_simple_parse_ns(self):
        self.parse(self.xml_simple_ns)
        self.parseString(self.get_content(self.xml_simple_ns))
        if self.iterparse:
            self.iterparse(self.xml_simple_ns)

    def test_entities_forbidden(self):
        self.assertRaises(EntitiesForbidden, self.parse, self.xml_bomb)
        self.assertRaises(EntitiesForbidden, self.parse, self.xml_quadratic)
        self.assertRaises(EntitiesForbidden, self.parse, self.xml_external)

        self.assertRaises(EntitiesForbidden, self.parseString, self.get_content(self.xml_bomb))
        self.assertRaises(
            EntitiesForbidden, self.parseString, self.get_content(self.xml_quadratic)
        )
        self.assertRaises(
            EntitiesForbidden, self.parseString, self.get_content(self.xml_external)
        )

        if self.iterparse:
            self.assertRaises(EntitiesForbidden, self.iterparse, self.xml_bomb)
            self.assertRaises(EntitiesForbidden, self.iterparse, self.xml_quadratic)
            self.assertRaises(EntitiesForbidden, self.iterparse, self.xml_external)

    def test_entity_cycle(self):
        self.assertRaises(self.cyclic_error, self.parse, self.xml_cyclic, forbid_entities=False)

    def test_dtd_forbidden(self):
        self.assertRaises(DTDForbidden, self.parse, self.xml_bomb, forbid_dtd=True)
        self.assertRaises(DTDForbidden, self.parse, self.xml_quadratic, forbid_dtd=True)
        self.assertRaises(DTDForbidden, self.parse, self.xml_external, forbid_dtd=True)
        self.assertRaises(DTDForbidden, self.parse, self.xml_dtd, forbid_dtd=True)

        self.assertRaises(
            DTDForbidden, self.parseString, self.get_content(self.xml_bomb), forbid_dtd=True
        )
        self.assertRaises(
            DTDForbidden, self.parseString, self.get_content(self.xml_quadratic), forbid_dtd=True
        )
        self.assertRaises(
            DTDForbidden, self.parseString, self.get_content(self.xml_external), forbid_dtd=True
        )
        self.assertRaises(
            DTDForbidden, self.parseString, self.get_content(self.xml_dtd), forbid_dtd=True
        )

        if self.iterparse:
            self.assertRaises(DTDForbidden, self.iterparse, self.xml_bomb, forbid_dtd=True)
            self.assertRaises(DTDForbidden, self.iterparse, self.xml_quadratic, forbid_dtd=True)
            self.assertRaises(DTDForbidden, self.iterparse, self.xml_external, forbid_dtd=True)
            self.assertRaises(DTDForbidden, self.iterparse, self.xml_dtd, forbid_dtd=True)

    def test_dtd_with_external_ref(self):
        if self.dtd_external_ref:
            self.assertRaises(self.external_ref_exception, self.parse, self.xml_dtd)
        else:
            self.parse(self.xml_dtd)

    def test_external_ref(self):
        self.assertRaises(
            self.external_ref_exception, self.parse, self.xml_external, forbid_entities=False
        )

    def test_external_file_ref(self):
        content = self.get_content(self.xml_external_file)
        if isinstance(content, bytes):
            here = HERE.encode(sys.getfilesystemencoding())
            content = content.replace(b"/PATH/TO", here)
        else:
            content = content.replace("/PATH/TO", HERE)
        self.assertRaises(
            self.external_ref_exception, self.parseString, content, forbid_entities=False
        )

    def test_allow_expansion(self):
        self.parse(self.xml_bomb2, forbid_entities=False)
        self.parseString(self.get_content(self.xml_bomb2), forbid_entities=False)

    def test_dtd_element(self):
        self.parse(self.xml_dtd_element)


class TestDefusedElementTree(BaseTests):
    module = ElementTree

    # etree doesn't do external ref lookup
    # external_ref_exception = ElementTree.ParseError

    cyclic_error = ElementTree.ParseError

    def parse(self, xmlfile, **kwargs):
        tree = self.module.parse(xmlfile, **kwargs)
        return self.module.tostring(tree.getroot())

    def parseString(self, xmlstring, **kwargs):
        tree = self.module.fromstring(xmlstring, **kwargs)
        return self.module.tostring(tree)

    def parseStringList(self, sequence, **kwargs):
        tree = self.module.fromstringlist(sequence, **kwargs)
        return self.module.tostring(tree)

    def iterparse(self, source, **kwargs):
        return list(self.module.iterparse(source, **kwargs))

    def test_html_arg(self):
        with warnings.catch_warnings(record=True) as w:
            self.module.XMLParse(html=0)
        self.assertEqual(len(w), 1)
        self.assertIs(w[0].category, DeprecationWarning)
        with self.assertRaises(TypeError):
            self.module.XMLParse(html=1)

    def test_aliases(self):
        parser = self.module.DefusedXMLParser
        assert self.module.XMLTreeBuilder is parser
        assert self.module.XMLParser is parser
        assert self.module.XMLParse is parser

    def test_fromstringlist(self):
        seq = ["<root>", '<tag id="one" />', '<tag id="two" />', "</root>"]
        tree = self.module.fromstringlist(seq)
        result = self.module.tostring(tree)
        self.assertEqual(result, "".join(seq).encode("utf-8"))

    def test_import_order(self):
        from xml.etree import ElementTree as second_elementtree

        self.assertIs(orig_elementtree, second_elementtree)

    def test_orig_parseerror(self):
        # https://github.com/tiran/defusedxml/issues/63
        self.assertIs(self.module.ParseError, orig_elementtree.ParseError)
        try:
            self.parseString("invalid")
        except Exception as e:
            self.assertIsInstance(e, orig_elementtree.ParseError)
            self.assertIsInstance(e, self.module.ParseError)

    def test_etree_element(self):
        tree = tree = self.module.parse(self.xml_simple)
        root = tree.getroot()
        root.append(orig_elementtree.Element("module-import"))
        root.append(ElementBeforeImport("before-import"))
        root.append(ElementAfterImport("after-import"))
        s = orig_elementtree.tostring(root)
        self.assertEqual(s.count(b"import"), 3, s)


class TestDefusedcElementTree(TestDefusedElementTree):
    module = cElementTree

    def test_celementtree_warnings(self):
        self.assertTrue(cetree_warnings)
        self.assertEqual(cetree_warnings[0].category, DeprecationWarning)
        self.assertIn("tests.py", cetree_warnings[0].filename)


class _IntakeClock(object):
    def __init__(self, start=0.0):
        self.value = start

    def __call__(self):
        self.value += 1.0
        return self.value


class TestSafeIntakeReceipts(unittest.TestCase):
    document = '<root id="claim"><item>one</item><item>two</item></root>'
    chunks = [
        '<root id="claim">',
        "<item>one</item>",
        "<item>two</item>",
        "</root>",
    ]

    def setUp(self):
        self.clock = _IntakeClock()
        self.ledger = intake.SafeIntake(max_revalidations=2, clock=self.clock)

    @staticmethod
    def validate_claim(root):
        if root.tag != "root" or root.get("id") != "claim":
            return False
        return [child.tag for child in root] == ["item", "item"]

    def test_prefix_end_and_upper_validation_are_distinct(self):
        session = self.ledger.session(document_id="claim-1", path="session", received_at=0.5)
        session.feed(self.chunks[0])
        self.assertEqual(session.phase, intake.PREFIX)
        self.assertIsNone(session.receipt)
        self.assertIsNone(session.provisional_receipt)

        for chunk in self.chunks[1:-1]:
            session.feed(chunk)
        self.assertEqual(session.phase, intake.PREFIX)
        self.assertIsNone(session.receipt)

        session.feed(self.chunks[-1])
        self.assertEqual(session.phase, intake.PREFIX)
        self.assertIsNone(session.receipt)

        provisional = session.finish(validate=False)
        self.assertEqual(session.phase, intake.END)
        self.assertFalse(provisional.official)
        self.assertIsNone(provisional.effective_at)
        self.assertIsNone(self.ledger.get("claim-1"))

        receipt = session.validate(self.validate_claim)
        self.assertEqual(session.phase, intake.VALIDATED)
        self.assertIs(session.receipt, receipt)
        self.assertTrue(receipt.official)
        self.assertTrue(receipt.accepted)
        self.assertEqual(receipt.received_at, 0.5)
        self.assertGreaterEqual(receipt.parsed_at, receipt.received_at)
        self.assertGreaterEqual(receipt.validated_at, receipt.parsed_at)
        self.assertEqual(receipt.effective_at, receipt.validated_at)
        self.assertIs(self.ledger.get("claim-1"), receipt)
        self.assertIs(self.ledger.get(token=receipt.token), receipt)
        self.assertIsInstance(receipt.root, orig_elementtree.Element)

    def test_prefix_without_end_never_creates_receipt(self):
        session = self.ledger.session(document_id="unfinished")
        session.feed('<root id="claim">')
        with self.assertRaises(ElementTree.ParseError):
            session.finish(validate=False)
        self.assertEqual(session.phase, intake.REJECTED)
        self.assertIsNone(session.receipt)
        self.assertEqual(self.ledger.receipts, ())

    def test_split_entity_definition_is_still_forbidden(self):
        session = self.ledger.session(document_id="malicious")
        bad_chunks = [
            "<!DOCTYPE root [",
            '<!ENTITY claim "expanded">',
            "]><root>&claim;</root>",
        ]
        with self.assertRaises(EntitiesForbidden):
            for chunk in bad_chunks:
                session.feed(chunk)
        self.assertEqual(session.phase, intake.REJECTED)
        self.assertIsNone(session.receipt)
        with self.assertRaises(EntitiesForbidden):
            self.ledger.ingest(bad_chunks, document_id="malicious-complete")
        self.assertEqual(self.ledger.receipts, ())

    def test_upper_validation_failure_issues_no_official_receipt(self):
        with self.assertRaises(intake.ReceiptValidationError):
            self.ledger.ingest(
                self.chunks,
                document_id="claim-1",
                validator=lambda root: False,
            )
        self.assertEqual(self.ledger.receipts, ())

    def test_any_complete_path_returns_the_same_formal_receipt(self):
        paths = [
            ("text", self.document),
            ("bytes", self.document.encode("utf-8")),
            ("chunks", self.chunks),
            ("tuple", tuple(self.chunks)),
            ("generator", (chunk for chunk in self.chunks)),
            ("string-stream", io.StringIO(self.document)),
            ("bytes-stream", io.BytesIO(self.document.encode("utf-8"))),
        ]
        receipts = []
        for label, source in paths:
            receipts.append(
                self.ledger.ingest(
                    source,
                    document_id="claim-1",
                    path=label,
                    validator=self.validate_claim,
                )
            )

        first = receipts[0]
        for receipt in receipts:
            self.assertIs(receipt, first)
        self.assertEqual(len(self.ledger.receipts), 1)
        self.assertEqual(set(first.paths), {label for label, source in paths})
        self.assertEqual(first.as_dict()["paths"], list(first.paths))

    def test_complete_path_uses_the_existing_safe_entry_point(self):
        expected = ElementTree.fromstringlist(self.chunks)
        receipt = self.ledger.ingest(
            self.chunks,
            document_id="claim-1",
            validator=self.validate_claim,
        )
        self.assertEqual(
            ElementTree.tostring(receipt.root),
            ElementTree.tostring(expected),
        )
        self.assertIsInstance(receipt.root, orig_elementtree.Element)

    def test_finite_split_boundaries_share_one_receipt(self):
        ledger = intake.SafeIntake(max_revalidations=0, clock=self.clock)
        receipt = ledger.ingest(
            [self.document[:1], self.document[1:]],
            path="first-split",
            validator=self.validate_claim,
        )
        for boundary in range(2, len(self.document)):
            chunks = [self.document[:boundary], self.document[boundary:]]
            self.assertIs(
                ledger.ingest(
                    chunks,
                    path="split-%d" % boundary,
                    validator=self.validate_claim,
                ),
                receipt,
            )
        self.assertEqual(len(ledger.receipts), 1)
        self.assertEqual(receipt.revalidations, 0)

    def test_bounded_revalidation_keeps_one_token(self):
        receipt = self.ledger.ingest(
            self.document,
            document_id="claim-1",
            validator=self.validate_claim,
        )
        self.assertEqual(receipt.revalidations, 0)
        self.assertIs(
            self.ledger.revalidate("claim-1", validator=self.validate_claim),
            receipt,
        )
        self.assertIs(
            self.ledger.revalidate(receipt.token, validator=self.validate_claim),
            receipt,
        )
        self.assertEqual(receipt.revalidations, 2)
        self.assertGreaterEqual(receipt.last_validated_at, receipt.validated_at)
        with self.assertRaises(intake.RevalidationLimitExceeded):
            self.ledger.revalidate(receipt, validator=self.validate_claim)
        self.assertEqual(len(self.ledger.receipts), 1)

    def test_duplicate_complete_paths_use_the_revalidation_budget(self):
        receipt = self.ledger.ingest(
            self.document,
            document_id="claim-1",
            path="first",
            validator=self.validate_claim,
        )
        same = self.ledger.ingest(
            self.chunks,
            document_id="claim-1",
            path="second",
            validator=self.validate_claim,
            revalidate=True,
        )
        self.assertIs(same, receipt)
        self.assertEqual(receipt.revalidations, 1)
        self.assertIs(
            self.ledger.ingest(
                self.chunks,
                document_id="claim-1",
                path="third",
                validator=self.validate_claim,
                revalidate=True,
            ),
            receipt,
        )
        self.assertEqual(receipt.revalidations, 2)
        with self.assertRaises(intake.RevalidationLimitExceeded):
            self.ledger.ingest(
                self.chunks,
                document_id="claim-1",
                path="fourth",
                validator=self.validate_claim,
                revalidate=True,
            )
        self.assertEqual(len(self.ledger.receipts), 1)

    def test_revalidation_duplicate_mode_is_finite(self):
        ledger = intake.SafeIntake(
            max_revalidations=1,
            revalidate_duplicates=True,
            clock=self.clock,
        )
        receipt = ledger.ingest(
            self.document,
            document_id="claim-1",
            validator=self.validate_claim,
        )
        self.assertIs(
            ledger.ingest(
                self.chunks,
                document_id="claim-1",
                validator=self.validate_claim,
            ),
            receipt,
        )
        self.assertEqual(receipt.revalidations, 1)
        with self.assertRaises(intake.RevalidationLimitExceeded):
            ledger.ingest(
                self.chunks,
                document_id="claim-1",
                validator=self.validate_claim,
            )
        self.assertEqual(len(ledger.receipts), 1)

    def test_failed_revalidation_attempt_still_consumes_budget(self):
        ledger = intake.SafeIntake(max_revalidations=1, clock=self.clock)
        receipt = ledger.ingest(
            self.document,
            document_id="claim-1",
            validator=self.validate_claim,
        )
        with self.assertRaises(intake.ReceiptValidationError):
            ledger.revalidate(receipt, validator=lambda root: False)
        self.assertEqual(receipt.revalidation_attempts, 1)
        self.assertEqual(receipt.revalidations, 0)
        with self.assertRaises(intake.RevalidationLimitExceeded):
            ledger.revalidate(receipt, validator=self.validate_claim)
        self.assertEqual(len(ledger.receipts), 1)

    def test_same_document_id_with_different_xml_conflicts(self):
        self.ledger.ingest(self.document, document_id="claim-1")
        with self.assertRaises(intake.DocumentConflict):
            self.ledger.ingest('<root id="other"/>', document_id="claim-1")


class TestDefusedMinidom(BaseTests):
    module = minidom

    cyclic_error = ExpatError

    iterparse = None

    def parse(self, xmlfile, **kwargs):
        doc = self.module.parse(xmlfile, **kwargs)
        return doc.toxml()

    def parseString(self, xmlstring, **kwargs):
        doc = self.module.parseString(xmlstring, **kwargs)
        return doc.toxml()


class TestDefusedMinidomWithParser(TestDefusedMinidom):
    cyclic_error = SAXParseException
    dtd_external_ref = True

    def parse(self, xmlfile, **kwargs):
        doc = self.module.parse(xmlfile, parser=expatreader.create_parser(**kwargs), **kwargs)
        return doc.toxml()

    def parseString(self, xmlstring, **kwargs):
        doc = self.module.parseString(
            xmlstring, parser=expatreader.create_parser(**kwargs), **kwargs
        )
        return doc.toxml()


class TestDefusedPulldom(BaseTests):
    module = pulldom

    cyclic_error = SAXParseException

    dtd_external_ref = True

    def parse(self, xmlfile, **kwargs):
        events = self.module.parse(xmlfile, **kwargs)
        return list(events)

    def parseString(self, xmlstring, **kwargs):
        events = self.module.parseString(xmlstring, **kwargs)
        return list(events)


class TestDefusedSax(BaseTests):
    module = sax

    cyclic_error = SAXParseException

    content_binary = True
    dtd_external_ref = True

    def parse(self, xmlfile, **kwargs):
        with io.StringIO() as result:
            handler = XMLGenerator(result)
            self.module.parse(xmlfile, handler, **kwargs)
            return result.getvalue()

    def parseString(self, xmlstring, **kwargs):
        with io.StringIO() as result:
            handler = XMLGenerator(result)
            self.module.parseString(xmlstring, handler, **kwargs)
            return result.getvalue()

    def test_exceptions(self):
        with self.assertRaises(EntitiesForbidden) as ctx:
            self.parse(self.xml_bomb)
        msg = "EntitiesForbidden(name='a', system_id=None, public_id=None)"
        self.assertEqual(str(ctx.exception), msg)
        self.assertEqual(repr(ctx.exception), msg)

        with self.assertRaises(ExternalReferenceForbidden) as ctx:
            self.parse(self.xml_external, forbid_entities=False)
        msg = (
            "ExternalReferenceForbidden"
            "(system_id='http://www.w3schools.com/xml/note.xml', public_id=None)"
        )
        self.assertEqual(str(ctx.exception), msg)
        self.assertEqual(repr(ctx.exception), msg)

        with self.assertRaises(DTDForbidden) as ctx:
            self.parse(self.xml_bomb, forbid_dtd=True)
        msg = "DTDForbidden(name='xmlbomb', system_id=None, public_id=None)"
        self.assertEqual(str(ctx.exception), msg)
        self.assertEqual(repr(ctx.exception), msg)


@unittest.skipUnless(lxml is not None, "test requires lxml")
class TestDefusedLxml(BaseTests):
    module = lxml

    cyclic_error = getattr(lxml_etree, "XMLSyntaxError", None)

    content_binary = True

    def parse(self, xmlfile, **kwargs):
        try:
            tree = self.module.parse(xmlfile, **kwargs)
        except lxml_etree.XMLSyntaxError:
            self.skipTest("lxml detects entity reference loop")
        return self.module.tostring(tree)

    def parseString(self, xmlstring, **kwargs):
        try:
            tree = self.module.fromstring(xmlstring, **kwargs)
        except lxml_etree.XMLSyntaxError:
            self.skipTest("lxml detects entity reference loop")
        return self.module.tostring(tree)

    if not LXML3:

        def test_entities_forbidden(self):
            self.assertRaises(NotSupportedError, self.parse, self.xml_bomb)

        def test_dtd_with_external_ref(self):
            self.assertRaises(NotSupportedError, self.parse, self.xml_dtd)

    def test_external_ref(self):
        pass

    def test_external_file_ref(self):
        pass

    def test_restricted_element1(self):
        try:
            tree = self.module.parse(self.xml_bomb, forbid_dtd=False, forbid_entities=False)
        except lxml_etree.XMLSyntaxError:
            self.skipTest("lxml detects entityt reference loop")
        root = tree.getroot()
        self.assertEqual(root.text, None)

        self.assertEqual(list(root), [])
        self.assertEqual(root.getchildren(), [])
        self.assertEqual(list(root.iter()), [root])
        self.assertEqual(list(root.iterchildren()), [])
        self.assertEqual(list(root.iterdescendants()), [])
        self.assertEqual(list(root.itersiblings()), [])
        self.assertEqual(list(root.getiterator()), [root])
        self.assertEqual(root.getnext(), None)

    def test_restricted_element2(self):
        try:
            tree = self.module.parse(self.xml_bomb2, forbid_dtd=False, forbid_entities=False)
        except lxml_etree.XMLSyntaxError:
            self.skipTest("lxml detects entityt reference loop")
        root = tree.getroot()
        bomb, tag = root
        self.assertEqual(root.text, "text")

        self.assertEqual(list(root), [bomb, tag])
        self.assertEqual(root.getchildren(), [bomb, tag])
        self.assertEqual(list(root.iter()), [root, bomb, tag])
        self.assertEqual(list(root.iterchildren()), [bomb, tag])
        self.assertEqual(list(root.iterdescendants()), [bomb, tag])
        self.assertEqual(list(root.itersiblings()), [])
        self.assertEqual(list(root.getiterator()), [root, bomb, tag])
        self.assertEqual(root.getnext(), None)
        self.assertEqual(root.getprevious(), None)

        self.assertEqual(list(bomb.itersiblings()), [tag])
        self.assertEqual(bomb.getnext(), tag)
        self.assertEqual(bomb.getprevious(), None)
        self.assertEqual(tag.getnext(), None)
        self.assertEqual(tag.getprevious(), bomb)

    def test_xpath_injection(self):
        # show XPath injection vulnerability
        xml = """<root><tag id="one" /><tag id="two"/></root>"""
        expr = "one' or @id='two"
        root = lxml.fromstring(xml)

        # insecure way
        xp = "tag[@id='%s']" % expr
        elements = root.xpath(xp)
        self.assertEqual(len(elements), 2)
        self.assertEqual(elements, list(root))

        # proper and safe way
        xp = "tag[@id=$idname]"
        elements = root.xpath(xp, idname=expr)
        self.assertEqual(len(elements), 0)
        self.assertEqual(elements, [])

        elements = root.xpath(xp, idname="one")
        self.assertEqual(len(elements), 1)
        self.assertEqual(elements, list(root)[:1])

    def test_lxml_warnings(self):
        self.assertTrue(lxml_warnings)
        self.assertEqual(lxml_warnings[0].category, DeprecationWarning)
        self.assertIn("tests.py", lxml_warnings[0].filename)

    def test_lxml_schema_include(self):
        # attempt to trigger network ops and error
        with mock.patch.dict(os.environ):
            os.environ.pop("no_proxy", None)
            os.environ["http_proxy"] = "http://proxy.invalid:3128"
            os.environ["https_proxy"] = "http://proxy.invalid:3128"

            doc = self.module.fromstring("<root>true</root>")

            schema = lxml_etree.XMLSchema(file=self.xml_schema_include)
            schema.validate(doc)

            schema_etree = self.module.parse(self.xml_schema_include)
            lxml_etree.XMLSchema(etree=schema_etree)
            schema.validate(doc)


class XmlRpcTarget(object):
    def __init__(self):
        self._data = []

    def __str__(self):
        return "".join(self._data)

    def xml(self, encoding, standalone):
        pass

    def start(self, tag, attrs):
        self._data.append("<%s>" % tag)

    def data(self, text):
        self._data.append(text)

    def end(self, tag):
        self._data.append("</%s>" % tag)


class TestXmlRpc(DefusedTestCase):
    module = xmlrpc

    def parse(self, xmlfile, **kwargs):
        target = XmlRpcTarget()
        parser = self.module.DefusedExpatParser(target, **kwargs)
        data = self.get_content(xmlfile)
        parser.feed(data)
        parser.close()
        return target

    def parse_unpatched(self, xmlfile):
        target = XmlRpcTarget()
        parser = self.module.ExpatParser(target)
        data = self.get_content(xmlfile)
        parser.feed(data)
        parser.close()
        return target

    def test_xmlrpc(self):
        self.assertRaises(EntitiesForbidden, self.parse, self.xml_bomb)
        self.assertRaises(EntitiesForbidden, self.parse, self.xml_quadratic)
        self.parse(self.xml_dtd)
        self.assertRaises(DTDForbidden, self.parse, self.xml_dtd, forbid_dtd=True)

    # def test_xmlrpc_unpatched(self):
    #    for fname in (self.xml_external,  self.xml_dtd):
    #        print(self.parse_unpatched(fname))

    def test_monkeypatch(self):
        try:
            xmlrpc.monkey_patch()
        finally:
            xmlrpc.unmonkey_patch()


@unittest.skipUnless(gzip is not None, "test requires gzip")
class TestDefusedGzip(DefusedTestCase):
    def get_gzipped(self, length):
        f = io.BytesIO()
        self.addCleanup(f.close)
        gzf = gzip.GzipFile(mode="wb", fileobj=f)
        gzf.write(b"d" * length)
        gzf.close()
        f.seek(0)
        return f

    def decode_response(self, response, limit=None, readlength=1024):
        dec = xmlrpc.DefusedGzipDecodedResponse(response, limit)
        acc = []
        while True:
            data = dec.read(readlength)
            if not data:
                break
            acc.append(data)
        return b"".join(acc)

    def test_defused_gzip_decode(self):
        data = self.get_gzipped(4096).getvalue()
        result = xmlrpc.defused_gzip_decode(data)
        self.assertEqual(result, b"d" * 4096)
        result = xmlrpc.defused_gzip_decode(data, -1)
        self.assertEqual(result, b"d" * 4096)
        result = xmlrpc.defused_gzip_decode(data, 4096)
        self.assertEqual(result, b"d" * 4096)
        with self.assertRaises(ValueError):
            result = xmlrpc.defused_gzip_decode(data, 4095)
        with self.assertRaises(ValueError):
            result = xmlrpc.defused_gzip_decode(data, 0)

    def test_defused_gzip_response(self):
        clen = len(self.get_gzipped(4096).getvalue())

        response = self.get_gzipped(4096)
        data = self.decode_response(response)
        self.assertEqual(data, b"d" * 4096)

        with self.assertRaises(ValueError):
            response = self.get_gzipped(4096)
            xmlrpc.DefusedGzipDecodedResponse(response, clen - 1)

        with self.assertRaises(ValueError):
            response = self.get_gzipped(4096)
            self.decode_response(response, 4095)

        with self.assertRaises(ValueError):
            response = self.get_gzipped(4096)
            self.decode_response(response, 4095, 8192)


def test_main():
    suite = unittest.TestSuite()
    cls = [
        TestDefusedElementTree,
        TestDefusedcElementTree,
        TestDefusedMinidom,
        TestDefusedMinidomWithParser,
        TestDefusedPulldom,
        TestDefusedSax,
        TestDefusedLxml,
        TestXmlRpc,
        TestDefusedGzip,
        TestSafeIntakeReceipts,
    ]
    for c in cls:
        suite.addTest(unittest.defaultTestLoader.loadTestsFromTestCase(c))
    return suite


if __name__ == "__main__":
    suite = test_main()
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    # TODO: test that it actually works
    defuse_stdlib()
    sys.exit(not result.wasSuccessful())
