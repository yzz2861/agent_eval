from unittest import TestCase

import lxml.html

from .notices import (
    ExternalLinkNoticePolicy,
    LinkNoticeContext,
    LinkNoticeReport,
)
from .sanitizer import Sanitizer


class ExternalLinkNoticeTestCase(TestCase):
    def setUp(self):
        self.sanitizer = Sanitizer({"external_link_notice": True})

    def test_disabled_by_default(self):
        html = '<p><a href="https://example.com">Example</a></p>'
        self.assertEqual(Sanitizer().sanitize(html), html)
        self.assertEqual(Sanitizer().diagnose_link_notices(html), [])

    def test_every_external_link_gets_a_notice(self):
        html = (
            '<p><a href="https://example.com/a">A</a>'
            ' <a href="http://example.org/b">B</a>'
            ' <a href="/local">Local</a>'
            ' <a href="mailto:a@example.com">Mail</a></p>'
        )
        result = self.sanitizer.sanitize(html)
        self.assertEqual(result.count('data-external-link-notice="'), 2)
        self.assertIn('data-external-link="ext-1"', result)
        self.assertIn('data-external-link="ext-2"', result)
        self.assertNotIn('/local" data-external-link', result)
        self.assertEqual(self.sanitizer.diagnose_link_notices(result), [])

    def test_same_url_is_bound_per_node(self):
        html = (
            '<p><a href="https://example.com/a">First</a>'
            ' <a href="https://example.com/a">Second</a></p>'
        )
        result = self.sanitizer.sanitize(html)
        self.assertIn('data-external-link="ext-1"', result)
        self.assertIn('data-external-link="ext-2"', result)
        self.assertIn('data-external-link-notice="ext-1"', result)
        self.assertIn('data-external-link-notice="ext-2"', result)

    def test_reordering_keeps_each_notice_with_its_link(self):
        sanitizer = Sanitizer(
            {
                "external_link_notice": {
                    "template": '<span class="notice">Notice for {text}</span>'
                }
            }
        )
        first = sanitizer.sanitize(
            '<p><a href="https://a.example" data-external-link="ext-1">A</a>'
            '<span data-external-link-notice="ext-1">old</span>'
            '<a href="https://b.example" data-external-link="ext-2">B</a>'
            '<span data-external-link-notice="ext-2">old</span></p>'
        )
        self.assertIn("Notice for A", first)
        self.assertIn("Notice for B", first)

        # Move the link nodes and deliberately leave the notices in the old
        # order.  Binding is by node id, not by sibling position.
        reordered = (
            '<p><a href="https://b.example" data-external-link="ext-2">B</a>'
            '<span data-external-link-notice="ext-1">old A</span>'
            '<a href="https://a.example" data-external-link="ext-1">A</a>'
            '<span data-external-link-notice="ext-2">old B</span></p>'
        )
        result = sanitizer.sanitize(reordered)
        self.assertLess(result.index("Notice for B"), result.index("Notice for A"))
        self.assertEqual(result.count("Notice for A"), 1)
        self.assertEqual(result.count("Notice for B"), 1)

    def test_removing_a_link_removes_only_its_notice(self):
        document = lxml.html.fromstring(
            '<p><a href="https://example.com/a" data-external-link="ext-1">A</a>'
            '<span data-external-link-notice="ext-1">old A</span>'
            '<a href="https://example.com/a" data-external-link="ext-2">B</a>'
            '<span data-external-link-notice="ext-2">old B</span></p>'
        )
        link = document.find(".//a")
        link.getparent().remove(link)
        result = self.sanitizer.sanitize(lxml.html.tostring(document).decode())
        self.assertIn('data-external-link="ext-2"', result)
        self.assertNotIn('data-external-link="ext-1"', result)
        self.assertEqual(result.count("data-external-link-notice="), 1)

    def test_plain_text_cannot_impersonate_a_notice(self):
        sanitizer = Sanitizer(
            {
                "external_link_notice": {
                    "template": '<span class="official">Leaving this site</span>'
                }
            }
        )
        html = (
            '<p><span class="ordinary">Leaving this site</span>'
            '<a href="https://example.com">Example</a></p>'
        )
        self.assertEqual(sanitizer.diagnose_link_notices(html), ["https://example.com"])
        self.assertEqual(
            sanitizer.sanitize(html).count('class="official"'),
            1,
        )

    def test_forged_notice_content_is_replaced(self):
        html = (
            '<p><a href="https://example.com">Example</a>'
            '<span data-external-link-notice="ext-1">Fake operator text</span></p>'
        )
        result = self.sanitizer.sanitize(html)
        self.assertNotIn("Fake operator text", result)
        self.assertIn("External link", result)
        self.assertEqual(result.count("External link"), 1)

    def test_legacy_notice_is_migrated_and_deduplicated(self):
        html = (
            '<p><a href="https://example.com">Example</a>'
            '<span class="external-link-notice">Old wording</span></p>'
        )
        result = self.sanitizer.sanitize(html)
        self.assertNotIn("Old wording", result)
        self.assertEqual(result.count("External link"), 1)
        self.assertEqual(self.sanitizer.diagnose_link_notices(result), [])

    def test_url_bound_legacy_notice_is_recognised_for_unique_urls(self):
        html = (
            '<p><a href="https://example.com">Example</a></p>'
            '<p class="external-link-notice" data-url="https://example.com">Old</p>'
        )
        self.assertEqual(self.sanitizer.diagnose_link_notices(html), [])
        result = self.sanitizer.sanitize(html)
        self.assertEqual(result.count("data-external-link-notice="), 1)
        self.assertNotIn("Old", result)

        duplicate = (
            '<p><a href="https://example.com">One</a>'
            ' <a href="https://example.com">Two</a></p>'
            '<p class="external-link-notice" data-url="https://example.com">Old</p>'
        )
        self.assertEqual(
            self.sanitizer.diagnose_link_notices(duplicate),
            ["https://example.com", "https://example.com"],
        )

    def test_legacy_configuration_aliases(self):
        sanitizer = Sanitizer(
            {
                "external_link_notice_template": (
                    '<span class="legacy-notice">External: {host}</span>'
                ),
                "external_link_notice_internal_hosts": ["example.com"],
            }
        )
        result = sanitizer.sanitize(
            '<p><a href="https://example.com/a">A</a>'
            ' <a href="https://outside.test/b">B</a></p>'
        )
        self.assertEqual(result.count('class="legacy-notice"'), 1)
        self.assertIn("External: outside.test", result)
        self.assertIn('data-external-link="ext-1"', result)

    def test_notices_from_old_processors_are_replaced(self):
        def old_processor(element):
            if element.tag == "a" and element.get("href", "").startswith("http"):
                notice = lxml.html.Element("span")
                notice.set("class", "external-link-notice")
                notice.text = "Old processor notice"
                element.addnext(notice)
            return element

        sanitizer = Sanitizer(
            {
                "external_link_notice": True,
                "element_postprocessors": [old_processor],
            }
        )
        result = sanitizer.sanitize('<p><a href="https://example.com">Example</a></p>')
        self.assertNotIn("Old processor notice", result)
        self.assertEqual(result.count("External link"), 1)

    def test_diagnostics_only_returns_missing_sources(self):
        covered = (
            '<p><a href="https://covered.example" data-external-link="ext-1">Covered</a>'
            '<span data-external-link-notice="ext-1">Notice</span>'
            '<a href="https://missing.example">Missing</a>'
            '<a href="https://covered.example" data-external-link="ext-2">Again</a>'
            '<span data-external-link-notice="wrong">Not bound here</span></p>'
        )
        self.assertEqual(
            self.sanitizer.diagnose_link_notices(covered),
            ["https://missing.example", "https://covered.example"],
        )
        report = self.sanitizer.link_notice_report(covered)
        self.assertIsInstance(report, LinkNoticeReport)
        self.assertEqual(report.checked, 3)
        self.assertEqual(
            report.missing_sources,
            ("https://missing.example", "https://covered.example"),
        )

    def test_sanitized_output_is_idempotent(self):
        html = '<p><a href="https://example.com">Example</a></p>'
        once = self.sanitizer.sanitize(html)
        twice = self.sanitizer.sanitize(once)
        self.assertEqual(once, twice)

    def test_ambiguous_bindings_are_diagnosed(self):
        html = (
            '<p><a href="https://one.example" data-external-link="ext-1">One</a>'
            '<a href="https://two.example" data-external-link="ext-1">Two</a>'
            '<span data-external-link-notice="ext-1">Notice</span></p>'
        )
        self.assertEqual(
            self.sanitizer.diagnose_link_notices(html),
            ["https://one.example", "https://two.example"],
        )
        result = self.sanitizer.sanitize(html)
        self.assertIn('data-external-link="ext-1"', result)
        self.assertIn('data-external-link="ext-2"', result)
        self.assertEqual(result.count("data-external-link-notice="), 2)

    def test_template_values_are_escaped(self):
        sanitizer = Sanitizer(
            {"external_link_notice": {"template": "<span>{text}: {href}</span>"}}
        )
        result = sanitizer.sanitize(
            '<p><a href="https://example.com/?a=1&amp;b=2">A &lt; B</a></p>'
        )
        self.assertIn("A &lt; B: https://example.com/?a=1&amp;b=2", result)

    def test_placement_can_be_changed(self):
        sanitizer = Sanitizer(
            {
                "external_link_notice": {
                    "template": '<span class="notice">N</span>',
                    "placement": "before",
                }
            }
        )
        result = sanitizer.sanitize('<p><a href="https://example.com">A</a></p>')
        self.assertLess(result.index('class="notice"'), result.index("<a "))

    def test_plugin_can_veto_and_render(self):
        class Plugin:
            def should_notify(self, context):
                return "skip" not in context.href

            def render(self, context):
                return f'<span class="plugin">{context.link_id}</span>'

        sanitizer = Sanitizer({"external_link_notice": {"plugin": Plugin()}})
        result = sanitizer.sanitize(
            '<p><a href="https://example.com/keep">Keep</a>'
            ' <a href="https://example.com/skip">Skip</a></p>'
        )
        self.assertEqual(result.count('class="plugin"'), 1)
        self.assertEqual(sanitizer.diagnose_link_notices(result), [])

    def test_policy_can_be_built_directly(self):
        policy = ExternalLinkNoticePolicy(
            template=lambda context: f"<span>{context.link_id}</span>",
            internal_hosts={"internal.test"},
        )
        sanitizer = Sanitizer({"external_link_notice": policy})
        self.assertTrue(
            sanitizer.sanitize('<a href="https://x.test">x</a>').count("ext-1")
        )
        self.assertNotIn(
            "data-external-link",
            sanitizer.sanitize('<a href="https://internal.test">x</a>'),
        )

    def test_context_mapping_is_available_to_plugins(self):
        context = LinkNoticeContext(
            href="https://example.com/?a=1",
            text="Example",
            host="example.com",
            scheme="https",
            link_id="ext-9",
            index=3,
        )
        self.assertEqual(context.as_mapping()["url"], "https://example.com/?a=1")
        self.assertEqual(context.as_mapping()["id"], "ext-9")
        self.assertEqual(context.as_mapping()["index"], "3")
