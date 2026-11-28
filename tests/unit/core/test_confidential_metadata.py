# SPDX-License-Identifier: Apache-2.0
import io
import textwrap

import testtools

from bandit.core import confidential_metadata as metadata
from bandit.core import extension_loader
from bandit.plugins import confidential_metadata as plugin


class ConfidentialMetadataTests(testtools.TestCase):
    def test_plugin_is_registered(self):
        self.assertEqual(
            "B616",
            extension_loader.MANAGER.get_test_id("confidential_metadata"),
        )

    def test_undeclared_field_is_ignored(self):
        source = 'publish_summary({"name": record["name"]})'
        report = metadata.analyze_source(
            source,
            privacy_fields=("phone",),
            public_interfaces=("publish_summary",),
        )

        self.assertEqual([], report.findings)

    def test_direct_flow_to_public_interface(self):
        source = 'publish_summary(record["phone"])'
        report = metadata.analyze_source(
            source,
            privacy_fields=("phone",),
            public_interfaces=("publish_summary",),
        )

        self.assertEqual(1, len(report.findings))
        finding = report.findings[0]
        self.assertFalse(finding.review)
        self.assertEqual(("phone",), finding.origins)
        self.assertIn("directly", finding.reason)

    def test_derived_summary_survives_source_deletion(self):
        source = textwrap.dedent(
            """
            record = {"name": "Ada", "phone": "555-0100"}
            summary = {"phone_token": summarize_phone(record["phone"])}
            del record["phone"]
            publish_summary(summary)
            """
        )
        report = metadata.analyze_source(
            source,
            privacy_fields=("phone",),
            public_interfaces=("publish_summary",),
        )

        self.assertEqual(1, len(report.findings))
        self.assertEqual(1, len(report.review_items))
        finding = report.review_items[0]
        self.assertTrue(finding.derived)
        self.assertEqual(("summarize_phone",), finding.unknown_transforms)
        self.assertIn("Removing the original field", finding.reason)
        self.assertIn("phone_token", [item.label for item in finding.flow])

    def test_deleted_source_is_not_reported_without_a_derived_value(self):
        source = textwrap.dedent(
            """
            record = {"phone": "555-0100"}
            del record["phone"]
            publish_summary(record)
            """
        )
        report = metadata.analyze_source(
            source,
            privacy_fields=("phone",),
            public_interfaces=("publish_summary",),
        )

        self.assertEqual([], report.findings)

    def test_popped_source_is_not_reported_without_a_derived_value(self):
        source = textwrap.dedent(
            """
            record = {"phone": "555-0100"}
            record.pop("phone")
            publish_summary(record)
            """
        )
        report = metadata.analyze_source(
            source,
            privacy_fields=("phone",),
            public_interfaces=("publish_summary",),
        )

        self.assertEqual([], report.findings)

    def test_non_sensitive_key_from_the_same_container_is_ignored(self):
        source = textwrap.dedent(
            """
            record = {"name": "Ada", "phone": "555-0100"}
            publish_summary(record.get("name"))
            """
        )
        report = metadata.analyze_source(
            source,
            privacy_fields=("phone",),
            public_interfaces=("publish_summary",),
        )

        self.assertEqual([], report.findings)

    def test_unknown_propagation_without_public_sink_is_a_review_item(self):
        source = textwrap.dedent(
            """
            def remember(record):
                normalized = normalize_phone(record["phone"])
                cache[record["id"]] = normalized
            """
        )
        report = metadata.analyze_source(
            source,
            privacy_fields=("phone",),
            public_interfaces=("publish_summary",),
        )

        self.assertEqual(1, len(report.review_items))
        finding = report.review_items[0]
        self.assertEqual("unknown_propagation", finding.kind)
        self.assertIn("propagation semantics are not declared", finding.reason)

    def test_declared_safe_transform_is_a_declassification_point(self):
        source = textwrap.dedent(
            """
            def publish(record):
                publish_summary({"phone": redact(record["phone"])})
            """
        )
        report = metadata.analyze_source(
            source,
            privacy_fields=("phone",),
            public_interfaces=("publish_summary",),
            safe_transforms=("redact",),
        )

        self.assertEqual(1, len(report.confirmed_items))
        self.assertEqual([], report.review_items)

    def test_local_transform_flow_is_followed(self):
        source = textwrap.dedent(
            """
            def token(value):
                return value.upper()

            def build(record):
                return {"token": token(record["phone"])}

            publish_summary(build(record))
            """
        )
        report = metadata.analyze_source(
            source,
            privacy_fields=("phone",),
            public_interfaces=("publish_summary",),
        )

        self.assertEqual(1, len(report.confirmed_items))
        self.assertIn(
            "token",
            [item.label for item in report.confirmed_items[0].flow],
        )

    def test_report_serializes_the_review_explanation(self):
        source = textwrap.dedent(
            """
            record = {"phone": "555-0100"}
            summary = {"phone_token": summarize_phone(record["phone"])}
            del record["phone"]
            publish_summary(summary)
            """
        )
        report = metadata.analyze_source(
            source,
            privacy_fields=("phone",),
            public_interfaces=("publish_summary",),
        ).to_dict()

        self.assertEqual(1, report["summary"]["review_items"])
        self.assertEqual(1, len(report["review_items"]))
        self.assertIn("Removing the original field", report["explanation"])

    def test_config_aliases(self):
        config = metadata.normalize_config(
            {
                "sensitive_fields": ["customer.phone"],
                "public_apis": ["api.publish"],
            }
        )

        self.assertEqual(("customer.phone",), config.privacy_fields)
        self.assertTrue(config.is_public("client.api.publish"))

    def test_plugin_returns_one_issue_for_the_sample(self):
        source = textwrap.dedent(
            """
            record = {"phone": "555-0100"}
            summary = {"phone_token": summarize_phone(record["phone"])}
            del record["phone"]
            publish_summary(summary)
            """
        )

        class FakeContext:
            filename = "sample.py"
            file_data = io.BytesIO(source.encode("utf-8"))

        issues = plugin.confidential_metadata(
            FakeContext(),
            {
                "privacy_fields": ["phone"],
                "public_interfaces": ["publish_summary"],
            },
        )

        self.assertEqual(1, len(issues))
        self.assertEqual("B616", issues[0].test_id)
        self.assertIn("Removing the original field", issues[0].text)
