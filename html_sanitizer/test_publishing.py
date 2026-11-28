from unittest import TestCase

from .publishing import MockCache, OfflinePublishingService
from .sanitizer import Sanitizer


class PublishingTestCase(TestCase):
    def test_retraction_workflow_records_consumed_sources_and_cleanup_evidence(self):
        sanitizer = Sanitizer()
        cache = MockCache()
        service = OfflinePublishingService(sanitizer, cache, clock=lambda: "2026-11-29T08:00:00+08:00")
        source_html = """
            <h1>Retracted article</h1>
            <p id="lead">Site and email keep this paragraph.</p>
            <p><a id="archive-link" href="https://example.invalid/archive">Archive</a></p>
            <script>alert('old draft')</script>
        """
        credential = service.issue_credential(source_html)

        source_by_tag = {
            source.tag: source.element_id
            for source in credential.manifest.sources
        }
        self.assertIn("p", source_by_tag)
        self.assertIn("script", source_by_tag)
        script_id = source_by_tag["script"]
        self.assertNotIn(script_id, credential.manifest.consumed)
        self.assertIn(script_id, credential.manifest.removed)

        first_p, second_p = tuple(
            retained.element_id
            for retained in credential.manifest.retained
            if retained.tag == "p"
        )
        link_id = next(
            retained.element_id
            for retained in credential.manifest.retained
            if retained.tag == "a"
        )
        site = service.publish_artifact(
            credential,
            artifact_type="site",
            placeholder="SITE_CACHE_PLACEHOLDER",
            consumed_source_ids=(first_p, link_id),
        )
        email = service.publish_artifact(
            credential,
            artifact_type="email",
            placeholder="EMAIL_CACHE_PLACEHOLDER",
            consumed_source_ids=(link_id,),
        )
        printed = service.publish_artifact(
            credential,
            artifact_type="print",
            placeholder="PRINT_CACHE_PLACEHOLDER",
            consumed_source_ids=(second_p,),
        )

        self.assertEqual(
            cache.get_placeholder(site.cache_key),
            "SITE_CACHE_PLACEHOLDER",
        )
        self.assertEqual(site.consumed_source_ids, (first_p, link_id))
        self.assertEqual(email.consumed_source_ids, (link_id,))
        self.assertEqual(printed.consumed_source_ids, (second_p,))

        tightened = Sanitizer(
            {
                "tags": {"h1", "p"},
                "attributes": {},
                "empty": set(),
                "separate": {"p"},
            }
        )
        request = service.request_permission_cleanup(credential, tightened)

        self.assertEqual(request.affected_artifact_types, ("email", "site"))

        cancelled = service.cancel_cleanup(
            request,
            reason="Legal review needs another pass",
        )
        self.assertEqual(cancelled.status, "cancelled")
        unproven = service.unproven_artifacts(tightened)
        self.assertEqual(
            [item.artifact_type for item in unproven],
            ["email", "site"],
        )
        self.assertEqual(
            unproven[0].affected_source_ids,
            (link_id,),
        )
        self.assertTrue(cache.contains(site.cache_key))
        self.assertTrue(cache.contains(printed.cache_key))
        self.assertIsNone(service.cleanup_evidence(credential, "print"))

        new_request = service.request_permission_cleanup(credential, tightened)
        completed, evidence = service.apply_cleanup(new_request, tightened)

        self.assertEqual(completed.status, "completed")
        self.assertEqual(
            [item.artifact_type for item in evidence],
            ["email", "site"],
        )
        site_evidence = service.cleanup_evidence(credential, "site")
        self.assertEqual(site_evidence.old_cache_key, site.cache_key)
        self.assertNotEqual(site_evidence.new_cache_key, site.cache_key)
        self.assertFalse(cache.contains(site.cache_key))
        self.assertTrue(cache.contains(site_evidence.new_cache_key))
        self.assertEqual(
            cache.get_placeholder(site_evidence.new_cache_key),
            "SITE_CACHE_PLACEHOLDER",
        )
        self.assertNotIn("<a ", cache.get(site_evidence.new_cache_key))
        self.assertTrue(cache.contains(printed.cache_key))
        self.assertEqual(service.unproven_artifacts(tightened), ())

    def test_cleanup_only_includes_artifacts_that_consume_affected_elements(self):
        sanitizer = Sanitizer()
        service = OfflinePublishingService(sanitizer, MockCache())
        credential = service.issue_credential(
            '<p>Affected</p><h2>Unaffected</h2>'
        )
        affected, unaffected = tuple(
            retained.element_id
            for retained in credential.manifest.retained
        )
        self.assertEqual(
            [
                credential.manifest.retained_by_id(element_id).tag
                for element_id in (affected, unaffected)
            ],
            ["p", "h2"],
        )
        service.publish_artifact(
            credential,
            artifact_type="site",
            placeholder="SITE",
            consumed_source_ids=(unaffected,),
        )
        service.publish_artifact(
            credential,
            artifact_type="print",
            placeholder="PRINT",
            consumed_source_ids=(affected,),
        )

        tightened = Sanitizer(
            {
                "tags": {"p"},
                "attributes": {},
                "empty": set(),
                "separate": {"p"},
            }
        )
        request = service.request_permission_cleanup(credential, tightened)

        self.assertEqual(request.affected_artifact_types, ("site",))

    def test_sanitization_manifest_tracks_retained_and_unwrapped_sources(self):
        result = Sanitizer().sanitize_with_manifest(
            "<div><b>bold</b><script>unsafe</script></div>"
        )
        source_by_tag = {source.tag: source.element_id for source in result.manifest.sources}

        self.assertIn(source_by_tag["div"], result.manifest.consumed)
        self.assertIn(source_by_tag["b"], result.manifest.consumed)
        self.assertNotIn(source_by_tag["b"], result.manifest.removed)
        self.assertNotIn(source_by_tag["script"], result.manifest.consumed)
        self.assertIn(source_by_tag["script"], result.manifest.removed)
        self.assertNotIn("data-html-sanitizer-source-id", result.html)

    def test_dangerous_nested_subtree_is_not_consumed(self):
        result = Sanitizer().sanitize_with_manifest(
            "<p>safe<script>unsafe</script></p>"
        )
        script_id = next(
            source.element_id
            for source in result.manifest.sources
            if source.tag == "script"
        )

        self.assertEqual(result.html, "<p>safe</p>")
        self.assertNotIn(script_id, result.manifest.consumed)
        self.assertIn(script_id, result.manifest.removed)
