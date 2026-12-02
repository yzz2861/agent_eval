from urllib.parse import urljoin

import pytest

from webob.links import (
    Link,
    parse_link_header,
    relocate_link_header,
    relocate_response_links,
    serialize_link_header,
)
from webob.response import Response

OLD_BASE = "https://old.example.com/api/"
NEW_BASE = "https://region.example.net/api/"


def resolve_all(value, base):
    resolved = []

    for link in parse_link_header(value):
        context = urljoin(base, link.anchor) if link.anchor else base
        resolved.append((link.relations[0], urljoin(context, link.target)))

    return resolved


class TestParseSerialize:
    def test_parses_target_and_params(self):
        (link,) = parse_link_header(
            '</articles/1>; rel=original; rev=canonical'
        )

        assert link.target == "/articles/1"
        assert link.params == [("rel", "original"), ("rev", "canonical")]
        assert link.relations == ["original"]

    def test_quoted_comma_in_param_value(self):
        value = '</x>; rel=original; title="a, b"; note="c; d"'

        (link,) = parse_link_header(value)

        assert link.get("title") == "a, b"
        assert link.get("note") == "c; d"
        assert serialize_link_header([link]) == value

    def test_quoted_string_escapes(self):
        (link,) = parse_link_header(r'</x>; title="a \"b\" c"')

        assert link.get("title") == 'a "b" c'
        assert serialize_link_header([link]) == r'</x>; title="a \"b\" c"'

    def test_multiple_link_values(self):
        links = parse_link_header('</a>; rel=one, </b>; rel=two, </c>; rel=one')

        assert [link.target for link in links] == ["/a", "/b", "/c"]

    def test_round_trip_preserves_order_and_duplicates(self):
        value = (
            '</a>; rel="original alternate"; title="x, y", '
            '</b>; rel=original; anchor="/p/1", '
            '</c>; rel=original'
        )

        assert serialize_link_header(parse_link_header(value)) == value

    def test_invalid_link_value_raises(self):
        with pytest.raises(ValueError):
            parse_link_header("no-brackets")

    def test_link_equality_and_repr(self):
        link = Link("/a", [("rel", "original")])

        assert link == Link("/a", [("rel", "original")])
        assert link != Link("/b", [("rel", "original")])
        assert repr(link) == 'Link("/a", [("rel", "original")])'.replace(
            '"', "'"
        )


class TestRelocateLinkHeader:
    def test_relative_target_reexpressed_via_new_entry(self):
        value = '<https://old.example.com/api/articles/1>; rel=original'

        result = relocate_link_header(value, OLD_BASE, NEW_BASE)

        assert result == '<articles/1>; rel=original'
        assert resolve_all(result, NEW_BASE) == [
            ("original", "https://region.example.net/api/articles/1")
        ]

    def test_each_link_resolved_against_its_own_anchor(self):
        value = (
            '<comments>; rel=replies; anchor="articles/1", '
            '<https://old.example.com/api/articles/1>; rel=original'
        )

        result = relocate_link_header(value, OLD_BASE, NEW_BASE)

        assert resolve_all(result, NEW_BASE) == [
            ("replies", "https://region.example.net/api/articles/comments"),
            ("original", "https://region.example.net/api/articles/1"),
        ]

    def test_cross_site_anchor_is_not_rebased(self):
        value = (
            '<../../media/1>; rel=icon; '
            'anchor="https://cdn.other.org/posts/9"'
        )

        result = relocate_link_header(value, OLD_BASE, NEW_BASE)

        (link,) = parse_link_header(result)
        assert link.anchor == "https://cdn.other.org/posts/9"
        assert resolve_all(result, NEW_BASE) == [
            ("icon", "https://cdn.other.org/media/1")
        ]

    def test_duplicate_relations_all_relocated(self):
        value = (
            '<https://old.example.com/api/a>; rel=original, '
            '<https://old.example.com/api/b>; rel=original'
        )

        result = relocate_link_header(value, OLD_BASE, NEW_BASE)

        assert result == '<a>; rel=original, <b>; rel=original'

    def test_only_matching_relations_rewritten(self):
        untouched = '<https://old.example.com/api/c>; rel=alternate'
        value = (
            '<https://old.example.com/api/articles/1>; rel=original, '
            + untouched
        )

        result = relocate_link_header(
            value, OLD_BASE, NEW_BASE, rels="original"
        )

        assert result == '<articles/1>; rel=original, ' + untouched

    def test_rels_filter_accepts_multiple_relations(self):
        value = (
            '<https://old.example.com/api/a>; rel=original, '
            '<https://old.example.com/api/b>; rel=alternate'
        )

        result = relocate_link_header(
            value, OLD_BASE, NEW_BASE, rels=["original", "alternate"]
        )

        assert result == '<a>; rel=original, <b>; rel=alternate'

    def test_comma_param_value_survives_relocation(self):
        value = (
            '<https://old.example.com/api/articles/1>; rel=original; '
            'title="a, b"'
        )

        result = relocate_link_header(value, OLD_BASE, NEW_BASE)

        assert result == '<articles/1>; rel=original; title="a, b"'

    def test_round_trip_returns_same_resources(self):
        value = (
            '<comments>; rel=replies; anchor="articles/1", '
            '<https://old.example.com/api/articles/2>; rel=original; '
            'title="x, y", '
            '<../media/1>; rel=icon; anchor="https://cdn.other.org/p/9"'
        )

        forward = relocate_link_header(value, OLD_BASE, NEW_BASE)
        back = relocate_link_header(forward, NEW_BASE, OLD_BASE)

        assert resolve_all(back, OLD_BASE) == resolve_all(value, OLD_BASE)


class TestRelocateResponseLinks:
    def make_response(self, *link_headers):
        response = Response(text="body")

        for value in link_headers:
            response.headers.add("Link", value)

        return response

    def test_multiple_link_headers_all_relocated(self):
        response = self.make_response(
            '<https://old.example.com/api/a>; rel=original',
            '<https://old.example.com/api/b>; rel=original',
        )

        result = relocate_response_links(response, OLD_BASE, NEW_BASE)

        assert result is response
        assert response.headers.getall("Link") == [
            '<a>; rel=original',
            '<b>; rel=original',
        ]

    def test_unmatched_link_values_kept_verbatim(self):
        untouched = '<https://old.example.com/api/c>; rel=alternate'
        response = self.make_response(
            '<https://old.example.com/api/a>; rel=original, ' + untouched
        )

        relocate_response_links(response, OLD_BASE, NEW_BASE, rels="original")

        assert response.headers.getall("Link") == [
            '<a>; rel=original, ' + untouched
        ]

    def test_response_round_trip(self):
        response = self.make_response(
            '<comments>; rel=replies; anchor="articles/1", '
            '<https://old.example.com/api/articles/2>; rel=original; '
            'title="x, y"',
            '<../media/1>; rel=icon; anchor="https://cdn.other.org/p/9"',
        )
        before = [
            resolve_all(value, OLD_BASE)
            for value in response.headers.getall("Link")
        ]

        relocate_response_links(response, OLD_BASE, NEW_BASE)
        relocate_response_links(response, NEW_BASE, OLD_BASE)

        after = [
            resolve_all(value, OLD_BASE)
            for value in response.headers.getall("Link")
        ]
        assert after == before

    def test_response_without_link_headers_is_untouched(self):
        response = self.make_response()

        relocate_response_links(response, OLD_BASE, NEW_BASE)

        assert "Link" not in response.headers
