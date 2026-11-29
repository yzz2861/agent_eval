import base64
import binascii
import json
import secrets
import unittest
import urllib.parse

from unfurl import disclosure
from unfurl.core import Unfurl


def drill_secret(prefix='drill'):
    """A random stand-in secret for disclosure drills.

    Random per run, so the tests can't pass by matching a hardcoded string
    that happens to be handled specially somewhere.
    """
    return f'{prefix}-{secrets.token_hex(16)}'


def unfurl_url(url):
    test = Unfurl(remote_lookups=False)
    test.add_to_queue(data_type='url', key=None, value=url)
    test.parse_queue()
    return test


def public_exports(public):
    """Every export format of a projected graph, as {name: text}."""
    return {
        'visjs_json': json.dumps(public.generate_json()),
        'full_json': str(public.generate_full_json()),
        '3d_json': json.dumps(public.generate_3d_json()),
        'text_tree': public.generate_text_tree(detailed=True),
    }


def public_blob(public):
    return '\n'.join(public_exports(public).values())


class TestClassification(unittest.TestCase):

    def test_roles_are_separated_by_field(self):
        policy = disclosure.DisclosurePolicy()
        self.assertEqual(
            disclosure.ROLE_CREDENTIAL, policy.classify('url.password', 'Password', 'x'))
        self.assertEqual(
            disclosure.ROLE_IDENTIFIER, policy.classify('url.username', 'Username', 'x'))
        self.assertEqual(
            disclosure.ROLE_CREDENTIAL, policy.classify('url.query.pair', 'sig', 'x'))
        self.assertEqual(
            disclosure.ROLE_CREDENTIAL, policy.classify('url.query.pair', 'OAuth_Token', 'x'))
        self.assertEqual(
            disclosure.ROLE_IDENTIFIER, policy.classify('url.query.pair', 'user_id', 'x'))
        self.assertEqual(
            disclosure.ROLE_PARAMETER, policy.classify('url.query.pair', 'q', 'x'))

    def test_unknown_parser_output_has_no_role_of_its_own(self):
        """Unknown output inherits; it must not be guessed more permissive."""
        policy = disclosure.DisclosurePolicy()
        self.assertIsNone(policy.classify('some.future.type', 'key', 'value'))
        # And a role the policy doesn't recognize fails closed.
        self.assertEqual(disclosure.LEVEL_SECRET, policy.level_for('unheard-of-role'))

    def test_jwt_shaped_value_is_a_credential_wherever_it_appears(self):
        policy = disclosure.DisclosurePolicy()
        jwt = ('eyJhbGciOiJIUzI1NiJ9.'
               'eyJzdWIiOiIxMjM0NTY3ODkwIn0.'
               'dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U')
        self.assertEqual(
            disclosure.ROLE_CREDENTIAL, policy.classify('string', None, jwt))


class TestPublicProjection(unittest.TestCase):

    def test_credentials_identifiers_and_parameters_are_treated_separately(self):
        password = drill_secret('pw')
        token = drill_secret('tok')
        user_id = drill_secret('uid')
        normal = drill_secret('q')
        url = (f'https://drilluser:{password}@example.com/path'
               f'?sig={token}&user_id={user_id}&q={normal}')

        private_graph = unfurl_url(url)
        public, private_map = private_graph.project()

        blob = public_blob(public)
        for restricted in (password, token, user_id):
            self.assertNotIn(restricted, blob)

        # Ordinary parameters and the destination stay visible.
        self.assertIn(normal, blob)
        self.assertIn('example.com', blob)

        # The structure is intact: every node and edge survives projection.
        self.assertEqual(private_graph.total_nodes, public.total_nodes)
        self.assertEqual(
            private_graph.graph.number_of_edges(), public.graph.number_of_edges())

        # The private map, held separately, is what still knows the values.
        map_json = json.dumps(private_map)
        for restricted in (password, token, user_id):
            self.assertIn(restricted, map_json)

    def test_top_level_and_shared_labels_are_scrubbed(self):
        """Masking only the restricted nodes is not enough: the root URL and
        the authority node carry the same secrets as substrings."""
        password = drill_secret('pw')
        token = drill_secret('tok')
        url = f'https://drilluser:{password}@example.com/path?sig={token}'

        public, _ = unfurl_url(url).project()

        root_label = public.nodes[1].label
        self.assertNotIn(password, root_label)
        self.assertNotIn(token, root_label)
        self.assertIn(disclosure.REDACTED_PLACEHOLDER, root_label)
        self.assertIn('example.com', root_label)

        authority = [n for n in public.nodes.values() if n.data_type == 'url.authority']
        self.assertTrue(authority)
        self.assertNotIn(password, authority[0].label)
        self.assertIn('example.com', authority[0].label)

    def test_derived_decodings_inherit_the_restriction(self):
        """A percent-decoded child of a credential must not be shown even
        though nothing about the child itself names a sensitive field."""
        secret = drill_secret('sig') + '/+='
        quoted = urllib.parse.quote_plus(secret)
        url = f'https://example.com/callback?sig={quoted}'

        private_graph = unfurl_url(url)
        # Sanity check: the parser really did derive the raw secret.
        self.assertTrue(any(n.value == secret for n in private_graph.nodes.values()))

        public, _ = private_graph.project()
        blob = public_blob(public)
        self.assertNotIn(secret, blob)
        self.assertNotIn(quoted, blob)

    def test_base64_decode_of_a_token_stays_secret(self):
        secret = drill_secret('payload')
        encoded = base64.urlsafe_b64encode(secret.encode()).decode()
        url = f'https://example.com/?token={encoded}'

        private_graph = unfurl_url(url)
        # Sanity check: the base64 parser really did recover the secret.
        self.assertTrue(any(n.value == secret for n in private_graph.nodes.values()))

        public, _ = private_graph.project()
        blob = public_blob(public)
        self.assertNotIn(secret, blob)
        self.assertNotIn(encoded, blob)

    def test_encodings_of_a_secret_cannot_recover_it(self):
        """A copy of the secret under an innocent-looking parameter -- or its
        base64/hex form anywhere in the graph -- is still the secret."""
        secret = drill_secret('sig')
        raw = secret.encode()
        b64 = base64.urlsafe_b64encode(raw).decode().rstrip('=')
        hexed = binascii.hexlify(raw).decode()
        url = f'https://example.com/?sig={secret}&note={b64}&sum={hexed}'

        private_graph = unfurl_url(url)
        public, _ = private_graph.project()
        blob = public_blob(public)
        self.assertNotIn(secret, blob)
        self.assertNotIn(b64, blob)
        self.assertNotIn(hexed, blob)

    def test_malformed_and_defanged_inputs_do_not_leak(self):
        """Exception paths and cleaned inputs get the same policy."""
        password = drill_secret('pw')
        token = drill_secret('tok')

        # The invalid port makes urlparse raise inside the URL parser; the
        # nodes queued before the exception are still in the graph.
        bad_port = f'https://drilluser:{password}@example.com:99999/p?sig={token}'
        public, _ = unfurl_url(bad_port).project()
        blob = public_blob(public)
        self.assertNotIn(password, blob)
        self.assertNotIn(token, blob)

        # Defanged input is refanged into a cleaned child that carries the
        # secrets verbatim; projection must scrub that whole chain.
        defanged = f'hxxps://drilluser[:]{password}[@]evil[.]com/?sig={token}'
        public, _ = unfurl_url(defanged).project()
        blob = public_blob(public)
        self.assertNotIn(password, blob)
        self.assertNotIn(token, blob)

    def test_projection_tolerates_non_string_values(self):
        """Timestamps and friends put non-string values in nodes."""
        token = drill_secret('tok')
        url = f'https://example.com/1699999999/?sig={token}'
        public, _ = unfurl_url(url).project()
        self.assertNotIn(token, public_blob(public))

    def test_every_export_format_withholds(self):
        password = drill_secret('pw')
        token = drill_secret('tok')
        url = f'https://drilluser:{password}@example.com/a?sig={token}&lang=en'

        public, _ = unfurl_url(url).project()
        for name, blob in public_exports(public).items():
            with self.subTest(export=name):
                self.assertNotIn(password, blob)
                self.assertNotIn(token, blob)
                self.assertIn('example.com', blob)

    def test_private_map_covers_every_altered_node(self):
        password = drill_secret('pw')
        token = drill_secret('tok')
        url = f'https://drilluser:{password}@example.com/?sig={token}'

        private_graph = unfurl_url(url)
        public, private_map = private_graph.project()

        # Every node whose public form differs is recoverable from the map.
        for node_id, original in private_map['nodes'].items():
            node = private_graph.nodes[int(node_id)]
            self.assertEqual(node.value, original['value'])
            self.assertEqual(node.label, original['label'])

        # The withheld nodes still exist publicly, labeled by what they are.
        withheld_labels = [n.label for n in public.nodes.values()
                           if '[withheld' in str(n.label)]
        self.assertTrue(any('Password' in label for label in withheld_labels))


class TestPolicyTightening(unittest.TestCase):

    def test_tightened_policy_reprojects_without_reparsing(self):
        identifier = drill_secret('uid')
        normal = drill_secret('q')
        url = f'https://example.com/?user_id={identifier}&q={normal}'

        private_graph = unfurl_url(url)
        nodes_before = private_graph.total_nodes

        default_public, _ = private_graph.project()
        default_blob = public_blob(default_public)
        self.assertNotIn(identifier, default_blob)
        self.assertIn(normal, default_blob)

        # Tighten: ordinary parameters become restricted too. Same instance,
        # no re-parse -- the graph object is all the projection reads.
        strict = disclosure.DisclosurePolicy().tightened(
            parameter=disclosure.LEVEL_RESTRICTED)
        strict_public, strict_map = private_graph.project(strict)
        strict_blob = public_blob(strict_public)
        self.assertNotIn(identifier, strict_blob)
        self.assertNotIn(normal, strict_blob)
        self.assertIn(normal, json.dumps(strict_map))

        self.assertEqual(nodes_before, private_graph.total_nodes)

        # The original projection is still reproducible afterwards.
        again_public, _ = private_graph.project()
        self.assertIn(normal, public_blob(again_public))

    def test_tightening_never_lowers_a_role(self):
        policy = disclosure.DisclosurePolicy().tightened(
            credential=disclosure.LEVEL_PUBLIC)
        self.assertEqual(
            disclosure.LEVEL_SECRET, policy.role_levels[disclosure.ROLE_CREDENTIAL])


class TestCliPublicProjection(unittest.TestCase):

    def test_public_csv_export_and_private_map_file(self):
        import io
        import os
        import tempfile
        from unittest import mock
        from unfurl import cli

        token = drill_secret('tok')
        url = f'https://example.com/?sig={token}&lang=en'

        temp_dir = tempfile.mkdtemp(prefix='unfurl-disclosure-')
        csv_path = os.path.join(temp_dir, 'out.csv')
        map_path = os.path.join(temp_dir, 'map.json')

        argv = ['unfurl', '--public', '--private-map', map_path,
                '-o', csv_path, url]
        with (mock.patch.object(cli.sys, 'argv', argv),
              mock.patch.object(cli.sys, 'stdout', io.StringIO())):
            cli.command_line_interface()

        with open(csv_path, encoding='utf-8') as f:
            csv_text = f.read()
        self.assertNotIn(token, csv_text)
        self.assertIn('example.com', csv_text)

        with open(map_path, encoding='utf-8') as f:
            private_map = json.load(f)
        self.assertIn(token, json.dumps(private_map))


if __name__ == '__main__':
    unittest.main()
