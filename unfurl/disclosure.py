#!/usr/bin/env python3

"""Role-based disclosure policy and public projection for unfurl graphs.

Unfurl's graph expands everything it finds -- the userinfo in an authority, a
signature query parameter, the base64 decoding of either -- and every export
shows it all to every reader. Masking the top-level string does not help: the
same value reappears as child nodes, and an encoding of it (base64, hex,
percent-escaped) recovers it directly.

This module classifies each node by field role -- credential, business
identifier, or ordinary parameter -- and projects the parsed graph into a
public form that keeps the structure (nodes, edges, keys, data types) but
withholds restricted values and scrubs them (and their directly recoverable
encodings) out of every remaining label, value, and hover. The original
values are returned separately as a private lookup map, keyed by node id, for
whoever is allowed to hold them.

Two rules keep the projection safe as parsers evolve:

Inheritance is one-way, toward stricter. A node with no classification of its
own inherits the strictest restriction of its ancestors, so a derived decoding
(an unquoted form, a base64 decode, a split pair) can never be *less*
restricted than what it was derived from. Unknown parser output gets no
classification of its own, so it inherits -- and an unknown *role* maps to the
strictest level.

Classification happens at projection time, not parse time. The Unfurl instance
keeps the full private graph; projecting applies a policy to it. Tightening
the policy (say, treating identifiers as secrets) is a fresh projection of the
same graph -- the original input is not re-parsed.
"""

import base64
import binascii
import re
import urllib.parse

# Field roles. A role says what kind of thing a field carries; the policy says
# how restricted each role is.
ROLE_CREDENTIAL = 'credential'
ROLE_IDENTIFIER = 'identifier'
ROLE_PARAMETER = 'parameter'

# Restriction levels, ordered: a higher number is more restricted. Inheritance
# takes the maximum along a line of ancestry.
LEVEL_PUBLIC = 0
LEVEL_RESTRICTED = 1
LEVEL_SECRET = 2

LEVEL_NAMES = {
    LEVEL_PUBLIC: 'public',
    LEVEL_RESTRICTED: 'restricted',
    LEVEL_SECRET: 'secret',
}

DEFAULT_ROLE_LEVELS = {
    ROLE_CREDENTIAL: LEVEL_SECRET,
    ROLE_IDENTIFIER: LEVEL_RESTRICTED,
    ROLE_PARAMETER: LEVEL_PUBLIC,
}

# What a withheld or scrubbed value is replaced with. Fixed-length on purpose:
# a length-preserving mask would leak the value's length.
REDACTED_PLACEHOLDER = '[redacted]'

# Substring scrubbing replaces restricted values wherever they appear inside
# other nodes' text. Length floors keep that from destroying the graph: a
# one-character identifier ("id=1") replaced everywhere would erase half the
# labels. Credentials get the lowest floors because the cost of leaking one is
# highest; anything long enough to be a real secret is scrubbed graph-wide.
_CREDENTIAL_ANCESTOR_MIN = 1
_CREDENTIAL_GLOBAL_MIN = 4
_IDENTIFIER_ANCESTOR_MIN = 4
_IDENTIFIER_GLOBAL_MIN = 8

# Data types whose value is sensitive by nature, wherever they appear.
_DATA_TYPE_ROLES = {
    'url.password': ROLE_CREDENTIAL,
    'url.username': ROLE_IDENTIFIER,
}

# Query-pair keys (compared case-insensitively) that carry credentials: signing
# and session material, tokens, keys, passwords.
_CREDENTIAL_KEYS = frozenset({
    'api_key', 'apikey', 'auth', 'authorization', 'auth_token', 'access_token',
    'bearer', 'client_secret', 'csrf', 'csrf_token', 'id_token', 'jwt', 'key',
    'oauth_token', 'pass', 'passwd', 'password', 'private_key', 'pwd',
    'refresh_token', 'secret', 'session', 'session_key', 'sessionid', 'sid',
    'sig', 'signature', 'ticket', 'token', 'xsrf', 'xsrf_token',
})
_CREDENTIAL_SUFFIXES = (
    '_token', '_secret', '_sig', '_signature', '_key', '_pwd', '_password',
    '_ticket',
)

# Query-pair keys that carry business identifiers: who or which account, not
# proof of anything.
_IDENTIFIER_KEYS = frozenset({
    'account', 'acct', 'cid', 'client_id', 'customer', 'email', 'guid', 'id',
    'login', 'mail', 'msisdn', 'phone', 'sub', 'uid', 'user', 'user_id',
    'userid', 'username', 'uuid',
})
_IDENTIFIER_SUFFIXES = (
    '_id', '_uid', '_email', '_uuid', '_guid', '_user',
)

# A JWT is a signed credential wherever it turns up, regardless of field name.
_JWT_VALUE_RE = re.compile(r'^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$')


def classify(data_type, key, value):
    """The field role for a node, or None if nothing is known about it.

    None means "inherit": the node takes the strictest restriction of its
    ancestors. Returning a role for everything unknown would instead have to
    guess a level, and guessing either way is wrong -- too strict hides the
    graph, too loose leaks.
    """
    role = _DATA_TYPE_ROLES.get(data_type)
    if role:
        return role

    if isinstance(value, str) and _JWT_VALUE_RE.match(value):
        return ROLE_CREDENTIAL

    if data_type == 'url.query.pair' and isinstance(key, str):
        normalized = key.strip().lower()
        if normalized in _CREDENTIAL_KEYS or normalized.endswith(_CREDENTIAL_SUFFIXES):
            return ROLE_CREDENTIAL
        if normalized in _IDENTIFIER_KEYS or normalized.endswith(_IDENTIFIER_SUFFIXES):
            return ROLE_IDENTIFIER
        return ROLE_PARAMETER

    return None


class DisclosurePolicy:
    """How restricted each field role is, and how nodes are classified.

    The default policy withholds credentials outright, restricts business
    identifiers, and leaves ordinary parameters public. Pass role_levels to
    shift a role, or classifier to replace the classification rules entirely.
    """

    def __init__(self, role_levels=None, classifier=None):
        self.role_levels = dict(DEFAULT_ROLE_LEVELS)
        if role_levels:
            self.role_levels.update(role_levels)
        self.classifier = classifier or classify

    def classify(self, data_type, key, value):
        return self.classifier(data_type, key, value)

    def level_for(self, role):
        """The restriction level for a role; None means the node itself is
        unclassified and inherits. A role the policy doesn't know maps to the
        strictest level -- an unrecognized classification must fail closed."""
        if role is None:
            return None
        return self.role_levels.get(role, LEVEL_SECRET)

    def tightened(self, **role_levels):
        """A new policy with the given roles raised (never lowered) to the
        given levels. Re-projecting a parsed graph with the result needs no
        re-parsing -- projection reads only the retained graph."""
        merged = dict(self.role_levels)
        for role, level in role_levels.items():
            merged[role] = max(merged.get(role, LEVEL_PUBLIC), level)
        return DisclosurePolicy(role_levels=merged, classifier=self.classifier)


def _effective_levels(unfurl_instance, policy):
    """(level, role) per node id, with inheritance toward stricter resolved.

    Node ids are handed out as nodes are created, so a parent always has a
    smaller id than its children; processing in id order means every parent is
    resolved before any child that inherits from it.
    """
    levels = {}
    for node in sorted(unfurl_instance.nodes.values(), key=lambda n: n.node_id):
        role = policy.classify(node.data_type, node.key, node.value)
        own_level = policy.level_for(role)

        best_level = own_level if own_level is not None else LEVEL_PUBLIC
        best_role = role if own_level is not None else None

        for parent in unfurl_instance.graph.predecessors(node):
            parent_level, parent_role = levels.get(parent.node_id, (LEVEL_PUBLIC, None))
            if parent_level > best_level:
                best_level, best_role = parent_level, parent_role

        levels[node.node_id] = (best_level, best_role)
    return levels


def _ancestor_ids(unfurl_instance, node):
    """Every node id above this one in the graph, following all parents."""
    seen = set()
    stack = list(unfurl_instance.graph.predecessors(node))
    while stack:
        ancestor = stack.pop()
        if ancestor.node_id in seen:
            continue
        seen.add(ancestor.node_id)
        stack.extend(unfurl_instance.graph.predecessors(ancestor))
    return seen


def _recoverable_variants(value):
    """The value plus the encodings a reader could trivially reverse.

    Showing base64 (or hex, or a percent-escaped form) of a withheld value is
    showing the value, so the public projection scrubs these alongside it.
    """
    raw = value.encode('utf-8')
    variants = {
        value,
        urllib.parse.quote(value, safe=''),
        urllib.parse.quote_plus(value),
        base64.b64encode(raw).decode('ascii'),
        base64.urlsafe_b64encode(raw).decode('ascii'),
        base64.b64encode(raw).decode('ascii').rstrip('='),
        base64.urlsafe_b64encode(raw).decode('ascii').rstrip('='),
        binascii.hexlify(raw).decode('ascii'),
    }
    variants.discard('')
    return variants


def _scrub_text(text, variants):
    """Replace every variant in the text with the redaction placeholder.

    Longest first, so a variant that is a prefix of another can't consume the
    shared part and leave the rest of the longer one standing.
    """
    if not isinstance(text, str) or not text:
        return text
    for variant in sorted(variants, key=len, reverse=True):
        if variant:
            text = text.replace(variant, REDACTED_PLACEHOLDER)
    return text


def _withheld_label(key, role):
    role_text = role or 'restricted'
    if key not in (None, ''):
        return f'{key}: [withheld {role_text}]'
    return f'[withheld {role_text}]'


def _withheld_hover(hover, role):
    note = (f'This value is withheld from the public projection because the '
            f'field is classified as a {role or "restricted"} role. The '
            f'original is held separately in the private lookup map.')
    return f'{hover}<br><br>{note}' if hover else note


def project(unfurl_instance, policy=None):
    """Project a parsed graph into its public form plus a private lookup map.

    Returns (public_unfurl, private_mapping). The public Unfurl instance has
    the same node ids, edges, keys, and data types as the original, so every
    export (vis.js JSON, full JSON, 3D JSON, text tree) works on it unchanged
    -- but restricted values are withheld, and no remaining text contains a
    restricted value or an encoding that directly recovers one. The private
    mapping holds the original node contents for every node the projection
    altered, keyed by node id; it is returned separately precisely so it can
    be held separately.

    The input instance is not modified, and its graph is all this reads:
    projecting again with a tightened policy does not re-parse the input.
    """
    # Imported here rather than at module load: core imports this module, so a
    # top-level import of core from here would be circular.
    from unfurl.core import Unfurl

    policy = policy or DisclosurePolicy()
    levels = _effective_levels(unfurl_instance, policy)

    # Build the scrub sets. A restricted value is scrubbed from its ancestors
    # at any realistic length (their labels are where the value was split out
    # of, so that is where it verbatim reappears), and from every node in the
    # graph once it is long enough that a match can't be a coincidence (a copy
    # of a token under a sibling branch is still the token).
    ancestor_scrubs = {}
    global_scrubs = set()

    for node in list(unfurl_instance.graph.nodes()):
        level, role = levels[node.node_id]
        if level <= LEVEL_PUBLIC or not isinstance(node.value, str) or not node.value:
            continue

        variants = _recoverable_variants(node.value)
        if role == ROLE_CREDENTIAL:
            ancestor_min = _CREDENTIAL_ANCESTOR_MIN
            global_min = _CREDENTIAL_GLOBAL_MIN
        else:
            ancestor_min = _IDENTIFIER_ANCESTOR_MIN
            global_min = _IDENTIFIER_GLOBAL_MIN

        global_scrubs.update(v for v in variants if len(v) >= global_min)

        ancestor_variants = {v for v in variants if len(v) >= ancestor_min}
        for ancestor_id in _ancestor_ids(unfurl_instance, node):
            ancestor_scrubs.setdefault(ancestor_id, set()).update(ancestor_variants)

    public = Unfurl(remote_lookups=False)
    private_nodes = {}

    for node in sorted(unfurl_instance.nodes.values(), key=lambda n: n.node_id):
        level, role = levels[node.node_id]
        scrubs = global_scrubs | ancestor_scrubs.get(node.node_id, set())

        if level > LEVEL_PUBLIC:
            if isinstance(node.value, str) and node.value:
                scrubs = scrubs | _recoverable_variants(node.value)
            cloned = Unfurl.Node(
                node.node_id, data_type=node.data_type, key=node.key, value=None,
                label=_withheld_label(node.key, role),
                hover=_withheld_hover(_scrub_text(node.hover, scrubs), role),
                parent_id=node.parent_id,
                incoming_edge_config=node.incoming_edge_config,
                extra_options=node.extra_options)
            private_nodes[str(node.node_id)] = dict(node.to_dict())
        else:
            new_value = _scrub_text(node.value, scrubs)
            new_label = _scrub_text(node.label, scrubs)
            new_hover = _scrub_text(node.hover, scrubs)
            cloned = Unfurl.Node(
                node.node_id, data_type=node.data_type, key=node.key,
                value=new_value, label=new_label, hover=new_hover,
                parent_id=node.parent_id,
                incoming_edge_config=node.incoming_edge_config,
                extra_options=node.extra_options)
            if (new_value, new_label, new_hover) != (node.value, node.label, node.hover):
                private_nodes[str(node.node_id)] = dict(node.to_dict())

        public.nodes[node.node_id] = cloned
        public.graph.add_node(cloned)

    for source, target in unfurl_instance.graph.edges():
        public.graph.add_edge(
            public.nodes[source.node_id], public.nodes[target.node_id])

    public.total_nodes = unfurl_instance.total_nodes
    public.next_id = unfurl_instance.next_id

    private_mapping = {
        'format': 'unfurl-disclosure-map/1',
        'role_levels': dict(policy.role_levels),
        'nodes': private_nodes,
    }
    return public, private_mapping
