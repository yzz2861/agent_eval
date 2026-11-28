"""
Side-by-side preservation review of two captures of the same interface.

Two collection devices can record overlapping traffic.  Typical damage is:

* one capture is missing its beginning (the SHB/IDB prefix is gone);
* the other capture spans a device restart, represented by a second Section
  Header Block.  Every section is a separate *generation*: packet counters
  and timestamps restart there, so packets from different generations can
  look identical on the wire but must never be treated as a true overlap.

The review always produces three independent, parallel opinions:

* ``true_overlap``  - packets seen on the same interface in the same
  generation of both captures;
* ``only_in_a`` / ``only_in_b`` - uncovered packets, present in just one
  capture;
* ``cross_generation`` - packets whose wire bytes match across a generation
  boundary and therefore cannot be compared directly.

Byte order is interpreted per section (see :mod:`pcapng.recovery`); the
reconciliation works on decoded values and is unaffected by two sections
using different endianness.
"""

import hashlib

from pcapng import blocks as blocks_module
from pcapng.recovery import load_capture


class InterfaceIdentity(object):
    """
    Stable identity of an interface, independent of the numeric interface
    id used inside a particular section.

    The fingerprint prefers the descriptive IDB options (name, hardware,
    MAC/IP addresses, link type, snap length).  When a headless capture has
    lost its IDB, the fingerprint degrades gracefully and still matches the
    corresponding interface when the remaining evidence agrees.
    """

    __slots__ = [
        "link_type",
        "snaplen",
        "if_name",
        "if_hardware",
        "if_mac",
        "if_ipv4",
        "if_ipv6",
    ]

    def __init__(
        self,
        link_type=None,
        snaplen=None,
        if_name=None,
        if_hardware=None,
        if_mac=None,
        if_ipv4=None,
        if_ipv6=None,
    ):
        self.link_type = link_type
        self.snaplen = snaplen
        self.if_name = if_name
        self.if_hardware = if_hardware
        self.if_mac = if_mac
        self.if_ipv4 = if_ipv4
        self.if_ipv6 = if_ipv6

    @classmethod
    def from_idb(cls, idb):
        options = idb.options

        def get(name):
            return options[name] if name in options else None

        return cls(
            link_type=idb.link_type,
            snaplen=idb.snaplen,
            if_name=get("if_name"),
            if_hardware=get("if_hardware"),
            if_mac=get("if_MACaddr"),
            if_ipv4=get("if_IPv4addr"),
            if_ipv6=get("if_IPv6addr"),
        )

    @classmethod
    def unknown(cls):
        """Identity used when the IDB was lost together with the prefix."""
        return cls()

    def evidence(self):
        """Tuple of the fields actually known, used for compatibility."""
        return tuple(
            value
            for value in (
                self.link_type,
                self.snaplen,
                self.if_name,
                self.if_hardware,
                self.if_mac,
                tuple(self.if_ipv4) if self.if_ipv4 is not None else None,
                tuple(self.if_ipv6) if self.if_ipv6 is not None else None,
            )
            if value is not None
        )

    def is_compatible(self, other):
        """
        Return whether two identities may describe the same interface.

        Every field known on *both* sides must agree.  An unknown identity
        (lost IDB) is compatible with anything, since it carries no
        contradicting evidence.
        """
        if not isinstance(other, InterfaceIdentity):
            return False
        for field in self.__slots__:
            left = getattr(self, field)
            right = getattr(other, field)
            if left is None or right is None:
                continue
            if left != right:
                return False
        return True

    @property
    def key(self):
        """Stable hashable key for grouping identical, fully-known identities."""
        return self.evidence()

    def __eq__(self, other):
        return (
            isinstance(other, InterfaceIdentity)
            and self.evidence() == other.evidence()
        )

    def __hash__(self):
        return hash(self.evidence())

    def __repr__(self):
        return "<InterfaceIdentity {0}>".format(
        " ".join(
            "{0}={1!r}".format(name, getattr(self, name))
            for name in self.__slots__
            if getattr(self, name) is not None
        )
    )


class PacketRecord(object):
    """A decoded packet positioned within a capture."""

    __slots__ = [
        "capture",
        "section_index",
        "generation",
        "interface_id",
        "identity",
        "timestamp",
        "packet_data",
        "packet_len",
        "block_index",
    ]

    def __init__(
        self,
        capture,
        section_index,
        generation,
        interface_id,
        identity,
        timestamp,
        packet_data,
        packet_len,
        block_index,
    ):
        self.capture = capture
        self.section_index = section_index
        self.generation = generation
        self.interface_id = interface_id
        self.identity = identity
        self.timestamp = timestamp
        self.packet_data = packet_data
        self.packet_len = packet_len
        self.block_index = block_index

    @property
    def fingerprint(self):
        """Hash of the on-the-wire packet bytes."""
        return hashlib.sha256(self.packet_data).hexdigest()

    def location(self):
        """Human-readable position of the packet inside its capture."""
        return (
            "{capture}:section{section}:iface{interface}:packet{index}"
        ).format(
            capture=self.capture,
            section=self.section_index,
            interface=self.interface_id,
            index=self.block_index,
        )

    def __repr__(self):
        return "<PacketRecord {0} gen={1} len={2}>".format(
            self.location(), self.generation, self.packet_len
        )


class ReconcileResult(object):
    """The three parallel preservation opinions plus the packet inventory."""

    __slots__ = [
        "true_overlap",
        "only_in_a",
        "only_in_b",
        "cross_generation",
        "packets_a",
        "packets_b",
    ]

    def __init__(
        self,
        true_overlap,
        only_in_a,
        only_in_b,
        cross_generation,
        packets_a,
        packets_b,
    ):
        self.true_overlap = true_overlap
        self.only_in_a = only_in_a
        self.only_in_b = only_in_b
        self.cross_generation = cross_generation
        self.packets_a = packets_a
        self.packets_b = packets_b

    @property
    def summary(self):
        return {
            "true_overlap": len(self.true_overlap),
            "only_in_a": len(self.only_in_a),
            "only_in_b": len(self.only_in_b),
            "cross_generation": len(self.cross_generation),
        }

    @property
    def overlapping(self):
        """Alias for :attr:`true_overlap`."""
        return self.true_overlap

    @property
    def uncovered_a(self):
        """Packets only present in capture A (alias of :attr:`only_in_a`)."""
        return self.only_in_a

    @property
    def uncovered_b(self):
        """Packets only present in capture B (alias of :attr:`only_in_b`)."""
        return self.only_in_b

    def __repr__(self):
        return "<ReconcileResult {0}>".format(self.summary)


def _extract_records(load_result, capture_name):
    records = []
    block_index = 0
    for section in load_result.sections:
        identities = {
            interface_id: InterfaceIdentity.from_idb(idb)
            for interface_id, idb in section.interfaces.items()
        }
        for block in section.blocks:
            if not isinstance(block, blocks_module.BasePacketBlock):
                continue
            interface_id = getattr(block, "interface_id", 0)
            identity = identities.get(interface_id, InterfaceIdentity.unknown())
            try:
                timestamp = block.timestamp
            except (KeyError, AttributeError):
                # The IDB carrying the timestamp resolution was lost with
                # the capture prefix.
                timestamp = None
            records.append(
                PacketRecord(
                    capture=capture_name,
                    section_index=section.index,
                    generation=section.index,
                    interface_id=interface_id,
                    identity=identity,
                    timestamp=timestamp,
                    packet_data=bytes(block.packet_data),
                    packet_len=block.packet_len,
                    block_index=block_index,
                )
            )
            block_index += 1
    return records


def reconcile_captures(source_a, source_b, prefix_a=b"", prefix_b=b""):
    """
    Produce the side-by-side preservation opinion for two captures.

    :param source_a: first capture (bytes, file-like object or path).
    :param source_b: second capture (bytes, file-like object or path).
    :param prefix_a: optional recovered SHB/IDB prefix for capture A.
    :param prefix_b: optional recovered SHB/IDB prefix for capture B.
    :return: a :class:`ReconcileResult`.
    """
    loaded_a = load_capture(source_a, prefix=prefix_a)
    loaded_b = load_capture(source_b, prefix=prefix_b)

    packets_a = _extract_records(loaded_a, "A")
    packets_b = _extract_records(loaded_b, "B")

    groups_a = {}
    groups_b = {}
    for record in packets_a:
        groups_a.setdefault(record.fingerprint, []).append(record)
    for record in packets_b:
        groups_b.setdefault(record.fingerprint, []).append(record)

    true_overlap = []
    cross_generation = []
    only_in_a = []
    only_in_b = []

    all_fingerprints = set(groups_a) | set(groups_b)
    for fingerprint in all_fingerprints:
        records_a = groups_a.get(fingerprint, [])
        records_b = groups_b.get(fingerprint, [])

        if not records_b:
            only_in_a.extend(records_a)
            continue
        if not records_a:
            only_in_b.extend(records_b)
            continue

        # The fingerprint exists in both captures.  A pair only counts as a
        # true overlap when the interface identity is compatible *and* the
        # packets belong to the same generation.  Everything else sharing
        # the same wire bytes crosses a restart boundary and cannot be
        # compared directly.
        matched_b = set()
        matched_a = set()
        overlap_pairs = set()
        for record_a in records_a:
            for record_b in records_b:
                if id(record_b) in matched_b:
                    continue
                if record_b.generation != record_a.generation:
                    continue
                if not record_b.identity.is_compatible(record_a.identity):
                    continue
                true_overlap.append((record_a, record_b))
                matched_b.add(id(record_b))
                matched_a.add(id(record_a))
                overlap_pairs.add((id(record_a), id(record_b)))
                break

        # Report every remaining A/B combination as a cross-generation pair,
        # but only when the generations actually differ (same generation with
        # mismatching identities is an interface mismatch, not a restart).
        cross_a = set()
        cross_b = set()
        for record_a in records_a:
            for record_b in records_b:
                if (id(record_a), id(record_b)) in overlap_pairs:
                    continue
                if record_b.generation == record_a.generation:
                    continue
                cross_generation.append((record_a, record_b))
                cross_a.add(id(record_a))
                cross_b.add(id(record_b))

        # Packets participating in a cross-generation pair are preserved on
        # both sides, but cannot be compared directly; they must not also be
        # reported as uncovered.
        only_in_a.extend(
            record
            for record in records_a
            if id(record) not in matched_a and id(record) not in cross_a
        )
        only_in_b.extend(
            record
            for record in records_b
            if id(record) not in matched_b and id(record) not in cross_b
        )

    return ReconcileResult(
        true_overlap=true_overlap,
        only_in_a=only_in_a,
        only_in_b=only_in_b,
        cross_generation=cross_generation,
        packets_a=packets_a,
        packets_b=packets_b,
    )


# Domain-aligned alias: the function performs the side-by-side comparison
# backing the parallel preservation opinions.
compare_captures = reconcile_captures
