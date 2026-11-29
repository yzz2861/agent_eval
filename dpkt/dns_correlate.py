# -*- coding: utf-8 -*-
"""Offline DNS transaction correlation.

This module associates DNS queries and responses that were already captured in
a pcap/pcapng file.  It deliberately does not perform DNS resolution, use the
network, or consult a cache.

The correlator keeps every observation and every feasible pair.  A pair is
marked ``established`` only when the observations prove a one-to-one pairing;
otherwise it remains ``possible`` and carries the observations that are still
missing (for example an incomplete question section or an ambiguous UDP
retry).
"""
from __future__ import absolute_import
from __future__ import division
from __future__ import print_function

import argparse
import hashlib
import json
import struct
import sys
from collections import OrderedDict, defaultdict

from . import dpkt
from . import dns
from . import ethernet
from . import ip
from . import ip6
from . import loopback
from . import pcap
from . import sll
from . import sll2
from . import tcp
from . import udp
from .utils import inet_to_str


SCHEMA = 'dpkt-dns-correlation-v1'
QUERY = 'query'
RESPONSE = 'response'
UNKNOWN = 'unknown'

DIRECTION_A_TO_B = 'a_to_b'
DIRECTION_B_TO_A = 'b_to_a'

ESTABLISHED = 'established'
POSSIBLE = 'possible'


class CorrelationError(Exception):
    """Raised when a capture cannot be parsed at all."""


class Question(object):
    """One DNS question, preserved without guessing missing bytes."""

    __slots__ = ('name', 'qtype', 'qclass')

    def __init__(self, name, qtype, qclass):
        self.name = name
        self.qtype = int(qtype)
        self.qclass = int(qclass)

    @property
    def normalized(self):
        # DNS names are case-insensitive.  Do not append a root dot: dpkt's
        # decoder already returns the presentation form without one.
        return (self.name.rstrip('.').lower(), self.qtype, self.qclass)

    def to_dict(self):
        return {
            'name': self.name,
            'type': self.qtype,
            'class': self.qclass,
        }

    def __eq__(self, other):
        return isinstance(other, Question) and self.normalized == other.normalized

    def __ne__(self, other):
        return not self == other

    def __hash__(self):
        return hash(self.normalized)

    def __repr__(self):
        return 'Question(%r, %d, %d)' % (self.name, self.qtype, self.qclass)


class FlowKey(object):
    """Canonical bidirectional transport key (a five-tuple without direction)."""

    __slots__ = ('protocol', 'endpoint_a', 'endpoint_b')

    def __init__(self, protocol, endpoint_a, endpoint_b):
        self.protocol = protocol
        self.endpoint_a = endpoint_a
        self.endpoint_b = endpoint_b

    @classmethod
    def from_packet(cls, protocol, src_ip, src_port, dst_ip, dst_port):
        left = (src_ip, int(src_port))
        right = (dst_ip, int(dst_port))
        if right < left:
            left, right = right, left
        return cls(protocol, left, right)

    @property
    def id(self):
        return '%s|%s:%d|%s:%d' % (
            self.protocol,
            self.endpoint_a[0], self.endpoint_a[1],
            self.endpoint_b[0], self.endpoint_b[1],
        )

    def direction(self, src_ip, src_port):
        if (src_ip, int(src_port)) == self.endpoint_a:
            return DIRECTION_A_TO_B
        return DIRECTION_B_TO_A

    def to_dict(self):
        return {
            'id': self.id,
            'protocol': self.protocol,
            'endpoint_a': {'ip': self.endpoint_a[0], 'port': self.endpoint_a[1]},
            'endpoint_b': {'ip': self.endpoint_b[0], 'port': self.endpoint_b[1]},
        }

    def __eq__(self, other):
        return (isinstance(other, FlowKey) and self.protocol == other.protocol and
                self.endpoint_a == other.endpoint_a and self.endpoint_b == other.endpoint_b)

    def __ne__(self, other):
        return not self == other

    def __hash__(self):
        return hash((self.protocol, self.endpoint_a, self.endpoint_b))


class CaptureInterval(object):
    """The timestamp interval represented by an offline capture."""

    __slots__ = ('start', 'end')

    def __init__(self, start=None, end=None):
        self.start = start
        self.end = end

    def contains(self, start, end=None):
        if end is None:
            end = start
        if self.start is not None and start < self.start:
            return False
        if self.end is not None and end > self.end:
            return False
        return True

    def to_dict(self):
        duration = None
        if self.start is not None and self.end is not None:
            duration = self.end - self.start
        return {
            'start': self.start,
            'end': self.end,
            'duration': duration,
        }

    def __repr__(self):
        return 'CaptureInterval(%r, %r)' % (self.start, self.end)


class DNSObservation(object):
    """One DNS message visible in one transport observation."""

    __slots__ = (
        'observation_id', 'packet_indices', 'start_ts', 'end_ts', 'transport',
        'flow', 'direction', 'src_ip', 'src_port', 'dst_ip', 'dst_port',
        'role', 'transaction_id', 'opcode', 'rcode', 'questions',
        'questions_complete', 'question_count_declared', 'question_error',
        'dns_header_complete', 'dns_message_complete',
        'transport_message_complete', 'capture_truncated', 'dns_tc',
        'parse_error', 'payload_length', 'payload_sha256', 'inside_interval',
        'retry_group', 'retry_index', 'tcp_connection_id',
        'tcp_stream_prefix_known', 'tcp_message_index', 'tcp_offset',
        'tcp_end_offset', 'tcp_sequence', 'tcp_stream_gap', 'pair_ids',
        'pairing_status',
    )

    def __init__(self, **kwargs):
        for name in self.__slots__:
            setattr(self, name, kwargs.pop(name, None))
        if kwargs:
            raise TypeError('unexpected DNSObservation fields: %s' % ', '.join(sorted(kwargs)))
        if self.packet_indices is None:
            self.packet_indices = []
        if self.questions is None:
            self.questions = tuple()
        else:
            self.questions = tuple(self.questions)
        if self.pair_ids is None:
            self.pair_ids = []

    @property
    def is_query(self):
        return self.role == QUERY

    @property
    def is_response(self):
        return self.role == RESPONSE

    @property
    def question_signature(self):
        if not self.questions_complete:
            return None
        return tuple(sorted(q.normalized for q in self.questions))

    @property
    def dns_id(self):
        return self.transaction_id

    @property
    def five_tuple(self):
        return {
            'protocol': self.transport,
            'src': self.src_ip,
            'sport': self.src_port,
            'dst': self.dst_ip,
            'dport': self.dst_port,
        }

    @property
    def transport_model(self):
        if self.transport == 'udp':
            return 'udp_datagram_retry_group'
        if self.transport == 'tcp':
            return 'tcp_length_prefixed_stream_message'
        return None

    def to_dict(self):
        return {
            'observation_id': self.observation_id,
            'packet_indices': list(self.packet_indices),
            'start_ts': self.start_ts,
            'end_ts': self.end_ts,
            'transport': self.transport,
            'transport_model': self.transport_model,
            'flow_id': self.flow.id if self.flow is not None else None,
            'five_tuple': self.five_tuple,
            'direction': self.direction,
            'role': self.role,
            'transaction_id': self.transaction_id,
            'dns_id': self.transaction_id,
            'transaction_id_hex': ('0x%04x' % self.transaction_id
                                   if self.transaction_id is not None else None),
            'opcode': self.opcode,
            'rcode': self.rcode,
            'questions': [q.to_dict() for q in self.questions],
            'question_count_declared': self.question_count_declared,
            'questions_complete': self.questions_complete,
            'question_error': self.question_error,
            'dns_header_complete': self.dns_header_complete,
            'dns_message_complete': self.dns_message_complete,
            'transport_message_complete': self.transport_message_complete,
            'capture_truncated': self.capture_truncated,
            'dns_tc': self.dns_tc,
            'parse_error': self.parse_error,
            'payload_length': self.payload_length,
            'payload_sha256': self.payload_sha256,
            'inside_capture_interval': self.inside_interval,
            'retry_group': self.retry_group,
            'retry_index': self.retry_index,
            'tcp_connection_id': self.tcp_connection_id,
            'tcp_stream_prefix_known': self.tcp_stream_prefix_known,
            'tcp_message_index': self.tcp_message_index,
            'tcp_offset': self.tcp_offset,
            'tcp_end_offset': self.tcp_end_offset,
            'tcp_sequence': self.tcp_sequence,
            'tcp_stream_gap': self.tcp_stream_gap,
            'pairing_status': self.pairing_status,
            'pair_ids': list(self.pair_ids),
        }


def _normalize_interval(interval):
    if interval is None:
        return None
    if isinstance(interval, CaptureInterval):
        return interval
    if len(interval) != 2:
        raise ValueError('capture_interval must be (start, end) or CaptureInterval')
    return CaptureInterval(interval[0], interval[1])


def _question_signature(questions):
    return tuple(sorted(q.normalized for q in questions))


def _question_text(observation):
    if not observation.questions_complete:
        visible = ', '.join('%s/%d/%d' % (q.name, q.qtype, q.qclass)
                            for q in observation.questions)
        if visible:
            return 'incomplete: ' + visible
        return 'incomplete: <not visible>'
    if not observation.questions:
        return '<empty>'
    return ', '.join('%s/%d/%d' % (q.name, q.qtype, q.qclass)
                     for q in observation.questions)


def _parse_dns_payload(payload, transport_complete):
    result = {
        'role': UNKNOWN,
        'transaction_id': None,
        'opcode': None,
        'rcode': None,
        'questions': tuple(),
        'questions_complete': False,
        'question_count_declared': None,
        'question_error': None,
        'dns_header_complete': False,
        'dns_tc': False,
        'dns_message_complete': False,
        'parse_error': None,
    }
    if len(payload) < 12:
        result['parse_error'] = 'DNS header needs 12 bytes, capture has %d' % len(payload)
        return result

    transaction_id, flags, qdcount, ancount, nscount, arcount = struct.unpack(
        '>HHHHHH', payload[:12])
    result['transaction_id'] = transaction_id
    result['opcode'] = (flags >> 11) & 0xf
    result['rcode'] = flags & 0xf
    result['dns_tc'] = bool(flags & dns.DNS_TC)
    result['dns_header_complete'] = True
    result['role'] = RESPONSE if flags & dns.DNS_QR else QUERY
    result['question_count_declared'] = qdcount

    questions = []
    off = 12
    question_error = None
    for _ in range(qdcount):
        try:
            name, off = dns.unpack_name(payload, off)
        except (dpkt.NeedData, dpkt.UnpackError, UnicodeError, ValueError) as exc:
            question_error = 'question name incomplete: %s' % exc
            break
        if off + 4 > len(payload):
            question_error = 'question type/class incomplete at offset %d' % off
            break
        try:
            qtype, qclass = struct.unpack('>HH', payload[off:off + 4])
        except struct.error as exc:
            question_error = 'question type/class incomplete: %s' % exc
            break
        questions.append(Question(name, qtype, qclass))
        off += 4

    result['questions'] = tuple(questions)
    result['questions_complete'] = (len(questions) == qdcount and question_error is None)
    result['question_error'] = question_error
    result['dns_message_complete'] = bool(transport_complete and
                                          not result['dns_tc'] and
                                          result['questions_complete'])
    return result


def parse_dns_payload(payload, transport_complete=True):
    """Conservatively parse a DNS payload without performing resolution.

    The returned question list contains only fully decoded questions.  A
    header declaring more questions than the captured bytes contain leaves
    ``questions_complete`` false; no names are copied from another message.
    """
    return _parse_dns_payload(bytes(payload), transport_complete)


def _looks_like_dns(transport, sport, dport, payload):
    if sport in (53, 5353) or dport in (53, 5353):
        return True
    # Custom-port lab captures are useful, but require a plausible DNS header
    # instead of treating every UDP/TCP payload as DNS.
    if len(payload) < 12:
        return False
    try:
        _, flags, qd, an, ns, ar = struct.unpack('>HHHHHH', payload[:12])
    except struct.error:
        return False
    return ((flags >> 11) & 0xf) <= 5 and (qd + an + ns + ar) > 0


def _direction_of(flow, info):
    return flow.direction(info['src_ip'], info['src_port'])


def _new_observation(info, parsed, start_ts, end_ts, packet_indices,
                     transport_complete, capture_truncated, interval,
                     tcp_fields=None):
    payload = info['payload']
    obs = DNSObservation(
        observation_id=None,
        packet_indices=list(packet_indices),
        start_ts=start_ts,
        end_ts=end_ts,
        transport=info['transport'],
        flow=info['flow'],
        direction=_direction_of(info['flow'], info),
        src_ip=info['src_ip'],
        src_port=info['src_port'],
        dst_ip=info['dst_ip'],
        dst_port=info['dst_port'],
        role=parsed['role'],
        transaction_id=parsed['transaction_id'],
        opcode=parsed['opcode'],
        rcode=parsed['rcode'],
        questions=parsed['questions'],
        questions_complete=parsed['questions_complete'],
        question_count_declared=parsed['question_count_declared'],
        question_error=parsed['question_error'],
        dns_header_complete=parsed['dns_header_complete'],
        dns_message_complete=parsed['dns_message_complete'],
        transport_message_complete=bool(transport_complete),
        capture_truncated=bool(capture_truncated),
        dns_tc=parsed['dns_tc'],
        parse_error=parsed['parse_error'],
        payload_length=len(payload),
        payload_sha256=hashlib.sha256(payload).hexdigest(),
        inside_interval=interval.contains(start_ts, end_ts),
        retry_group=None,
        retry_index=None,
        tcp_connection_id=None,
        tcp_stream_prefix_known=None,
        tcp_message_index=None,
        tcp_offset=None,
        tcp_end_offset=None,
        tcp_sequence=None,
        tcp_stream_gap=None,
        pair_ids=[],
        pairing_status='unpaired',
    )
    if tcp_fields:
        for key, value in tcp_fields.items():
            setattr(obs, key, value)
    return obs


def _parse_ip_packet(buf, linktype):
    """Return an IP packet and its captured network-layer bytes."""
    if linktype in (pcap.DLT_EN10MB,):
        try:
            eth = ethernet.Ethernet(buf)
        except (dpkt.UnpackError, dpkt.NeedData) as exc:
            return None, 'ethernet decode failed: %s' % exc
        if isinstance(eth.data, (ip.IP, ip6.IP6)):
            return eth.data, None
        return None, 'link-layer payload is not IP'
    elif linktype in (pcap.DLT_LINUX_SLL,):
        try:
            frame = sll.SLL(buf)
        except (dpkt.UnpackError, dpkt.NeedData) as exc:
            return None, 'SLL decode failed: %s' % exc
        return (frame.data, None) if isinstance(frame.data, (ip.IP, ip6.IP6)) else (None, 'SLL payload is not IP')
    elif linktype in (pcap.DLT_LINUX_SLL2, 276):
        try:
            frame = sll2.SLL2(buf)
        except (dpkt.UnpackError, dpkt.NeedData) as exc:
            return None, 'SLL2 decode failed: %s' % exc
        return (frame.data, None) if isinstance(frame.data, (ip.IP, ip6.IP6)) else (None, 'SLL2 payload is not IP')
    elif linktype in (pcap.DLT_NULL, pcap.DLT_LOOP):
        try:
            frame = loopback.Loopback(buf)
        except (dpkt.UnpackError, dpkt.NeedData) as exc:
            return None, 'loopback decode failed: %s' % exc
        return (frame.data, None) if isinstance(frame.data, (ip.IP, ip6.IP6)) else (None, 'loopback payload is not IP')
    elif linktype in (pcap.DLT_RAW, pcap.DLT_IPV4, pcap.DLT_IPV6):
        if not buf:
            return None, 'empty raw IP packet'
        version = (ord(buf[0]) >> 4) if not isinstance(buf[0], int) else (buf[0] >> 4)
        try:
            if version == 4:
                return ip.IP(buf), None
            if version == 6:
                return ip6.IP6(buf), None
        except (dpkt.UnpackError, dpkt.NeedData) as exc:
            return None, 'raw IP decode failed: %s' % exc
        return None, 'unknown raw IP version %d' % version
    else:
        # Unknown DLT: try Ethernet, which is the usual default for ad-hoc
        # synthetic captures.  Never infer a transport from arbitrary bytes.
        try:
            eth = ethernet.Ethernet(buf)
        except (dpkt.UnpackError, dpkt.NeedData):
            return None, 'unsupported linktype %d' % linktype
        return (eth.data, None) if isinstance(eth.data, (ip.IP, ip6.IP6)) else (None, 'unsupported linktype %d' % linktype)


def _transport_info(packet, packet_truncated):
    if isinstance(packet, ip.IP):
        if packet.offset:
            return None, 'non-initial IPv4 fragment'
        src_ip = inet_to_str(packet.src)
        dst_ip = inet_to_str(packet.dst)
        proto = packet.p
        ip_truncated = bool(packet.len and packet.len > len(bytes(packet)))
        transport = packet.data
    else:
        src_ip = inet_to_str(packet.src)
        dst_ip = inet_to_str(packet.dst)
        proto = packet.p
        ip_truncated = bool(packet.plen and (40 + packet.plen) > len(bytes(packet)))
        transport = packet.data

    if proto == ip.IP_PROTO_UDP and isinstance(transport, udp.UDP):
        payload = bytes(transport.data)
        udp_truncated = bool(transport.ulen and transport.ulen > 8 + len(payload))
        info = {
            'transport': 'udp',
            'src_ip': src_ip,
            'src_port': int(transport.sport),
            'dst_ip': dst_ip,
            'dst_port': int(transport.dport),
            'payload': payload,
            'truncated': bool(packet_truncated or ip_truncated or udp_truncated),
        }
        info['flow'] = FlowKey.from_packet('udp', src_ip, info['src_port'], dst_ip, info['dst_port'])
        return info, None

    if proto == ip.IP_PROTO_TCP and isinstance(transport, tcp.TCP):
        info = {
            'transport': 'tcp',
            'src_ip': src_ip,
            'src_port': int(transport.sport),
            'dst_ip': dst_ip,
            'dst_port': int(transport.dport),
            'payload': bytes(transport.data),
            'truncated': bool(packet_truncated or ip_truncated),
            'tcp': transport,
        }
        info['flow'] = FlowKey.from_packet('tcp', src_ip, info['src_port'], dst_ip, info['dst_port'])
        return info, None

    if proto in (ip.IP_PROTO_UDP, ip.IP_PROTO_TCP):
        return None, 'transport header unavailable'
    return None, None


class _TCPDirection(object):
    """A best-effort, overlap-aware TCP byte stream for one direction."""

    def __init__(self):
        self.base_seq = None
        self.next_seq = None
        self.buffer = bytearray()
        self.spans = []
        self.pending = []
        self.prefix_known = False
        self.duplicate_segments = 0
        self.conflicting_retransmissions = 0
        self.capture_truncated = False
        self.stream_gap = False
        self.gap_start_seq = None

    def _add_contiguous(self, seq, payload, first_ts, last_ts, packet_index, truncated):
        start = seq - self.base_seq
        end = start + len(payload)
        self.buffer.extend(payload)
        self.spans.append({
            'start': start,
            'end': end,
            'first_ts': first_ts,
            'last_ts': last_ts,
            'packet_indices': [packet_index],
            'truncated': bool(truncated),
        })
        self.capture_truncated = self.capture_truncated or bool(truncated)
        self.next_seq = seq + len(payload)

    def _drain_pending(self):
        while self.pending:
            self.pending.sort(key=lambda x: x[0])
            seq, payload, first_ts, last_ts, packet_index, truncated = self.pending[0]
            if seq > self.next_seq:
                return
            self.pending.pop(0)
            if seq < self.next_seq:
                skip = self.next_seq - seq
                if skip >= len(payload):
                    self.duplicate_segments += 1
                    continue
                payload = payload[skip:]
                seq = self.next_seq
            self._add_contiguous(seq, payload, first_ts, last_ts, packet_index, truncated)

    def add_segment(self, seq, payload, first_ts, last_ts, packet_index, syn, truncated):
        if syn:
            self.prefix_known = True
            if self.base_seq is None:
                self.base_seq = seq + 1
                self.next_seq = seq + 1
            data_seq = seq + 1
        else:
            data_seq = seq

        if not payload:
            return

        if self.base_seq is None:
            self.base_seq = data_seq
            self.next_seq = data_seq

        if data_seq < self.base_seq:
            if not self.buffer:
                self.base_seq = data_seq
                self.next_seq = data_seq
            else:
                self.stream_gap = True
                if self.gap_start_seq is None:
                    self.gap_start_seq = data_seq
                return

        if data_seq > self.next_seq:
            self.pending.append((data_seq, payload, first_ts, last_ts, packet_index, truncated))
            return
        if data_seq < self.next_seq:
            skip = self.next_seq - data_seq
            if skip >= len(payload):
                self.duplicate_segments += 1
                return
            payload = payload[skip:]
            data_seq = self.next_seq

        self._add_contiguous(data_seq, payload, first_ts, last_ts, packet_index, truncated)
        self._drain_pending()

    def bounds(self, start, end):
        spans = [s for s in self.spans if s['start'] < end and s['end'] > start]
        if not spans:
            return None
        return {
            'first_ts': min(s['first_ts'] for s in spans),
            'last_ts': max(s['last_ts'] for s in spans),
            'packet_indices': sorted(set(i for s in spans for i in s['packet_indices'])),
            'truncated': any(s['truncated'] for s in spans),
        }

    def finalize(self):
        if self.pending:
            self.stream_gap = True
            pending_seq = min(item[0] for item in self.pending)
            if self.gap_start_seq is None or pending_seq < self.gap_start_seq:
                self.gap_start_seq = pending_seq

    def gap_affects(self, start_seq, end_seq):
        if not self.stream_gap:
            return False
        if self.gap_start_seq is None:
            return True
        return self.gap_start_seq < end_seq


class _TCPSession(object):
    def __init__(self, flow, generation):
        self.flow = flow
        self.generation = generation
        self.connection_id = '%s|tcp-connection-%d' % (flow.id, generation)
        self.directions = {
            DIRECTION_A_TO_B: _TCPDirection(),
            DIRECTION_B_TO_A: _TCPDirection(),
        }
        self.has_data = False

    def add(self, info, timestamp, packet_index):
        t = info['tcp']
        direction = _direction_of(self.flow, info)
        stream = self.directions[direction]
        stream.add_segment(
            int(t.seq), info['payload'], timestamp, timestamp, packet_index,
            bool(t.flags & tcp.TH_SYN), info['truncated'])
        if info['payload']:
            self.has_data = True

    def observations(self):
        observations = []
        for direction in (DIRECTION_A_TO_B, DIRECTION_B_TO_A):
            stream = self.directions[direction]
            stream.finalize()
            observations.extend(self._direction_observations(direction, stream))
        return observations

    def _direction_observations(self, direction, stream):
        observations = []
        pos = 0
        message_index = 0
        total = len(stream.buffer)
        while pos + 2 <= total:
            length = struct.unpack('>H', bytes(stream.buffer[pos:pos + 2]))[0]
            if length == 0:
                break
            available = total - pos - 2
            complete = available >= length
            payload = bytes(stream.buffer[pos + 2:pos + 2 + min(length, available)])
            message_index += 1
            bounds = stream.bounds(pos, pos + 2 + min(length, available))
            if bounds is None:
                break
            src_ip, src_port, dst_ip, dst_port = self._direction_endpoints(direction)
            info = {
                'transport': 'tcp',
                'src_ip': src_ip,
                'src_port': src_port,
                'dst_ip': dst_ip,
                'dst_port': dst_port,
                'payload': payload,
                'flow': self.flow,
            }
            parsed = _parse_dns_payload(payload, complete)
            absolute_start = (stream.base_seq + pos) if stream.base_seq is not None else None
            absolute_end = ((stream.base_seq + pos + 2 + len(payload))
                            if stream.base_seq is not None else None)
            tcp_fields = {
                'tcp_connection_id': self.connection_id,
                'tcp_stream_prefix_known': stream.prefix_known,
                'tcp_message_index': message_index,
                'tcp_offset': pos,
                'tcp_end_offset': pos + 2 + len(payload),
                'tcp_sequence': absolute_start,
                'tcp_stream_gap': (stream.gap_affects(absolute_start, absolute_end)
                                   if absolute_start is not None else stream.stream_gap),
            }
            observations.append(_new_observation(
                info, parsed, bounds['first_ts'], bounds['last_ts'],
                bounds['packet_indices'], complete,
                bounds['truncated'],
                CaptureInterval(None, None), tcp_fields))
            if not complete:
                break
            pos += 2 + length
        return observations

    def _direction_endpoints(self, direction):
        if direction == DIRECTION_A_TO_B:
            src, dst = self.flow.endpoint_a, self.flow.endpoint_b
        else:
            src, dst = self.flow.endpoint_b, self.flow.endpoint_a
        return src[0], src[1], dst[0], dst[1]


class _TCPTracker(object):
    def __init__(self):
        self.sessions = []
        self.current = {}
        self.generations = defaultdict(int)
        self.duplicate_segments = 0
        self.stream_gaps = []

    def add(self, info, timestamp, packet_index):
        flow = info['flow']
        t = info['tcp']
        session = self.current.get(flow)
        syn = bool(t.flags & tcp.TH_SYN)
        syn_ack = syn and bool(t.flags & tcp.TH_ACK)

        if syn and not syn_ack:
            new_connection = session is None
            if session is not None:
                direction = _direction_of(flow, info)
                stream = session.directions[direction]
                # A retransmitted SYN before data is the same connection.  A
                # SYN after data (with a different ISN) starts a new one.
                same_isn = stream.base_seq is not None and stream.base_seq == int(t.seq) + 1
                if same_isn:
                    new_connection = False
                elif session.has_data or stream.base_seq is not None:
                    new_connection = True
            if new_connection:
                self.generations[flow] += 1
                session = _TCPSession(flow, self.generations[flow])
                self.current[flow] = session
                self.sessions.append(session)
        elif session is None:
            self.generations[flow] += 1
            session = _TCPSession(flow, self.generations[flow])
            self.current[flow] = session
            self.sessions.append(session)

        session.add(info, timestamp, packet_index)

    def observations(self):
        observations = []
        for session in self.sessions:
            observations.extend(session.observations())
            for direction, stream in session.directions.items():
                self.duplicate_segments += stream.duplicate_segments
                if stream.stream_gap:
                    self.stream_gaps.append({
                        'connection_id': session.connection_id,
                        'direction': direction,
                        'reason': 'missing TCP sequence range or out-of-order gap',
                    })
        return observations


class _CorrelationBuilder(object):
    def __init__(self, capture_interval=None):
        self.packet_times = []
        self.packet_count = 0
        self.observations = []
        self.warnings = []
        self.tcp = _TCPTracker()
        self.requested_interval = _normalize_interval(capture_interval)

    def add_packet(self, timestamp, buf, linktype, packet_index, packet_truncated=False):
        self.packet_count += 1
        self.packet_times.append(timestamp)
        packet, error = _parse_ip_packet(buf, linktype)
        if packet is None:
            if error:
                self.warnings.append({'packet_index': packet_index, 'reason': error})
            return
        info, error = _transport_info(packet, packet_truncated)
        if info is None:
            if error:
                self.warnings.append({'packet_index': packet_index, 'reason': error})
            return
        if not _looks_like_dns(info['transport'], info['src_port'], info['dst_port'], info['payload']):
            return

        if info['transport'] == 'tcp':
            self.tcp.add(info, timestamp, packet_index)
            return

        parsed = _parse_dns_payload(info['payload'], not info['truncated'])
        interval = self._interval()
        observation = _new_observation(
            info, parsed, timestamp, timestamp, [packet_index],
            not info['truncated'], info['truncated'], interval)
        self.observations.append(observation)

    def _interval(self):
        if self.requested_interval is not None:
            return self.requested_interval
        if not self.packet_times:
            return CaptureInterval(None, None)
        return CaptureInterval(min(self.packet_times), max(self.packet_times))

    def finish(self, source_name=None):
        tcp_observations = self.tcp.observations()
        for obs in tcp_observations:
            obs.inside_interval = self._interval().contains(obs.start_ts, obs.end_ts)
        self.observations.extend(tcp_observations)
        self.observations.sort(key=lambda o: (o.start_ts, o.end_ts,
                                              min(o.packet_indices) if o.packet_indices else 0))
        for index, obs in enumerate(self.observations, 1):
            obs.observation_id = 'dns-%04d' % index
        _assign_udp_retry_groups(self.observations)
        if self.tcp.duplicate_segments:
            self.warnings.append({
                'reason': 'ignored duplicate/retransmitted TCP segments',
                'count': self.tcp.duplicate_segments,
            })
        for gap in self.tcp.stream_gaps:
            item = dict(gap)
            item['reason'] = 'TCP_STREAM_GAP: ' + item['reason']
            self.warnings.append(item)
        interval = self._interval()
        report = CorrelationReport(
            source_name=source_name,
            capture_interval=interval,
            packet_count=self.packet_count,
            messages=self.observations,
            warnings=self.warnings,
        )
        report.build_pairs()
        return report


def _assign_udp_retry_groups(observations):
    groups = OrderedDict()
    for obs in observations:
        if obs.transport != 'udp' or obs.role != QUERY or not obs.dns_header_complete:
            continue
        if obs.questions_complete:
            question_key = obs.question_signature
        else:
            # An incomplete question section cannot prove two retries have the
            # same question set.  Keep each such datagram independent.
            question_key = ('<incomplete-question>', obs.observation_id)
        key = (obs.flow.id, obs.direction, obs.transaction_id, question_key)
        group = groups.get(key)
        if group is None:
            group = {
                'id': 'udp-retry-%s-%s-%04x-%d' % (
                    obs.flow.id, obs.direction, obs.transaction_id, len(groups) + 1),
                'count': 0,
            }
            groups[key] = group
        group['count'] += 1
        obs.retry_group = group['id']
        obs.retry_index = group['count']


def _requirement(code, description, observed, detail=None):
    return {
        'code': code,
        'description': description,
        'observed': observed,
        'detail': detail,
    }


def _question_compatibility(query, response):
    if (query.questions_complete and response.questions_complete and
            query.questions and response.questions):
        if query.question_signature == response.question_signature:
            return 'equal', 'both question sections are complete and equal'
        return 'conflict', 'complete question sets differ'
    if query.questions_complete and response.questions_complete:
        if not query.questions and not response.questions:
            return 'equal', 'both complete question sections are empty'
        return ('unknown_empty',
                'one complete question section is empty; it cannot be used as matching evidence')
    missing = []
    if not query.questions_complete:
        missing.append('query')
    if not response.questions_complete:
        missing.append('response')
    return ('unknown_incomplete',
            'question section incomplete for: %s' % ', '.join(missing))


class CorrelationPair(object):
    """One feasible query/response pairing and all observations it requires."""

    __slots__ = ('pair_id', 'query', 'response', 'status', 'requirements',
                 'question_compatibility', 'competing_query_count',
                 'competing_response_count')

    def __init__(self, pair_id, query, response, requirements,
                 question_compatibility, competing_query_count,
                 competing_response_count):
        self.pair_id = pair_id
        self.query = query
        self.response = response
        self.requirements = requirements
        self.question_compatibility = question_compatibility
        self.competing_query_count = competing_query_count
        self.competing_response_count = competing_response_count
        self.status = ESTABLISHED if _all_observed(requirements) else POSSIBLE

    @property
    def missing_requirements(self):
        return [r for r in self.requirements if r['observed'] is not True]

    @property
    def required_observations(self):
        return self.requirements

    def to_dict(self):
        return {
            'pair_id': self.pair_id,
            'query_observation_id': self.query.observation_id,
            'response_observation_id': self.response.observation_id,
            'transport': self.query.transport,
            'flow_id': self.query.flow.id,
            'status': self.status,
            'question_compatibility': self.question_compatibility,
            'competing_query_count': self.competing_query_count,
            'competing_response_count': self.competing_response_count,
            'all_requirements_observed': _all_observed(self.requirements),
            'missing_requirements': [r['code'] for r in self.missing_requirements],
            'requirements': self.requirements,
            'required_observations': self.requirements,
        }


def _all_observed(requirements):
    return all(r['observed'] is True for r in requirements)


def _build_requirements(query, response, interval, question_state,
                        q_count, r_count):
    time_ordered = query.end_ts <= response.start_ts
    reqs = [
        _requirement(
            'same_capture_interval',
            'Both observations lie inside the recorded capture interval.',
            bool(query.inside_interval and response.inside_interval),
            interval.to_dict()),
        _requirement(
            'same_transport_protocol',
            'Both observations use the same transport protocol.',
            query.transport == response.transport,
            query.transport),
        _requirement(
            'reversed_five_tuple',
            'Response five-tuple is exactly the query five-tuple with source and destination reversed.',
            bool(query.flow == response.flow and
                 query.src_ip == response.dst_ip and query.dst_ip == response.src_ip and
                 query.src_port == response.dst_port and query.dst_port == response.src_port),
            {'query': query.five_tuple, 'response': response.five_tuple}),
        _requirement(
            'opposite_directions',
            'The query and response travel in opposite directions on the same bidirectional flow.',
            query.direction != response.direction,
            {'query': query.direction, 'response': response.direction}),
        _requirement(
            'same_dns_transaction_id',
            'The DNS transaction IDs are equal.',
            query.transaction_id == response.transaction_id,
            {'query': query.transaction_id, 'response': response.transaction_id}),
        _requirement(
            'query_completed_before_response_started',
            'The query observation ends at or before the response observation starts.',
            time_ordered,
            {'query_end_ts': query.end_ts, 'response_start_ts': response.start_ts}),
        _requirement(
            'query_dns_header_available',
            'The query DNS header (including the transaction ID) is visible.',
            bool(query.dns_header_complete),
            query.parse_error),
        _requirement(
            'response_dns_header_available',
            'The response DNS header (including the transaction ID) is visible.',
            bool(response.dns_header_complete),
            response.parse_error),
        _requirement(
            'query_question_set_complete',
            'Every declared query question is fully visible; no name/type/class is inferred.',
            bool(query.questions_complete),
            _question_text(query)),
        _requirement(
            'response_question_set_complete',
            'Every declared response question is fully visible.',
            bool(response.questions_complete),
            _question_text(response)),
    ]

    if question_state == 'equal':
        reqs.append(_requirement(
            'question_sets_equal',
            'The complete DNS question sets are equal (names compared case-insensitively).',
            True,
            _question_text(query)))
    elif question_state == 'conflict':
        # Conflicting complete question sets are not feasible and are filtered
        # out before a pair is built.  Keep the helper total for direct callers.
        reqs.append(_requirement(
            'question_sets_equal',
            'The complete DNS question sets are equal (names compared case-insensitively).',
            False,
            {'query': _question_text(query), 'response': _question_text(response)}))
    else:
        reqs.append(_requirement(
            'question_sets_equal',
            'A complete question-set comparison is available and both sets are equal.',
            False,
            {'state': question_state,
             'query': _question_text(query),
             'response': _question_text(response)}))

    if query.transport == 'udp':
        reqs.extend([
            _requirement(
                'udp_datagram_not_truncated',
                'The query UDP datagram is not truncated by capture.',
                not query.capture_truncated,
                {'payload_length': query.payload_length}),
            _requirement(
                'udp_response_datagram_not_truncated',
                'The response UDP datagram is not truncated by capture.',
                not response.capture_truncated,
                {'payload_length': response.payload_length}),
            _requirement(
                'unique_udp_retry_for_response',
                'Exactly one feasible request datagram exists for this response; retries and mirrored datagrams must be distinguishable.',
                q_count == 1,
                {'feasible_query_count': q_count,
                 'query_retry_group': query.retry_group,
                 'query_retry_index': query.retry_index}),
            _requirement(
                'unique_udp_response_for_query',
                'Exactly one feasible response datagram exists for this query; duplicate/mirrored response copies must be distinguishable.',
                r_count == 1,
                {'feasible_response_count': r_count}),
        ])
    else:
        reqs.extend([
            _requirement(
                'same_tcp_connection',
                'Both DNS messages belong to the same reconstructed TCP connection incarnation.',
                query.tcp_connection_id == response.tcp_connection_id,
                {'query': query.tcp_connection_id, 'response': response.tcp_connection_id}),
            _requirement(
                'tcp_stream_prefix_known',
                'Both TCP byte streams start at a known message boundary (normally a captured SYN).',
                bool(query.tcp_stream_prefix_known and response.tcp_stream_prefix_known),
                {'query': query.tcp_stream_prefix_known,
                 'response': response.tcp_stream_prefix_known}),
            _requirement(
                'tcp_query_message_complete',
                'The complete length-prefixed query message is present in the stream.',
                bool(query.transport_message_complete),
                {'tcp_offset': query.tcp_offset, 'tcp_end_offset': query.tcp_end_offset}),
            _requirement(
                'tcp_response_message_complete',
                'The complete length-prefixed response message is present in the stream.',
                bool(response.transport_message_complete),
                {'tcp_offset': response.tcp_offset, 'tcp_end_offset': response.tcp_end_offset}),
            _requirement(
                'tcp_streams_without_gap',
                'No missing sequence range precedes or intersects either DNS message.',
                not query.tcp_stream_gap and not response.tcp_stream_gap,
                {'query_gap': query.tcp_stream_gap, 'response_gap': response.tcp_stream_gap}),
            _requirement(
                'unique_tcp_query_for_response',
                'Exactly one feasible TCP query message exists for this response.',
                q_count == 1,
                {'feasible_query_count': q_count}),
            _requirement(
                'unique_tcp_response_for_query',
                'Exactly one feasible TCP response message exists for this query.',
                r_count == 1,
                {'feasible_response_count': r_count}),
        ])
    return reqs


class CorrelationReport(object):
    """Structured result for an offline DNS correlation run."""

    def __init__(self, source_name, capture_interval, packet_count, messages,
                 warnings=None):
        self.source_name = source_name
        self.capture_interval = capture_interval
        self.packet_count = packet_count
        self.messages = list(messages)
        self.warnings = list(warnings or [])
        self.pairs = []
        self.unmatched = []

    @property
    def pairings(self):
        return self.pairs

    def build_pairs(self):
        candidates = []
        by_flow = defaultdict(list)
        for obs in self.messages:
            if obs.flow is not None:
                by_flow[obs.flow].append(obs)

        for query in self.messages:
            if not query.is_query or not query.dns_header_complete:
                continue
            if not query.inside_interval:
                continue
            for response in by_flow.get(query.flow, []):
                if not response.is_response or not response.dns_header_complete:
                    continue
                if not response.inside_interval:
                    continue
                if response.direction == query.direction:
                    continue
                if response.transaction_id != query.transaction_id:
                    continue
                if query.transport == 'tcp' and query.tcp_connection_id != response.tcp_connection_id:
                    continue
                state, detail = _question_compatibility(query, response)
                if state == 'conflict':
                    continue
                if query.end_ts > response.start_ts:
                    continue
                candidates.append((query, response, state, detail))

        q_counts = defaultdict(int)
        r_counts = defaultdict(int)
        for query, response, _, _ in candidates:
            q_counts[response.observation_id] += 1
            r_counts[query.observation_id] += 1

        for index, (query, response, state, _) in enumerate(candidates, 1):
            q_count = q_counts[response.observation_id]
            r_count = r_counts[query.observation_id]
            requirements = _build_requirements(
                query, response, self.capture_interval, state, q_count, r_count)
            pair = CorrelationPair(
                'pair-%04d' % index, query, response, requirements, state, q_count, r_count)
            self.pairs.append(pair)
            query.pair_ids.append(pair.pair_id)
            response.pair_ids.append(pair.pair_id)

        for obs in self.messages:
            obs.pairing_status = 'unpaired'
            if obs.pair_ids:
                obs.pairing_status = ESTABLISHED if any(
                    pair.status == ESTABLISHED for pair in self.pairs
                    if obs.observation_id in (pair.query.observation_id,
                                               pair.response.observation_id)
                ) else POSSIBLE
            else:
                self.unmatched.append(_unmatched_entry(obs, by_flow.get(obs.flow, [])))
        return self

    def summary(self):
        established = sum(1 for pair in self.pairs if pair.status == ESTABLISHED)
        possible = len(self.pairs) - established
        roles = defaultdict(int)
        for obs in self.messages:
            roles[obs.role or UNKNOWN] += 1
        return {
            'packet_count': self.packet_count,
            'message_count': len(self.messages),
            'query_count': roles[QUERY],
            'response_count': roles[RESPONSE],
            'unknown_role_count': roles[UNKNOWN],
            'pair_count': len(self.pairs),
            'established_pair_count': established,
            'possible_pair_count': possible,
            'unmatched_count': len(self.unmatched),
            'warning_count': len(self.warnings),
        }

    def flows(self):
        flows = OrderedDict()
        for obs in self.messages:
            if obs.flow is None:
                continue
            entry = flows.get(obs.flow.id)
            if entry is None:
                entry = obs.flow.to_dict()
                entry.update({'message_count': 0, 'connection_ids': [],
                              'retry_groups': []})
                flows[obs.flow.id] = entry
            entry['message_count'] += 1
            if obs.tcp_connection_id and obs.tcp_connection_id not in entry['connection_ids']:
                entry['connection_ids'].append(obs.tcp_connection_id)
            if obs.retry_group and obs.retry_group not in entry['retry_groups']:
                entry['retry_groups'].append(obs.retry_group)
        return list(flows.values())

    def to_dict(self):
        return {
            'schema': SCHEMA,
            'source': self.source_name,
            'capture_interval': self.capture_interval.to_dict(),
            'summary': self.summary(),
            'flows': self.flows(),
            'messages': [obs.to_dict() for obs in self.messages],
            'pairs': [pair.to_dict() for pair in self.pairs],
            'unmatched': self.unmatched,
            'warnings': self.warnings,
        }

    def to_json(self, indent=2):
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False)

    def to_text(self):
        summary = self.summary()
        lines = []
        lines.append('DNS transaction correlation report')
        lines.append('Capture: %s' % (self.source_name or '<memory>'))
        interval = self.capture_interval.to_dict()
        lines.append('Capture interval: [%s, %s] duration=%s' % (
            interval['start'], interval['end'], interval['duration']))
        lines.append('Summary: %(message_count)d messages, %(query_count)d queries, '
                     '%(response_count)d responses, %(pair_count)d pairs '
                     '(%(established_pair_count)d established, '
                     '%(possible_pair_count)d possible), '
                     '%(unmatched_count)d unmatched' % summary)
        lines.append('')
        lines.append('Messages:')
        for obs in self.messages:
            lines.append(
                '- %s ts=%0.6f..%0.6f %s %s %s id=%s q=%s complete=%s/%s pair=%s' % (
                    obs.observation_id, obs.start_ts, obs.end_ts,
                    obs.transport, obs.direction, obs.role,
                    ('0x%04x' % obs.transaction_id) if obs.transaction_id is not None else '?',
                    _question_text(obs), obs.questions_complete,
                    obs.transport_message_complete, obs.pairing_status))

        lines.append('')
        lines.append('Pairings:')
        if not self.pairs:
            lines.append('- <none>')
        for pair in self.pairs:
            lines.append('- %s: %s -> %s %s (%s)' % (
                pair.pair_id, pair.query.observation_id,
                pair.response.observation_id, pair.status,
                pair.question_compatibility))
            for req in pair.requirements:
                mark = 'PASS' if req['observed'] is True else 'MISSING'
                detail = '' if req['detail'] is None else ' detail=%s' % req['detail']
                lines.append('    [%s] %s: %s%s' % (
                    mark, req['code'], req['description'], detail))

        lines.append('')
        lines.append('Unmatched:')
        if not self.unmatched:
            lines.append('- <none>')
        for item in self.unmatched:
            lines.append('- %s: %s %s' % (
                item['observation_id'], item['reason_code'], item['reason']))
            if item.get('near_misses'):
                for near in item['near_misses']:
                    lines.append('    near %s: %s' % (
                        near['observation_id'], near['detail']))

        if self.warnings:
            lines.append('')
            lines.append('Warnings:')
            for warning in self.warnings:
                lines.append('- %s' % json.dumps(warning, sort_keys=True))
        return '\n'.join(lines)


def _peer_order_holds(obs, peer):
    if obs.is_query and peer.is_response:
        return obs.end_ts <= peer.start_ts
    if obs.is_response and peer.is_query:
        return peer.end_ts <= obs.start_ts
    return False


def _unmatched_entry(obs, peers):
    reason_code = None
    reason = None
    near = []

    if not obs.dns_header_complete:
        reason_code = 'DNS_HEADER_INCOMPLETE'
        reason = 'DNS header or transaction ID is not fully visible; no ID-based pairing is possible.'
    elif obs.role == UNKNOWN:
        reason_code = 'DNS_ROLE_UNKNOWN'
        reason = 'The QR bit does not identify this message as a query or response.'
    else:
        opposite = [p for p in peers if p is not obs and p.direction != obs.direction]
        same_id = [p for p in opposite if p.transaction_id == obs.transaction_id]
        if not opposite:
            reason_code = 'NO_OPPOSITE_DIRECTION_OBSERVATION'
            reason = 'No DNS message in the opposite direction was observed on this five-tuple.'
        elif not same_id:
            reason_code = 'NO_SAME_DNS_ID'
            reason = 'Opposite-direction messages exist, but none has the same DNS transaction ID.'
        else:
            compatible = []
            for peer in same_id:
                if obs.is_query and peer.is_response:
                    state, detail = _question_compatibility(obs, peer)
                elif obs.is_response and peer.is_query:
                    state, detail = _question_compatibility(peer, obs)
                else:
                    state, detail = 'unknown_incomplete', 'roles are not query/response'
                item = {
                    'observation_id': peer.observation_id,
                    'question_compatibility': state,
                    'detail': detail,
                }
                if state == 'conflict':
                    item['detail'] = 'same ID but ' + detail
                    near.append(item)
                elif query_or_response_order_ok(obs, peer):
                    compatible.append((peer, item))
                else:
                    item['detail'] = 'same ID and compatible questions, but the response starts before the query ends'
                    near.append(item)
            if not compatible:
                if any(item['question_compatibility'] == 'conflict' for item in near):
                    reason_code = 'QUESTION_SET_CONFLICT'
                    reason = 'Same-ID opposite-direction messages are contradicted by complete question sets.'
                elif near:
                    reason_code = 'NO_CAPTURE_ORDERED_PAIR'
                    reason = 'Same-ID messages exist, but none satisfies query-before-response within the capture interval.'
                else:
                    reason_code = 'NO_FEASIBLE_PAIR'
                    reason = 'No feasible counterpart remains after transport, direction, ID, question and timing constraints.'
            elif obs.transport == 'tcp' and not any(
                    obs.tcp_connection_id == peer.tcp_connection_id for peer, _ in compatible):
                reason_code = 'NO_SAME_TCP_CONNECTION'
                reason = 'Same-ID opposite-direction messages exist only in a different TCP connection incarnation.'
            elif (not obs.inside_interval or
                  any(not peer.inside_interval for peer, _ in compatible)):
                reason_code = 'OUTSIDE_CAPTURE_INTERVAL'
                reason = ('The observation or its feasible counterpart falls outside '
                          'the capture interval used for correlation.')
            else:
                reason_code = 'NO_FEASIBLE_PAIR'
                reason = 'No feasible counterpart remains after transport, direction, ID, question and timing constraints.'

    return {
        'observation_id': obs.observation_id,
        'role': obs.role,
        'transport': obs.transport,
        'flow_id': obs.flow.id if obs.flow is not None else None,
        'reason_code': reason_code,
        'reason': reason,
        'near_misses': near,
    }


def query_or_response_order_ok(obs, peer):
    return _peer_order_holds(obs, peer)


def correlate_packets(packets, linktype=pcap.DLT_EN10MB, capture_interval=None,
                      source_name=None):
    """Correlate an iterable of ``(timestamp, packet_bytes)`` records.

    Records may also be ``(timestamp, bytes, caplen, wirelen)`` or mappings with
    ``ts``/``data`` (and optional ``caplen``/``wirelen``) keys.  A packet is
    marked capture-truncated only when the record itself says so; DNS header
    and question counts are checked independently.
    """
    builder = _CorrelationBuilder(capture_interval=capture_interval)
    for index, record in enumerate(packets, 1):
        timestamp, buf, caplen, wirelen = _unpack_packet_record(record)
        builder.add_packet(timestamp, buf, linktype, index,
                           packet_truncated=bool(caplen is not None and
                                                 wirelen is not None and caplen < wirelen))
    return builder.finish(source_name=source_name)


def _unpack_packet_record(record):
    if isinstance(record, dict):
        timestamp = record['ts']
        buf = record['data']
        caplen = record.get('caplen')
        wirelen = record.get('wirelen')
    else:
        if len(record) == 2:
            timestamp, buf = record
            caplen = len(buf)
            wirelen = len(buf)
        elif len(record) == 4:
            timestamp, buf, caplen, wirelen = record
        else:
            raise ValueError('packet records must have 2 or 4 fields')
    return float(timestamp), bytes(buf), caplen, wirelen


def correlate_pcap(source, linktype=None, capture_interval=None):
    """Correlate DNS messages from a pcap or pcapng path/file object."""
    owns_file = not hasattr(source, 'read')
    if owns_file:
        fileobj = open(source, 'rb')
        source_name = str(source)
    else:
        fileobj = source
        source_name = getattr(source, 'name', '<file>')
    try:
        reader = pcap.UniversalReader(fileobj)
        actual_linktype = reader.datalink() if linktype is None else linktype
        capture_errors = []

        def iter_packets():
            try:
                for ts, buf in reader:
                    yield ts, buf
            except (dpkt.NeedData, dpkt.UnpackError, struct.error) as exc:
                capture_errors.append({
                    'reason': 'PCAP_RECORD_TRUNCATED',
                    'detail': str(exc),
                })

        report = correlate_packets(
            iter_packets(), linktype=actual_linktype,
            capture_interval=capture_interval, source_name=source_name)
        report.warnings.extend(capture_errors)
        return report
    finally:
        if owns_file:
            fileobj.close()


class DNSCorrelator(object):
    """Convenience facade for offline DNS correlation."""

    def __init__(self, capture_interval=None):
        self.capture_interval = _normalize_interval(capture_interval)

    def from_pcap(self, source, linktype=None):
        return correlate_pcap(source, linktype=linktype,
                              capture_interval=self.capture_interval)

    def from_packets(self, packets, linktype=pcap.DLT_EN10MB, source_name=None):
        return correlate_packets(packets, linktype=linktype,
                                 capture_interval=self.capture_interval,
                                 source_name=source_name)

    def correlate_pcap(self, source, linktype=None):
        return self.from_pcap(source, linktype=linktype)

    def correlate_packets(self, packets, linktype=pcap.DLT_EN10MB, source_name=None):
        return self.from_packets(packets, linktype=linktype, source_name=source_name)

    def correlate(self, source, linktype=None):
        if (hasattr(source, 'read') or isinstance(source, (str, bytes)) or
                hasattr(source, '__fspath__')):
            return self.from_pcap(source, linktype=linktype)
        return self.from_packets(source, linktype=linktype or pcap.DLT_EN10MB)


# Common aliases for callers that prefer a different spelling.
TransactionCorrelator = DNSCorrelator
correlate = correlate_pcap
correlate_capture = correlate_pcap


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Correlate DNS queries and responses in an offline pcap/pcapng capture.')
    parser.add_argument('capture', help='pcap or pcapng file')
    parser.add_argument('--json', action='store_true', help='emit the full JSON report')
    parser.add_argument('--output', help='write the report to this file instead of stdout')
    parser.add_argument('--linktype', type=int, default=None,
                        help='override the capture link type')
    parser.add_argument('--capture-start', type=float, default=None,
                        help='capture interval start timestamp')
    parser.add_argument('--capture-end', type=float, default=None,
                        help='capture interval end timestamp')
    args = parser.parse_args(argv)

    interval = None
    if args.capture_start is not None or args.capture_end is not None:
        interval = (args.capture_start, args.capture_end)
    report = correlate_pcap(args.capture, linktype=args.linktype,
                            capture_interval=interval)
    output = report.to_json() if args.json else report.to_text()
    if args.output:
        with open(args.output, 'w') as fh:
            fh.write(output)
            if not output.endswith('\n'):
                fh.write('\n')
    else:
        print(output)
    return 0


if __name__ == '__main__':
    sys.exit(main())
