# -*- coding: utf-8 -*-
"""Tests for the offline DNS transaction correlator."""
from __future__ import absolute_import

import io
import socket
import struct

from . import dns_correlate
from . import ethernet
from . import ip
from . import pcap
from . import tcp
from . import udp


def _dns_name(name):
    labels = name.rstrip('.').split('.') if name else []
    return b''.join(struct.pack('B', len(label)) + label.encode('ascii')
                    for label in labels) + b'\0'


def _dns_message(txid, qname='a.example', response=False, include_question=True,
                 tc=False, question_payload=None):
    flags = dns_correlate.dns.DNS_RD
    if response:
        flags |= dns_correlate.dns.DNS_QR | dns_correlate.dns.DNS_RA
    if tc:
        flags |= dns_correlate.dns.DNS_TC
    qd = 1 if include_question else 0
    header = struct.pack('>HHHHHH', txid, flags, qd, 0, 0, 0)
    if not include_question:
        return header
    question = question_payload if question_payload is not None else (
        _dns_name(qname) + struct.pack('>HH', 1, 1))
    return header + question


def _ip(src, dst, proto, payload):
    return ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst),
                 p=proto, data=payload)


def _frame(payload, mirrored=False):
    if mirrored:
        src_mac, dst_mac = b'\x66\x77\x88\x99\xaa\xbb', b'\x00\x11\x22\x33\x44\x55'
    else:
        src_mac, dst_mac = b'\x00\x11\x22\x33\x44\x55', b'\x66\x77\x88\x99\xaa\xbb'
    return bytes(ethernet.Ethernet(
        src=src_mac,
        dst=dst_mac,
        type=ethernet.ETH_TYPE_IP,
        data=payload))


def _udp_frame(src, dst, sport, dport, payload, mirrored=False):
    datagram = udp.UDP(sport=sport, dport=dport, ulen=8 + len(payload), data=payload)
    return _frame(_ip(src, dst, ip.IP_PROTO_UDP, datagram), mirrored=mirrored)


def _tcp_frame(src, dst, sport, dport, seq, ack, flags, payload=b''):
    segment = tcp.TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags, data=payload)
    return _frame(_ip(src, dst, ip.IP_PROTO_TCP, segment))


def _write_pcap(packets):
    output = io.BytesIO()
    writer = pcap.Writer(output)
    for timestamp, frame in packets:
        writer.writepkt(frame, timestamp)
    output.seek(0)
    return output


def _correlate(packets):
    return dns_correlate.correlate_pcap(_write_pcap(packets))


def _pair_for(report, qname):
    matches = [pair for pair in report.pairs
               if pair.query.questions and pair.query.questions[0].name == qname]
    assert len(matches) == 1
    return matches[0]


def test_same_id_concurrent_clients_are_not_cross_paired():
    a_query = _dns_message(0x1234, 'a.example')
    b_query = _dns_message(0x1234, 'b.example')
    a_response = _dns_message(0x1234, 'a.example', response=True)
    b_response = _dns_message(0x1234, 'b.example', response=True)
    packets = [
        (1.000, _udp_frame('10.0.0.1', '10.0.0.53', 40001, 53, a_query)),
        (1.010, _udp_frame('10.0.0.2', '10.0.0.53', 40002, 53, b_query)),
        # Deliberately crossed response order: transaction ID alone is wrong.
        (1.020, _udp_frame('10.0.0.53', '10.0.0.2', 53, 40002, b_response)),
        (1.030, _udp_frame('10.0.0.53', '10.0.0.1', 53, 40001, a_response)),
    ]
    report = _correlate(packets)

    assert report.summary()['message_count'] == 4
    assert len(report.pairs) == 2
    assert all(pair.status == dns_correlate.ESTABLISHED for pair in report.pairs)

    pair_a = _pair_for(report, 'a.example')
    pair_b = _pair_for(report, 'b.example')
    assert pair_a.query.src_ip == '10.0.0.1'
    assert pair_a.response.dst_ip == '10.0.0.1'
    assert pair_b.query.src_ip == '10.0.0.2'
    assert pair_b.response.dst_ip == '10.0.0.2'
    assert pair_a.query.direction != pair_a.response.direction
    assert pair_a.query.five_tuple['sport'] == 40001
    assert 'reversed_five_tuple' in [r['code'] for r in pair_a.requirements]


def test_reverse_mirror_does_not_attach_to_other_client():
    a_query = _dns_message(0x7777, 'mirror-a.example')
    b_query = _dns_message(0x7777, 'mirror-b.example')
    a_response = _dns_message(0x7777, 'mirror-a.example', response=True)
    packets = [
        (2.000, _udp_frame('10.0.0.1', '10.0.0.53', 41001, 53, a_query)),
        (2.010, _udp_frame('10.0.0.2', '10.0.0.53', 41002, 53, b_query)),
        (2.020, _udp_frame('10.0.0.53', '10.0.0.1', 53, 41001, a_response)),
        # A second capture point mirrors the same response.  The MACs are
        # reversed but the IP/UDP tuple and DNS payload are identical.
        (2.021, _udp_frame('10.0.0.53', '10.0.0.1', 53, 41001, a_response,
                           mirrored=True)),
    ]
    report = _correlate(packets)

    assert len(report.pairs) == 2
    assert all(pair.query.src_ip == '10.0.0.1' for pair in report.pairs)
    assert all(pair.response.dst_ip == '10.0.0.1' for pair in report.pairs)
    assert all(pair.status == dns_correlate.POSSIBLE for pair in report.pairs)
    for pair in report.pairs:
        assert 'unique_udp_response_for_query' in pair.to_dict()['missing_requirements']

    b_observation = [m for m in report.messages if m.src_port == 41002][0]
    assert b_observation.pairing_status == 'unpaired'
    unmatched = [u for u in report.unmatched
                 if u['observation_id'] == b_observation.observation_id][0]
    assert unmatched['reason_code'] == 'NO_OPPOSITE_DIRECTION_OBSERVATION'


def test_truncated_query_does_not_infer_complete_question():
    complete_query = _dns_message(0x4242, 'secret.example')
    # Header declares one question, but the captured query stops in the first
    # label.  The response must not be used to fill in the missing question.
    truncated_query = complete_query[:16]
    response = _dns_message(0x4242, 'secret.example', response=True)
    packets = [
        (3.000, _udp_frame('10.0.0.9', '10.0.0.53', 42000, 53, truncated_query)),
        (3.010, _udp_frame('10.0.0.53', '10.0.0.9', 53, 42000, response)),
    ]
    report = _correlate(packets)

    query = [m for m in report.messages if m.is_query][0]
    assert query.dns_header_complete
    assert query.transaction_id == 0x4242
    assert query.questions_complete is False
    assert query.question_count_declared == 1
    assert query.questions == ()
    assert 'secret.example' not in [q.name for q in query.questions]

    assert len(report.pairs) == 1
    pair = report.pairs[0]
    assert pair.status == dns_correlate.POSSIBLE
    missing = pair.to_dict()['missing_requirements']
    assert 'query_question_set_complete' in missing
    assert 'question_sets_equal' in missing
    requirement = [r for r in pair.requirements if r['code'] == 'question_sets_equal'][0]
    assert requirement['observed'] is False
    assert requirement['detail']['state'] == 'unknown_incomplete'


def test_partially_visible_question_set_is_not_completed_from_response():
    first = _dns_name('visible.example') + struct.pack('>HH', 1, 1)
    second_prefix = b'\x07partial'
    query = struct.pack('>HHHHHH', 0x4343, dns_correlate.dns.DNS_RD, 2, 0, 0, 0)
    query += first + second_prefix
    response = (struct.pack('>HHHHHH', 0x4343,
                            dns_correlate.dns.DNS_RD | dns_correlate.dns.DNS_QR, 2, 0, 0, 0) +
                first + _dns_name('hidden.example') + struct.pack('>HH', 1, 1))
    report = _correlate([
        (3.500, _udp_frame('10.0.0.10', '10.0.0.53', 42100, 53, query)),
        (3.510, _udp_frame('10.0.0.53', '10.0.0.10', 53, 42100, response)),
    ])

    query_observation = [m for m in report.messages if m.is_query][0]
    assert query_observation.questions_complete is False
    assert [q.name for q in query_observation.questions] == ['visible.example']
    assert 'hidden.example' not in [q.name for q in query_observation.questions]
    assert len(report.pairs) == 1
    assert report.pairs[0].status == dns_correlate.POSSIBLE
    assert 'query_question_set_complete' in report.pairs[0].to_dict()['missing_requirements']


def test_complete_question_conflict_leaves_unmatched_reason():
    query = _dns_message(0x4545, 'asked.example')
    wrong_response = _dns_message(0x4545, 'different.example', response=True)
    report = _correlate([
        (3.700, _udp_frame('10.0.0.11', '10.0.0.53', 42200, 53, query)),
        (3.710, _udp_frame('10.0.0.53', '10.0.0.11', 53, 42200, wrong_response)),
    ])

    assert report.pairs == []
    assert len(report.unmatched) == 2
    assert all(item['reason_code'] == 'QUESTION_SET_CONFLICT' for item in report.unmatched)
    assert all(item['near_misses'] for item in report.unmatched)


def test_udp_retry_group_keeps_all_prior_requests():
    query = _dns_message(0x5151, 'retry.example')
    response = _dns_message(0x5151, 'retry.example', response=True)
    packets = [
        (4.000, _udp_frame('10.0.0.5', '10.0.0.53', 43000, 53, query)),
        (4.100, _udp_frame('10.0.0.5', '10.0.0.53', 43000, 53, query)),
        (4.200, _udp_frame('10.0.0.53', '10.0.0.5', 53, 43000, response)),
    ]
    report = _correlate(packets)

    queries = [m for m in report.messages if m.is_query]
    assert len(queries) == 2
    assert queries[0].retry_group == queries[1].retry_group
    assert [q.retry_index for q in queries] == [1, 2]
    assert len(report.pairs) == 2
    assert all(pair.status == dns_correlate.POSSIBLE for pair in report.pairs)
    for pair in report.pairs:
        assert 'unique_udp_retry_for_response' in pair.to_dict()['missing_requirements']


def test_tcp_length_prefixed_messages_are_reassembled_separately():
    a_query = _dns_message(0x6262, 'tcp-a.example')
    b_query = _dns_message(0x6262, 'tcp-b.example')
    a_response = _dns_message(0x6262, 'tcp-a.example', response=True)
    b_response = _dns_message(0x6262, 'tcp-b.example', response=True)

    def prefixed(payload):
        return struct.pack('>H', len(payload)) + payload

    aq = prefixed(a_query)
    ar = prefixed(a_response)
    bq = prefixed(b_query)
    br = prefixed(b_response)

    packets = [
        # Client A connection.
        (5.000, _tcp_frame('10.1.0.1', '10.1.0.53', 44001, 53, 1000, 0, tcp.TH_SYN)),
        (5.001, _tcp_frame('10.1.0.53', '10.1.0.1', 53, 44001, 5000, 1001, tcp.TH_SYN | tcp.TH_ACK)),
        (5.010, _tcp_frame('10.1.0.1', '10.1.0.53', 44001, 53, 1001, 5001,
                           tcp.TH_ACK | tcp.TH_PUSH, aq[:5])),
        (5.011, _tcp_frame('10.1.0.1', '10.1.0.53', 44001, 53, 1006, 5001,
                           tcp.TH_ACK | tcp.TH_PUSH, aq[5:])),
        # Client B connection uses the same DNS ID concurrently.
        (5.020, _tcp_frame('10.1.0.2', '10.1.0.53', 44002, 53, 2000, 0, tcp.TH_SYN)),
        (5.021, _tcp_frame('10.1.0.53', '10.1.0.2', 53, 44002, 6000, 2001, tcp.TH_SYN | tcp.TH_ACK)),
        (5.030, _tcp_frame('10.1.0.2', '10.1.0.53', 44002, 53, 2001, 6001,
                           tcp.TH_ACK | tcp.TH_PUSH, bq)),
        # Responses are interleaved and A's response is segmented.
        (5.040, _tcp_frame('10.1.0.53', '10.1.0.2', 53, 44002, 6001, 2001 + len(bq),
                           tcp.TH_ACK | tcp.TH_PUSH, br)),
        (5.050, _tcp_frame('10.1.0.53', '10.1.0.1', 53, 44001, 5001, 1001 + len(aq),
                           tcp.TH_ACK | tcp.TH_PUSH, ar[:7])),
        (5.051, _tcp_frame('10.1.0.53', '10.1.0.1', 53, 44001, 5008, 1001 + len(aq),
                           tcp.TH_ACK | tcp.TH_PUSH, ar[7:])),
    ]
    report = _correlate(packets)

    assert report.summary()['message_count'] == 4
    assert len(report.pairs) == 2
    assert all(pair.status == dns_correlate.ESTABLISHED for pair in report.pairs)
    assert all(m.retry_group is None for m in report.messages)
    assert all(m.tcp_message_index == 1 for m in report.messages)
    assert len(set(m.tcp_connection_id for m in report.messages)) == 2
    pair_a = _pair_for(report, 'tcp-a.example')
    pair_b = _pair_for(report, 'tcp-b.example')
    assert pair_a.query.src_port == 44001 and pair_b.query.src_port == 44002
    assert pair_a.query.tcp_connection_id != pair_b.query.tcp_connection_id


def test_pair_report_contains_all_observation_conditions():
    query = _dns_message(0x0101, 'conditions.example')
    response = _dns_message(0x0101, 'conditions.example', response=True)
    report = _correlate([
        (6.000, _udp_frame('10.0.0.8', '10.0.0.53', 45000, 53, query)),
        (6.010, _udp_frame('10.0.0.53', '10.0.0.8', 53, 45000, response)),
    ])
    pair = report.pairs[0]
    codes = [r['code'] for r in pair.requirements]
    assert 'same_capture_interval' in codes
    assert 'same_transport_protocol' in codes
    assert 'reversed_five_tuple' in codes
    assert 'opposite_directions' in codes
    assert 'same_dns_transaction_id' in codes
    assert 'query_completed_before_response_started' in codes
    assert 'query_question_set_complete' in codes
    assert 'question_sets_equal' in codes
    assert 'unique_udp_retry_for_response' in codes
    assert all(r['observed'] is True for r in pair.requirements)
    assert pair.status == dns_correlate.ESTABLISHED
    assert report.to_json()
    assert 'required' not in report.to_text()  # sanity: text is human-readable, not schema text


def test_truncated_pcap_record_is_reported_without_losing_messages():
    query = _dns_message(0x7171, 'pcap-tail.example')
    response = _dns_message(0x7171, 'pcap-tail.example', response=True)
    pcap_buffer = _write_pcap([
        (7.000, _udp_frame('10.0.0.20', '10.0.0.53', 46000, 53, query)),
        (7.010, _udp_frame('10.0.0.53', '10.0.0.20', 53, 46000, response)),
    ])
    truncated = io.BytesIO(pcap_buffer.getvalue() + b'\x01\x02\x03\x04\x05\x06\x07')
    report = dns_correlate.correlate_pcap(truncated)

    assert report.summary()['message_count'] == 2
    assert len(report.pairs) == 1
    assert any(w.get('reason') == 'PCAP_RECORD_TRUNCATED' for w in report.warnings)


def test_capture_interval_excludes_counterpart_with_reason():
    query = _dns_message(0x8181, 'interval.example')
    response = _dns_message(0x8181, 'interval.example', response=True)
    packets = [
        (8.000, _udp_frame('10.0.0.30', '10.0.0.53', 47000, 53, query)),
        (8.200, _udp_frame('10.0.0.53', '10.0.0.30', 53, 47000, response)),
    ]
    report = dns_correlate.correlate_packets(
        packets, capture_interval=(7.900, 8.100), source_name='interval.pcap')

    assert len(report.messages) == 2
    assert report.pairs == []
    assert len(report.unmatched) == 2
    assert all(item['reason_code'] == 'OUTSIDE_CAPTURE_INTERVAL'
               for item in report.unmatched)
