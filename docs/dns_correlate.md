# Offline DNS transaction correlation

`dpkt.dns_correlate` associates DNS requests and replies that are already present in an
offline pcap/pcapng capture. It never performs DNS resolution and never sends traffic.

```python
from dpkt.dns_correlate import correlate_pcap

report = correlate_pcap('capture.pcap')
print(report.to_text())
print(report.to_json())
```

The equivalent command-line entry points are:

```console
python -m dpkt.dns_correlate capture.pcap
python -m dpkt.dns_correlate capture.pcap --json
python examples/correlate_dns.py capture.pcap --json
```

## Matching model

A feasible pair must satisfy all of these observations:

- the response five-tuple is the query five-tuple with source and destination reversed;
- the two messages have opposite canonical directions on the same bidirectional flow;
- the DNS transaction IDs are equal;
- the query observation ends before the response observation starts;
- both observations are inside the capture interval used for the run;
- complete question sets agree when both are visible.

For UDP, every datagram remains a separate observation. Identical datagrams with the same
flow, direction, ID and complete question set are placed in a retry group, but every earlier
retry remains a feasible request for a later response. A response with more than one feasible
request cannot identify a specific retry without additional capture metadata.

For TCP, messages are reconstructed from the two byte streams using the RFC 1035 two-byte
length prefix. TCP retransmissions are merged by sequence number rather than treated as DNS
retries. Connection generations, stream offsets, message indexes and sequence gaps are kept in
the report. A new SYN after data starts a new connection incarnation.

## Truncation

The DNS header and question section are parsed independently of `dpkt.dns.DNS`. Only fully
decoded questions are listed. If a header declares a question that is not fully present, the
observation has `questions_complete: false`; the response's question section is never copied
into the request. Such a pair remains feasible but has
`query_question_set_complete` / `question_sets_equal` marked as missing, so it is not reported
as established.

## Report interpretation

Each message contains its five-tuple, canonical direction, role, transaction ID, visible
questions, completeness flags, capture timestamps, retry group (UDP) or TCP stream fields.

Each `pairs` entry is either `established` or `possible`. Every pair contains
`required_observations` (also exposed as `requirements`), including the observation's current
value and any detail needed to explain it. This makes explicit, for example, that an established
pair needs a unique UDP retry, a complete query question section, or a known TCP message
boundary. If no feasible pair exists, the corresponding message appears in `unmatched` with a
machine-readable `reason_code`, a human-readable reason and any near misses.

The JSON schema identifier is `dpkt-dns-correlation-v1`.
