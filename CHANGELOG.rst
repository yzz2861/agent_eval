History
#######

Unreleased
==========

- Tolerant loading of headless captures via section-header resync and
  recoverable SHB/IDB prefixes, with per-section byte order handling
- Side-by-side preservation review producing true overlap, uncovered and
  cross-generation (not directly comparable) opinions, keyed on interface
  identity and capture generation
- Handover batch fragment registry with opaque credentials that remain
  valid across batch-number changes

2.1.1
=====

- Fix deserialization of custom options

2.1.0
=====

- Use the explicit endianness everywhere when writing.

2.0.0
=====

- Write support

v0.1
====

- Support for "scanning" streams of pcap-ng data
- Support for decoding the "standard" pcap-ng blocks:

  - Section headers
  - Interface description
  - Enhanced packet
  - Simple packet (deprecated)
  - Packet (deprecated)
  - Name resolution
  - Interface statistics
