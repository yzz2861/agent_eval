History
#######

Unreleased
==========

- Add explicit Decryption Secrets Block (DSB) support and classification.
- Add policy-driven, verified outbound export with cleanup/reject/preserve
  dispositions, option allowlisting, quarantine support, and atomic publish.
- Treat unknown/custom blocks as review-required and redact payloads from
  reprs/audits.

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
