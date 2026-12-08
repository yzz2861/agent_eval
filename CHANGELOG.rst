History
#######

Unreleased
==========

- Resumable scanning: FileScanner now tracks a confirmed_offset just
  past the last fully delivered block, reports incomplete tail blocks
  as TruncatedBlock (a TruncatedFile) carrying the confirmed resume
  position, offers a three-state poll() API (ScanStatus), and can
  reopen an interrupted capture with FileScanner.resume(), which
  confirms the position reading at most 256 KiB of history and
  delivers the interrupted block exactly once.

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
