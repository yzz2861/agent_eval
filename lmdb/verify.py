#
# Copyright 2013-2026 The py-lmdb authors, all rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted only as authorized by the OpenLDAP
# Public License.
#
# A copy of this license is available in the file LICENSE in the
# top-level directory of the distribution or, alternatively, at
# <http://www.OpenLDAP.org/license.html>.
#
# OpenLDAP is a registered trademark of the OpenLDAP Foundation.
#
# Individual files and/or contributed packages may be copyright by
# other parties and/or subject to additional restrictions.
#
# This work also contains materials derived from public sources.
#
# Additional information about OpenLDAP can be obtained at
# <http://www.openldap.org/>.
#

"""Offline structural verifier for LMDB data files (``verify-then-trust``).

This is a pure-Python byte walker.  It never hands the file to liblmdb, so it
is safe to run on a file from an untrusted source: nothing here can be made to
crash or corrupt the process by hostile input the way opening the file through
the engine could.  That is the whole point -- it is the tool that lets a user
turn "a file I do not control" into "a file I have checked and may now trust".

It verifies *every* invariant the LMDB write paths assume, against a global
view of the file at rest:

  * both meta pages parse and the committed one is selected as the engine would;
  * every page reachable from the committed roots (main DB, the freeDB, every
    named sub-DB, dup sub-trees, inline sub-pages and overflow extents) is
    structurally sound, stores its own page number, and is reachable exactly
    once;
  * keys are ordered under the comparator each DB's flags imply, and each DB's
    page/entry/depth counters match what the walk actually finds (DUPSORT page
    counts written before ITS#9388's aggregation are also accepted);
  * no reachable page carries a dirty marker (0.9 ``P_DIRTY``; 1.0 an
    ``mp_txnid`` newer than the committed meta);
  * freeDB records are structurally valid, and -- the global check that only an
    offline pass can make -- the free set and the live set are disjoint and
    together cover exactly ``[NUM_METAS, next_pgno)``.

Scope and caveats (see docs/verifier-plan.md for the full threat model):

  * LMDB data files are architecture-specific.  This verifier answers "is this
    file safe for the LMDB engine running on *this* host", assuming the host's
    native byte order and a 64-bit build (8-byte pgno/txnid/size fields).  A
    32-bit file, or one written on the other endianness, is reported as
    unsupported rather than silently mis-parsed.
  * Verification is a point-in-time statement.  It proves nothing unless the
    file cannot be touched by an untrusted writer afterwards (verify a private
    copy; regenerate ``lock.mdb``; treat every later co-writer as trusted).
"""

import os
import struct
import sys


class VerifyError(Exception):
    """Raised for conditions that stop verification before it can even begin
    (not an LMDB data file, an unsupported build, unreadable meta pages).
    Ordinary corruption findings are collected and returned, not raised."""


# --- On-disk constants (shared by both engines) --------------------------

MDB_MAGIC = 0xBEEFC0DE
NUM_METAS = 2
CURSOR_STACK = 32
SIZEOF_MDB_DB = 48
P_INVALID = (1 << 64) - 1
MIN_PAGESIZE = 256
MAX_PAGESIZE = 0x10000

# A meta page is PAGEHDRSZ + 136 bytes.  256 bytes is enough to read either
# supported page header and the complete MDB_meta, while keeping the metadata
# probe tiny compared with a data-page walk.
_META_PROBE_BYTES = 256

# Page flags.
P_BRANCH = 0x01
P_LEAF = 0x02
P_OVERFLOW = 0x04
P_META = 0x08
P_DIRTY_09 = 0x10       # 0.9 only; on 1.0 this header bit is unused
P_LEAF2 = 0x20
P_SUBP = 0x40

# A committed full page's type bits must be exactly one of P_BRANCH, P_LEAF,
# P_LEAF|P_LEAF2 (a DUPFIXED leaf) or P_OVERFLOW.  Neither engine writes any
# other combination -- or any bit outside this mask -- to a full page at rest:
# 0.9 clears P_DIRTY in mdb_page_flush, and 1.0's remaining flags (P_LOOSE,
# P_KEEP) are memory-only.  Sub-pages are the exception: 0.9 embeds them with
# P_DIRTY set and never clears the copy, so their flags are checked separately.
_TYPE_MASK = P_BRANCH | P_LEAF | P_OVERFLOW | P_META | P_LEAF2 | P_SUBP

# Node flags.
F_BIGDATA = 0x01
F_SUBDATA = 0x02
F_DUPDATA = 0x04

# DB flags.
MDB_REVERSEKEY = 0x02
MDB_DUPSORT = 0x04
MDB_INTEGERKEY = 0x08
MDB_DUPFIXED = 0x10
MDB_INTEGERDUP = 0x20
MDB_REVERSEDUP = 0x40
MDB_VALID = 0x8000
PERSISTENT_FLAGS = 0xffff & ~MDB_VALID
DUPSORT_ONLY_FLAGS = MDB_DUPFIXED | MDB_INTEGERDUP | MDB_REVERSEDUP

# Per-engine facts, keyed by detected page-header size.
#   PAGEHDRSZ 16 -> LMDB 0.9 (data version 1), PAGEBASE 0
#   PAGEHDRSZ 24 -> LMDB 1.0 (data version 3), PAGEBASE = PAGEHDRSZ
_ENGINES = {
    16: {'name': '0.9', 'version': 1, 'pagebase': 0,  'max_pagesize': 0x8000,
         'has_txnid': False},
    24: {'name': '1.0', 'version': 3, 'pagebase': 24, 'max_pagesize': 0x10000,
         'has_txnid': True},
}

# Native byte order: LMDB writes integers in host order, and files do not
# travel between architectures.
_ORDER = sys.byteorder
_E = '<' if _ORDER == 'little' else '>'
_U16 = struct.Struct(_E + 'H')
_U32 = struct.Struct(_E + 'I')
_U64 = struct.Struct(_E + 'Q')


def _even(n):
    return (n + 1) & ~1


# --- Comparators (mirror mdb.c's built-in md_cmp/md_dcmp) -----------------
#
# The verifier must order keys exactly as the engine does, or a valid file
# fails.  py-lmdb only ever installs LMDB's built-in comparators, selected by
# the DB's persistent flags (mdb_default_cmp).  We reproduce those.

def _cmp_lexical(a, b):
    return (a > b) - (a < b)


def _cmp_reverse(a, b):
    # mdb_cmp_memnr: compare byte strings from the end backwards.
    ra, rb = a[::-1], b[::-1]
    return (ra > rb) - (ra < rb)


def _cmp_int(a, b):
    # mdb_cmp_int/cint/long: fixed-width integers in native order.  Integer
    # DBs hold equal-length keys, so a plain native-endian integer compare
    # reproduces every one of them.
    ia = int.from_bytes(a, _ORDER)
    ib = int.from_bytes(b, _ORDER)
    return (ia > ib) - (ia < ib)


def _key_cmp(flags):
    # Priority matches mdb_default_cmp: REVERSEKEY wins over INTEGERKEY.
    if flags & MDB_REVERSEKEY:
        return _cmp_reverse
    if flags & MDB_INTEGERKEY:
        return _cmp_int
    return _cmp_lexical


def _data_cmp(flags):
    # md_dcmp for a DUPSORT DB (mdb_default_cmp); None for a non-DUPSORT DB.
    if not (flags & MDB_DUPSORT):
        return None
    if flags & MDB_INTEGERDUP:
        return _cmp_int
    if flags & MDB_REVERSEDUP:
        return _cmp_reverse
    return _cmp_lexical


def _bad_db_flags(flags):
    return bool((flags & DUPSORT_ONLY_FLAGS) and not (flags & MDB_DUPSORT))


# --- On-disk records -----------------------------------------------------

class _Db:
    """An MDB_db record (48 bytes on 64-bit, identical on both engines)."""
    __slots__ = ('pad', 'flags', 'depth', 'branch_pages', 'leaf_pages',
                 'overflow_pages', 'entries', 'root')

    def __init__(self, buf, off):
        (self.pad,) = _U32.unpack_from(buf, off)
        (self.flags,) = _U16.unpack_from(buf, off + 4)
        (self.depth,) = _U16.unpack_from(buf, off + 6)
        (self.branch_pages,) = _U64.unpack_from(buf, off + 8)
        (self.leaf_pages,) = _U64.unpack_from(buf, off + 16)
        (self.overflow_pages,) = _U64.unpack_from(buf, off + 24)
        (self.entries,) = _U64.unpack_from(buf, off + 32)
        (self.root,) = _U64.unpack_from(buf, off + 40)


class _Meta:
    """An MDB_meta record, located at PAGEHDRSZ within a meta page."""
    __slots__ = ('pgno', 'flags', 'magic', 'version', 'mapsize', 'psize',
                 'free', 'main', 'last_pg', 'txnid')

    def __init__(self, buf, base, hdrsz):
        (self.pgno,) = _U64.unpack_from(buf, base)
        (self.flags,) = _U16.unpack_from(buf, base + hdrsz - 6)
        m = base + hdrsz
        (self.magic,) = _U32.unpack_from(buf, m)
        (self.version,) = _U32.unpack_from(buf, m + 4)
        # m+8 mm_address (pointer, ignored), m+16 mm_mapsize
        (self.mapsize,) = _U64.unpack_from(buf, m + 16)
        self.free = _Db(buf, m + 24)
        self.main = _Db(buf, m + 24 + SIZEOF_MDB_DB)
        self.psize = self.free.pad     # mm_psize aliases free-DB md_pad
        (self.last_pg,) = _U64.unpack_from(buf, m + 24 + 2 * SIZEOF_MDB_DB)
        (self.txnid,) = _U64.unpack_from(buf, m + 24 + 2 * SIZEOF_MDB_DB + 8)


# A pending sub-tree discovered during a walk: a separate B-tree to verify with
# its own comparators once the current tree is done.
class _SubTree:
    __slots__ = ('name', 'db', 'key_cmp', 'dup_cmp')

    def __init__(self, name, db, key_cmp, dup_cmp):
        self.name = name
        self.db = db
        self.key_cmp = key_cmp
        self.dup_cmp = dup_cmp


# --- Metadata-copy reporting ----------------------------------------------
#
# A crash can leave one of the two alternating meta pages unusable while the
# other still names a complete committed snapshot.  That is different from a
# file whose metadata is merely corrupt: the survivor can be verified and its
# roots/page range/transaction reported, but the missing copy must remain
# visible in the report.  These small records keep the two concerns (readable
# copy vs. trustworthy commit) separate.

class _MetaCopy:
    __slots__ = ('index', 'offset', 'hdrsz', 'status', 'readable',
                 'trustworthy', 'meta', 'detail', 'declared_psize')

    def __init__(self, index, offset, hdrsz=None, status='absent',
                 readable=False, trustworthy=False, meta=None, detail='',
                 declared_psize=None):
        self.index = index
        self.offset = offset
        self.hdrsz = hdrsz
        self.status = status
        self.readable = readable
        self.trustworthy = trustworthy
        self.meta = meta
        self.detail = detail
        self.declared_psize = declared_psize

    @property
    def txnid(self):
        return None if self.meta is None else self.meta.txnid

    @property
    def txn_id(self):
        return self.txnid

    @property
    def page_size(self):
        return None if self.meta is None else self.meta.psize

    @property
    def main_root(self):
        return None if self.meta is None else self.meta.main.root

    @property
    def free_root(self):
        return None if self.meta is None else self.meta.free.root

    def label(self):
        return 'meta page %d' % self.index

    def describe(self):
        """One human-readable status line for this copy."""
        if self.trustworthy:
            m = self.meta
            return ('%s: readable, trustworthy (txnid %d, psize %d, '
                    'roots main=%d free=%d, pages %d..%d)'
                    % (self.label(), m.txnid, m.psize, m.main.root,
                       m.free.root, NUM_METAS, m.last_pg))
        if self.readable:
            extra = ''
            if self.meta is not None:
                extra = ' (txnid %d)' % self.meta.txnid
            return '%s: readable, not trustworthy: %s%s' % (
                self.label(), self.detail or self.status, extra)
        return '%s: unreadable (%s)' % (
            self.label(), self.detail or self.status)


class MetaReport:
    """Result of locating and reading the two meta copies.

    ``status`` is one of:

      * ``complete``     -- both copies are trustworthy;
      * ``degraded``     -- exactly one copy is trustworthy (the other is
                            missing/zero-filled, or invalid);
      * ``insufficient`` -- neither copy is trustworthy.  No snapshot can be
                            named, so no content verification is attempted;
      * ``not_lmdb``     -- the file does not even look like an LMDB file.

    ``selected`` is the surviving/winning copy for ``complete`` and
    ``degraded``.  ``page_range`` is the inclusive page range belonging to the
    snapshot, beginning at page 2 and ending at ``mm_last_pg``.  ``read_bytes``
    counts only the reads used for metadata discovery; a subsequent content
    walk is accounted for separately.
    """
    __slots__ = ('status', 'copies', 'page_size', 'selected_index', 'selected',
                 'next_pgno', 'page_range', 'read_bytes', 'warnings', 'notes',
                 'engine', 'hdrsz')

    def __init__(self, status, copies, page_size=None, selected_index=None,
                 selected=None, next_pgno=None, page_range=None,
                 read_bytes=0, warnings=None, notes=None, engine=None,
                 hdrsz=None):
        self.status = status
        self.copies = copies
        self.page_size = page_size
        self.selected_index = selected_index
        self.selected = selected
        self.next_pgno = next_pgno
        self.page_range = page_range
        self.read_bytes = read_bytes
        self.warnings = list(warnings or ())
        self.notes = list(notes or ())
        self.engine = engine
        self.hdrsz = hdrsz

    @property
    def meta0(self):
        return self.copies[0]

    @property
    def meta1(self):
        return self.copies[1]

    @property
    def meta0_readable(self):
        return self.copies[0].readable

    @property
    def meta1_readable(self):
        return self.copies[1].readable

    @property
    def meta0_trustworthy(self):
        return self.copies[0].trustworthy

    @property
    def meta1_trustworthy(self):
        return self.copies[1].trustworthy

    @property
    def metas(self):
        return self.copies

    @property
    def txnid(self):
        return None if self.selected is None else self.selected.txnid

    @property
    def txn_id(self):
        return self.txnid

    @property
    def transaction_txnid(self):
        return self.txnid

    @property
    def roots(self):
        return (self.main_root, self.free_root)

    @property
    def pages(self):
        return self.page_range

    @property
    def last_pg(self):
        return None if self.selected is None else self.selected.meta.last_pg

    @property
    def complete(self):
        return self.status == 'complete'

    @property
    def degraded(self):
        return self.status == 'degraded'

    @property
    def insufficient(self):
        return self.status == 'insufficient'

    @property
    def missing_meta_pages(self):
        return [c.index for c in self.copies
                if c.status in ('zero', 'absent', 'truncated')]

    @property
    def main_root(self):
        return None if self.selected is None else self.selected.meta.main.root

    @property
    def free_root(self):
        return None if self.selected is None else self.selected.meta.free.root

    def summary_lines(self):
        lines = [c.describe() for c in self.copies]
        if self.selected is not None:
            m = self.selected.meta
            lines.append(
                'selected meta page %d: txnid %d, psize %d, roots main=%d '
                'free=%d, page range %d..%d'
                % (self.selected.index, m.txnid, m.psize, m.main.root,
                   m.free.root, NUM_METAS, m.last_pg))
        for text in self.warnings:
            lines.append('warning: %s' % text)
        return lines

    def get(self, key, default=None):
        return getattr(self, key, default)

    def __getitem__(self, key):
        if isinstance(key, str):
            return getattr(self, key)
        raise TypeError('MetaReport indices must be strings, not %r' % (key,))


class VerificationResult(list):
    """List of verification problems, plus the metadata report.

    The list semantics are unchanged (empty means the selected snapshot
    passed), which keeps existing callers working.  ``report``, ``status``,
    ``warnings`` and the read counters expose the recovery details.
    """

    def __init__(self, problems=(), report=None, warnings=None,
                 meta_error_count=0, meta_read_bytes=0,
                 content_read_bytes=0):
        super().__init__(problems)
        self.report = report
        self.warnings = list(warnings or ())
        self.meta_errors = list(self[:meta_error_count])
        self.content_errors = list(self[meta_error_count:])
        self.meta_read_bytes = meta_read_bytes
        self.content_read_bytes = content_read_bytes
        self.read_bytes = meta_read_bytes + content_read_bytes
        if report is None:
            self.status = 'failed'
        elif report.status == 'insufficient':
            self.status = 'insufficient'
        elif self.content_errors:
            self.status = 'failed'
        elif self.meta_errors:
            self.status = 'metadata-error'
        elif report.status == 'degraded':
            self.status = 'degraded'
        else:
            self.status = 'ok'

    @property
    def content_verified(self):
        return bool(self.report is not None and self.report.selected is not None
                    and not self.content_errors)

    @property
    def meta_report(self):
        return self.report

    @property
    def selected_meta(self):
        return None if self.report is None else self.report.selected

    @property
    def page_size(self):
        return None if self.report is None else self.report.page_size

    @property
    def txnid(self):
        return None if self.report is None else self.report.txnid

    @property
    def page_range(self):
        return None if self.report is None else self.report.page_range

    @property
    def txn_id(self):
        return self.txnid

    @property
    def meta0(self):
        return None if self.report is None else self.report.meta0

    @property
    def meta1(self):
        return None if self.report is None else self.report.meta1

    @property
    def main_root(self):
        return None if self.report is None else self.report.main_root

    @property
    def free_root(self):
        return None if self.report is None else self.report.free_root

    @property
    def last_pg(self):
        return None if self.report is None else self.report.last_pg

    @property
    def complete(self):
        return bool(self.report is not None and self.report.complete)

    @property
    def degraded(self):
        return self.status == 'degraded'

    @property
    def insufficient(self):
        return self.status == 'insufficient'

    @property
    def missing_meta_pages(self):
        return [] if self.report is None else self.report.missing_meta_pages

    def get(self, key, default=None):
        return getattr(self, key, default)

    def __getitem__(self, key):
        if isinstance(key, str):
            return getattr(self, key)
        return super().__getitem__(key)


# --- The verifier --------------------------------------------------------

class _Verifier:
    MAX_ERRORS = 200

    # These are filled in by detect_engine()/load_metas()/verify(), each of
    # which runs before anything reads the attributes it sets.  Declared at
    # class scope so the type checker knows their post-initialisation types.
    eng: dict
    hdrsz: int
    pagebase: int
    psize: int
    meta: '_Meta'
    next_pgno: int
    live: bytearray         # bitmap, 1 == reachable
    free: bytearray         # bitmap, 1 == listed in the freeDB

    def __init__(self, f, filesize):
        self.f = f                          # a binary file object (seek/read)
        self.filesize = filesize
        self.errors = []
        self.warnings = []
        self.free_records = []              # (txnid, idl_bytes) from the freeDB
        self.read_bytes = 0
        self.meta_read_bytes = 0
        self.content_read_bytes = 0
        self.report = None
        self._meta_report = None

    # -- error handling --

    def err(self, msg):
        n = len(self.errors)
        if n < self.MAX_ERRORS:
            self.errors.append(msg)
        elif n == self.MAX_ERRORS:
            self.errors.append('... (further errors suppressed)')

    @property
    def full(self):
        return len(self.errors) > self.MAX_ERRORS

    # -- raw page access (seek/read, never mmap: a short or shrinking file must
    #    give a clean error, not SIGBUS the verifier; and seek/read, rather than
    #    os.pread, so this works on Windows too) --

    def _read_at(self, off, n):
        self.f.seek(off)
        buf = self.f.read(n)
        self.read_bytes += len(buf)
        return buf

    def _read_meta_at(self, off, n):
        buf = self._read_at(off, n)
        self.meta_read_bytes += len(buf)
        return buf

    def _read_content_at(self, off, n):
        buf = self._read_at(off, n)
        self.content_read_bytes += len(buf)
        return buf

    def read_page(self, pgno):
        """Return psize bytes for page `pgno`, or None if it lies beyond EOF
        (legal only for a free page, which is never read)."""
        off = pgno * self.psize
        if off + self.psize > self.filesize:
            return None
        buf = self._read_content_at(off, self.psize)
        return buf if len(buf) == self.psize else None

    def read_extent(self, pgno, npages):
        off = pgno * self.psize
        length = npages * self.psize
        if off + length > self.filesize:
            return None
        buf = self._read_content_at(off, length)
        return buf if len(buf) == length else None

    # -- engine detection & meta pages --

    @staticmethod
    def _meta_copy_rank(copy):
        """Rank a probe candidate for *reporting* only.  Trust always wins,
        then a page that at least identifies itself as a meta page."""
        if copy.trustworthy:
            return 5
        if copy.meta is not None and (copy.meta.flags & P_META):
            return 4
        if copy.readable:
            return 3
        if copy.status in ('zero', 'truncated'):
            return 2
        return 1

    def _psize_plausible(self, psize, hdrsz):
        eng = _ENGINES[hdrsz]
        min_psize = max(MIN_PAGESIZE, hdrsz + 136)
        return (psize != 0 and not (psize & (psize - 1))
                and min_psize <= psize <= eng['max_pagesize'])

    def _classify_meta_copy(self, offset, hdrsz, index, expected_psize=None):
        """Read and classify one meta page without treating a missing/unusable
        copy as fatal.  The caller decides whether the other copy can carry
        the verification."""
        eng = _ENGINES[hdrsz]
        need = hdrsz + 136
        if offset < 0 or offset + need > self.filesize:
            return _MetaCopy(index, offset, hdrsz, status='absent',
                             detail='page lies beyond the end of the file')
        buf = self._read_meta_at(
            offset, min(_META_PROBE_BYTES, self.filesize - offset))
        if len(buf) < need:
            return _MetaCopy(index, offset, hdrsz, status='truncated',
                             detail='page is truncated')
        if not any(buf[:need]):
            return _MetaCopy(index, offset, hdrsz, status='zero',
                             detail='page is zero-filled')

        meta = _Meta(buf, 0, hdrsz)
        declared = meta.psize
        status = None
        detail = ''
        if not (meta.flags & P_META):
            status = 'bad_flags'
            detail = 'page is not marked P_META (flags 0x%x)' % meta.flags
        elif meta.magic != MDB_MAGIC:
            status = 'bad_magic'
            detail = 'bad magic 0x%x' % meta.magic
        elif meta.version != eng['version']:
            status = 'bad_version'
            detail = ('data version %d, this layout expects %d'
                      % (meta.version, eng['version']))
        elif not self._psize_plausible(declared, hdrsz):
            status = 'bad_psize'
            detail = ('implausible page size %d (want a power of two in '
                      '[%d, %d])'
                      % (declared, max(MIN_PAGESIZE, hdrsz + 136),
                         eng['max_pagesize']))
        elif expected_psize is not None and declared != expected_psize:
            status = 'psize_mismatch'
            detail = ('declares page size %d at offset %d (expected %d)'
                      % (declared, offset, expected_psize))
        elif meta.pgno != index:
            status = 'bad_pgno'
            detail = ('stores mp_pgno %d, not %d' % (meta.pgno, index))

        return _MetaCopy(index, offset, hdrsz, status=status or 'ok',
                         readable=True, trustworthy=status is None,
                         meta=meta, detail=detail, declared_psize=declared)

    def _pick_meta0(self):
        candidates = (self._classify_meta_copy(0, 16, 0),
                      self._classify_meta_copy(0, 24, 0))
        return max(candidates, key=self._meta_copy_rank)

    def _candidate_psizes(self):
        out = []
        psize = MIN_PAGESIZE
        while psize <= MAX_PAGESIZE:
            # Any supported hdrsz must fit, and meta 1 must exist at psize.
            if psize + 24 + 136 <= self.filesize:
                out.append(psize)
            psize <<= 1
        return out

    def _probe_meta1(self, hdrsz_hint=None, psize_hint=None):
        """Find meta 1 without scanning the data pages.

        When meta 0 is unavailable there is no page-size anchor, so try the
        legal power-of-two sizes and accept a candidate only if its own
        mm_psize and mp_pgno agree with the offset.  That is a handful of
        small reads, independent of the data-file size.
        """
        seen = set()
        order = []
        if hdrsz_hint is not None and psize_hint is not None:
            order.append((psize_hint, hdrsz_hint))
            seen.add((psize_hint, hdrsz_hint))
        for psize in self._candidate_psizes():
            for hdrsz in (16, 24):
                if (psize, hdrsz) not in seen:
                    seen.add((psize, hdrsz))
                    order.append((psize, hdrsz))

        best = None
        for psize, hdrsz in order:
            copy = self._classify_meta_copy(psize, hdrsz, 1,
                                            expected_psize=psize)
            if copy.trustworthy:
                return copy
            # A page at an arbitrary candidate offset can accidentally look
            # like a meta page.  Treat it as evidence about meta 1 only when
            # its own page-size field agrees with the offset (or the page is
            # simply missing/zero-filled and cannot disagree).
            if (copy.status not in ('zero', 'truncated', 'absent')
                    and copy.declared_psize != psize):
                continue
            if (best is None
                    or self._meta_copy_rank(copy) > self._meta_copy_rank(best)):
                best = copy
        if best is not None:
            return best
        return _MetaCopy(1, None, None, status='absent',
                         detail='no supported page-size candidate fits the file')

    def probe_metas(self):
        """Locate and classify both meta copies, selecting a snapshot when at
        least one copy is trustworthy.

        This is the bounded-discovery phase: it reads only the two meta pages
        (plus the power-of-two probes needed when meta 0 is missing), never
        walks data pages, and never writes to the file.
        """
        if self._meta_report is not None:
            return self._meta_report

        m0 = self._pick_meta0()
        if m0.trustworthy:
            self.hdrsz = m0.hdrsz
            self.eng = _ENGINES[m0.hdrsz]
            self.pagebase = self.eng['pagebase']
            self.psize = m0.meta.psize
            m1 = self._classify_meta_copy(
                self.psize, m0.hdrsz, 1, expected_psize=self.psize)
        elif m0.readable and m0.declared_psize is not None \
                and self._psize_plausible(m0.declared_psize, m0.hdrsz):
            # Meta 0 is damaged but its page-size field is usable as a hint.
            m1 = self._probe_meta1(m0.hdrsz, m0.declared_psize)
        else:
            m1 = self._probe_meta1()

        trusted = [c for c in (m0, m1) if c.trustworthy]
        warnings = []
        if len(trusted) == 2:
            status = 'complete'
            selected = m1 if m0.txnid < m1.txnid else m0
        elif len(trusted) == 1:
            status = 'degraded'
            selected = trusted[0]
            other = m1 if selected is m0 else m0
            why = other.detail or other.status
            warnings.append(
                '%s is not usable (%s); verification is based on the surviving '
                '%s at txnid %d' % (other.label(), why, selected.label(),
                                    selected.txnid))
        else:
            selected = None
            looks_like_lmdb = any(
                (c.meta is not None and c.meta.magic == MDB_MAGIC)
                or c.status in ('zero', 'truncated')
                for c in (m0, m1))
            status = 'insufficient' if looks_like_lmdb else 'not_lmdb'

        if selected is not None:
            self.hdrsz = selected.hdrsz
            self.eng = _ENGINES[selected.hdrsz]
            self.pagebase = self.eng['pagebase']
            self.psize = selected.meta.psize
            self.meta = selected.meta
            self.next_pgno = self.meta.last_pg + 1
            page_range = (NUM_METAS, self.meta.last_pg)
        else:
            page_range = None

        report = MetaReport(
            status, (m0, m1), page_size=getattr(self, 'psize', None),
            selected_index=None if selected is None else selected.index,
            selected=selected, next_pgno=getattr(self, 'next_pgno', None),
            page_range=page_range, read_bytes=self.meta_read_bytes,
            warnings=warnings, engine=getattr(self, 'eng', None),
            hdrsz=getattr(self, 'hdrsz', None))
        self._meta_report = report
        return report

    def _apply_meta_findings(self, report):
        """Turn the probe report into verify() problems/warnings.

        A zero/absent copy is reported as a warning: the surviving snapshot can
        still be verified.  A non-zero but structurally invalid copy is an
        error, because that is corruption, not merely a missing alternating
        slot.  Both forms remain visible in the report.
        """
        for copy in report.copies:
            if copy.trustworthy:
                continue
            if copy.status in ('zero', 'absent', 'truncated'):
                if report.status != 'degraded' or \
                        copy is not report.selected:
                    self.warnings.append(
                        '%s is unreadable (%s)'
                        % (copy.label(), copy.detail or copy.status))
            else:
                self.err('%s is not trustworthy: %s'
                         % (copy.label(), copy.detail or copy.status))

        if report.selected is None:
            return

        # Commit parity only has meaning for copies we could read.
        for copy in report.copies:
            if copy.meta is None or not copy.trustworthy:
                continue
            m = copy.meta
            if copy.index == 0 and m.txnid and (m.txnid & 1):
                self.err('meta page 0 has odd txnid %d (parity violation)'
                         % m.txnid)
            if copy.index == 1 and m.txnid and not (m.txnid & 1):
                self.err('meta page 1 has even txnid %d (parity violation)'
                         % m.txnid)

        if (len(report.copies) == 2
                and all(c.trustworthy for c in report.copies)):
            m0, m1 = report.meta0.meta, report.meta1.meta
            if m0.txnid and m0.txnid == m1.txnid:
                self.err('meta pages share nonzero txnid %d' % m0.txnid)

        if self.next_pgno < NUM_METAS:
            raise VerifyError('committed meta has mm_last_pg %d < %d'
                              % (self.meta.last_pg, NUM_METAS - 1))
        # The committed frontier must be backed by the file.  In practice the
        # file is never shorter than next_pgno*psize (a page is only "final and
        # free" after the file was extended to it), so the format's allowance
        # for a short free tail costs at most a generous slack here.  Bounding
        # next_pgno keeps a forged mm_last_pg from driving a huge bitmap
        # allocation -- the verifier must not itself fall over on hostile input.
        pages_in_file = self.filesize // self.psize
        cap = pages_in_file + max(pages_in_file, 1 << 20)
        if self.next_pgno > cap:
            raise VerifyError(
                'committed meta claims next_pgno %d, far beyond the %d page(s) '
                'a %d-byte file can hold' % (self.next_pgno, pages_in_file,
                                             self.filesize))

    def detect_engine(self):
        report = self.probe_metas()
        if report.engine is None:
            raise VerifyError(
                'not an LMDB data file (no supported meta page found), or '
                'an unsupported 32-bit / foreign-endian file')
        return report

    def load_metas(self):
        """Validate both meta pages without making a missing copy fatal, then
        select the committed one as mdb_env_pick_meta would."""
        report = self.detect_engine()
        if report.selected is None:
            details = '; '.join(c.describe() for c in report.copies)
            raise VerifyError(
                'insufficient metadata evidence (no trustworthy meta page): %s'
                % details)
        self._apply_meta_findings(report)
        return report

    # -- bitmap helpers --

    def _mark_live(self, pgno, what):
        """Mark `pgno` reachable.  Returns False (recording an error) if it is
        out of range or was already reachable -- a page reachable twice, or as
        a meta page, is corruption."""
        if pgno < NUM_METAS or pgno >= self.next_pgno:
            self.err('%s references out-of-range page %d' % (what, pgno))
            return False
        if self.live[pgno]:
            self.err('page %d is reachable more than once (via %s)' % (pgno, what))
            return False
        self.live[pgno] = 1
        return True

    # -- page-header field access (base = byte offset of the page/sub-page) --

    def _pg_pgno(self, buf, base):
        return _U64.unpack_from(buf, base)[0]

    def _pg_flags(self, buf, base):
        return _U16.unpack_from(buf, base + self.hdrsz - 6)[0]

    def _pg_lower(self, buf, base):
        return _U16.unpack_from(buf, base + self.hdrsz - 4)[0]

    def _pg_upper(self, buf, base):
        return _U16.unpack_from(buf, base + self.hdrsz - 2)[0]

    def _pg_pad(self, buf, base):
        return _U16.unpack_from(buf, base + self.hdrsz - 8)[0]

    def _pg_pages(self, buf, base):
        # mp_pages (uint32) overlaps mp_lower/mp_upper for overflow pages.
        return _U32.unpack_from(buf, base + self.hdrsz - 4)[0]

    def _pg_txnid(self, buf, base):
        return _U64.unpack_from(buf, base + 8)[0]     # 1.0 only

    def _numkeys(self, lower):
        return (lower - (self.hdrsz - self.pagebase)) >> 1

    def _node_off(self, buf, base, i):
        ptr = _U16.unpack_from(buf, base + self.hdrsz + 2 * i)[0]
        return base + ptr + self.pagebase

    def _check_btree_bounds(self, buf, base, span, where):
        """Validate mp_lower/mp_upper for a B-tree page or sub-page whose body
        occupies `span` bytes from `base`.  Returns (upper, numkeys) or None."""
        lower = self._pg_lower(buf, base)
        upper = self._pg_upper(buf, base)
        floor = self.hdrsz - self.pagebase
        if lower < floor or upper > span - self.pagebase or lower > upper:
            self.err('%s: bad mp_lower/mp_upper (%d/%d, span %d)'
                     % (where, lower, upper, span))
            return None
        return upper, self._numkeys(lower)

    # -- top-level drive --

    def verify(self):
        report = self.probe_metas()
        self.report = report
        if report.status == 'not_lmdb':
            raise VerifyError(
                'not an LMDB data file (no supported meta page found), or an '
                'unsupported 32-bit / foreign-endian file')
        if report.status == 'insufficient':
            problems = ['insufficient evidence: no trustworthy metadata copy '
                        'names a verifiable snapshot']
            for copy in report.copies:
                problems.append(copy.describe())
            problems.extend(report.warnings)
            return VerificationResult(
                problems, report, warnings=report.warnings,
                meta_error_count=len(problems),
                meta_read_bytes=self.meta_read_bytes,
                content_read_bytes=0)

        self._apply_meta_findings(report)
        meta_error_count = len(self.errors)

        self.live = bytearray(self.next_pgno)
        self.free = bytearray(self.next_pgno)

        # Core-DB flag/pad sanity (the engine refuses the file otherwise).
        if _bad_db_flags(self.meta.free.flags):
            self.err('freeDB has invalid flag combination 0x%x' % self.meta.free.flags)
        if _bad_db_flags(self.meta.main.flags):
            self.err('main DB has invalid flag combination 0x%x' % self.meta.main.flags)
        if self.meta.main.pad > self.psize - self.hdrsz:
            self.err('main DB md_pad %d exceeds usable page space' % self.meta.main.pad)

        # Walk the freeDB and the main DB (each may enqueue sub-trees).  The
        # freeDB uses the hardwired native-integer key comparator regardless of
        # its stored flags (mdb_cmp_long on FREE_DBI).
        self._verify_tree('freeDB', self.meta.free, _cmp_int, None, is_free=True)
        self._verify_tree('main', self.meta.main,
                          _key_cmp(self.meta.main.flags),
                          _data_cmp(self.meta.main.flags), is_free=False)

        # Fold in the free-page lists collected from freeDB values.
        for txnid, data in self.free_records:
            self._decode_idl(txnid, data)

        # Global disjoint-and-cover check over [NUM_METAS, next_pgno).
        self._check_cover()
        return VerificationResult(
            self.errors, report, warnings=self.warnings,
            meta_error_count=meta_error_count,
            meta_read_bytes=self.meta_read_bytes,
            content_read_bytes=self.content_read_bytes)

    def _verify_tree(self, name, db, key_cmp, dup_cmp, is_free):
        """Validate one B-tree and cross-check its counters.

        Returns (branch, leaf): the page totals *including* any promoted dup
        sub-trees, since a DUPSORT DB's md_branch/leaf_pages are that aggregate
        (mdb_subdb_adjust folds each dup sub-tree's deltas into its parent).
        A named sub-DB is a wholly independent tree instead: it does not fold
        into its container and is verified on its own afterwards."""
        if db.root == P_INVALID:
            if (db.branch_pages or db.leaf_pages or db.overflow_pages or
                    db.entries or db.depth):
                self.err('%s DB is empty (no root) but has nonzero counters' % name)
            return 0, 0
        if db.depth > CURSOR_STACK:
            self.err('%s DB md_depth %d exceeds %d' % (name, db.depth, CURSOR_STACK))
            return 0, 0
        if db.root < NUM_METAS or db.root >= self.next_pgno:
            self.err('%s DB root page %d out of range' % (name, db.root))
            return 0, 0

        ctx = {
            'name': name, 'db': db, 'is_free': is_free,
            'key_cmp': key_cmp, 'dup_cmp': dup_cmp,
            'branch': 0, 'leaf': 0, 'overflow': 0, 'entries': 0,
            'maxdepth': 0, 'last_key': None, 'named_subtrees': [],
            'dup_branch': 0, 'dup_leaf': 0,
        }
        self._walk_page(ctx, db.root, 1)

        self._check_counts(name, db, ctx)

        for sub in ctx['named_subtrees']:
            self._verify_tree(sub.name, sub.db, sub.key_cmp, sub.dup_cmp,
                              is_free=False)
        return ctx['branch'] + ctx['dup_branch'], ctx['leaf'] + ctx['dup_leaf']

    def _check_counts(self, name, db, ctx):
        # md_branch/leaf_pages of a DUPSORT DB: LMDB 0.9.36 and 1.0 maintain
        # the aggregate including promoted dup sub-trees (mdb_subdb_adjust,
        # ITS#9388); earlier 0.9 writers tracked only the DB's own tree, and a
        # file that has seen both writers can hold something in between.  All
        # of those are legitimate at-rest states -- the counters are
        # bookkeeping, not allocator inputs -- so accept the closed range.
        for label, lo, hi, claimed in (
                ('branch pages', ctx['branch'],
                 ctx['branch'] + ctx['dup_branch'], db.branch_pages),
                ('leaf pages', ctx['leaf'],
                 ctx['leaf'] + ctx['dup_leaf'], db.leaf_pages)):
            if lo <= claimed <= hi:
                continue
            if lo == hi:
                self.err('%s DB: walked %d %s, record says %d'
                         % (name, lo, label, claimed))
            else:
                self.err('%s DB: walked %d %s (%d with dup sub-trees), record '
                         'says %d' % (name, lo, label, hi, claimed))
        for label, walked, claimed in (
                ('overflow pages', ctx['overflow'], db.overflow_pages),
                ('entries', ctx['entries'], db.entries),
                ('depth', ctx['maxdepth'], db.depth)):
            if walked != claimed:
                self.err('%s DB: walked %d %s, record says %d'
                         % (name, walked, label, claimed))

    def _walk_page(self, ctx, pgno, depth):
        if self.full:
            return
        name = ctx['name']
        if not self._mark_live(pgno, '%s DB' % name):
            return
        buf = self.read_page(pgno)
        if buf is None:
            self.err('%s DB: reachable page %d is beyond EOF or truncated'
                     % (name, pgno))
            return

        if self._pg_pgno(buf, 0) != pgno:
            self.err('%s DB: page %d stores mp_pgno %d'
                     % (name, pgno, self._pg_pgno(buf, 0)))

        flags = self._pg_flags(buf, 0)
        self._check_not_dirty(name, pgno, buf, flags)
        if not self._flags_at_rest_ok(flags):
            self.err('%s DB: page %d has unknown flag bits 0x%x' % (name, pgno, flags))
            return

        ptype = flags & _TYPE_MASK
        if ptype & P_META:
            self.err('%s DB: meta page %d reachable as a tree page' % (name, pgno))
            return
        if ptype & P_SUBP:
            self.err('%s DB: standalone P_SUBP page %d' % (name, pgno))
            return

        if ptype == P_BRANCH:
            ctx['maxdepth'] = max(ctx['maxdepth'], depth)
            ctx['branch'] += 1
            self._walk_branch(ctx, pgno, buf, depth)
        elif ptype == (P_LEAF | P_LEAF2):
            ctx['maxdepth'] = max(ctx['maxdepth'], depth)
            ctx['leaf'] += 1
            self._walk_leaf2(ctx, pgno, buf)
        elif ptype == P_LEAF:
            ctx['maxdepth'] = max(ctx['maxdepth'], depth)
            ctx['leaf'] += 1
            self._walk_leaf(ctx, pgno, buf)
        else:
            self.err('%s DB: page %d has mixed or invalid page flags 0x%x'
                     % (name, pgno, flags))

    def _flags_at_rest_ok(self, flags):
        # Bits a committed full page may carry: the type bits, plus 0.9's
        # P_DIRTY, which the dirty check reports on its own.
        known = _TYPE_MASK | (0 if self.eng['has_txnid'] else P_DIRTY_09)
        return not (flags & ~known)

    def _check_not_dirty(self, name, pgno, buf, flags):
        if self.eng['has_txnid']:
            txnid = self._pg_txnid(buf, 0)
            if txnid > self.meta.txnid:
                self.err('%s DB: page %d has mp_txnid %d newer than committed '
                         'meta txnid %d' % (name, pgno, txnid, self.meta.txnid))
        elif flags & P_DIRTY_09:
            self.err('%s DB: page %d carries P_DIRTY at rest' % (name, pgno))

    def _walk_branch(self, ctx, pgno, buf, depth):
        name = ctx['name']
        b = self._check_btree_bounds(buf, 0, self.psize, '%s DB page %d' % (name, pgno))
        if b is None:
            return
        upper, numkeys = b
        if numkeys < 1:
            self.err('%s DB: branch page %d has no children' % (name, pgno))
            return
        if depth >= CURSOR_STACK:
            self.err('%s DB: tree deeper than %d levels' % (name, CURSOR_STACK))
            return
        prev_key = None
        for i in range(numkeys):
            o = self._node_off(buf, 0, i)
            if o + 8 > self.psize or o < upper + self.pagebase:
                self.err('%s DB: branch page %d node %d out of bounds' % (name, pgno, i))
                continue
            lo = _U16.unpack_from(buf, o)[0]
            hi = _U16.unpack_from(buf, o + 2)[0]
            nflags = _U16.unpack_from(buf, o + 4)[0]
            ksize = _U16.unpack_from(buf, o + 6)[0]
            child = lo | (hi << 16) | (nflags << 32)
            if o + 8 + ksize > self.psize:
                self.err('%s DB: branch page %d node %d key overruns page'
                         % (name, pgno, i))
                continue
            # Node 0's separator key is empty by construction; skip ordering.
            if i > 0 and ksize:
                key = bytes(buf[o + 8:o + 8 + ksize])
                if prev_key is not None and ctx['key_cmp'](key, prev_key) <= 0:
                    self.err('%s DB: branch page %d separator keys out of order '
                             'at node %d' % (name, pgno, i))
                prev_key = key
            self._walk_page(ctx, child, depth + 1)

    def _walk_leaf(self, ctx, pgno, buf):
        name = ctx['name']
        b = self._check_btree_bounds(buf, 0, self.psize, '%s DB page %d' % (name, pgno))
        if b is None:
            return
        upper, numkeys = b
        for i in range(numkeys):
            o = self._node_off(buf, 0, i)
            if o + 8 > self.psize or o < upper + self.pagebase:
                self.err('%s DB: leaf page %d node %d header out of bounds'
                         % (name, pgno, i))
                continue
            lo = _U16.unpack_from(buf, o)[0]
            hi = _U16.unpack_from(buf, o + 2)[0]
            nflags = _U16.unpack_from(buf, o + 4)[0]
            ksize = _U16.unpack_from(buf, o + 6)[0]
            dsize = lo | (hi << 16)
            koff = o + 8
            if koff + ksize > self.psize:
                self.err('%s DB: leaf page %d node %d key overruns page' % (name, pgno, i))
                continue
            key = bytes(buf[koff:koff + ksize])
            if ctx['last_key'] is not None and ctx['key_cmp'](key, ctx['last_key']) <= 0:
                self.err('%s DB: leaf keys out of order at page %d node %d'
                         % (name, pgno, i))
            ctx['last_key'] = key
            self._leaf_value(ctx, pgno, i, buf, o, nflags, ksize, dsize, key)

    def _leaf_value(self, ctx, pgno, i, buf, o, nflags, ksize, dsize, key):
        name, db = ctx['name'], ctx['db']

        if (nflags & F_BIGDATA) and (nflags & F_DUPDATA):
            self.err('%s DB: leaf page %d node %d has F_BIGDATA|F_DUPDATA'
                     % (name, pgno, i))
            return
        if (nflags & F_DUPDATA) and not (db.flags & MDB_DUPSORT):
            self.err('%s DB: leaf page %d node %d has F_DUPDATA in a non-DUPSORT DB'
                     % (name, pgno, i))
            return
        if ctx['is_free'] and (nflags & (F_SUBDATA | F_DUPDATA)):
            self.err('freeDB: page %d node %d value has sub-DB/dup flags 0x%x'
                     % (pgno, i, nflags))
            return

        doff = o + 8 + (_even(ksize) if self.eng['has_txnid'] else ksize)

        if nflags & F_BIGDATA:
            data = self._bigdata(ctx, pgno, i, buf, doff, dsize, want_bytes=ctx['is_free'])
            ctx['entries'] += 1
            if ctx['is_free']:
                self._free_record(pgno, i, key, data)
            return

        if doff + dsize > self.psize:
            self.err('%s DB: leaf page %d node %d data overruns page' % (name, pgno, i))
            return
        data = bytes(buf[doff:doff + dsize])

        if ctx['is_free']:
            ctx['entries'] += 1
            self._free_record(pgno, i, key, data)
            return

        if nflags & F_SUBDATA:
            if dsize != SIZEOF_MDB_DB:
                self.err('%s DB: leaf page %d node %d F_SUBDATA size %d != %d'
                         % (name, pgno, i, dsize, SIZEOF_MDB_DB))
                return
            subdb = _Db(buf, doff)
            if nflags & F_DUPDATA:
                # A promoted dup set.  Its items count toward this DUPSORT DB's
                # entry total; its pages fold into this DB's md_branch/leaf
                # counters (mdb_subdb_adjust); and it is ordered by *this* DB's
                # data comparator -- the sub-DB record's own flags drive only
                # its LEAF2 layout.  The record is an engine-internal dummy, not
                # a user DB, so it follows different flag/pad rules.
                self._validate_dup_subdb(name, pgno, i, subdb)
                ctx['entries'] += subdb.entries
                subname = '%s[dup@p%d.n%d]' % (name, pgno, i)
                sb, sl = self._verify_tree(subname, subdb, ctx['dup_cmp'], None,
                                           is_free=False)
                ctx['dup_branch'] += sb
                ctx['dup_leaf'] += sl
            else:
                # A named database: one entry here; a wholly separate tree with
                # its own comparators, not folded into this DB's page counts.
                self._validate_named_subdb(name, pgno, i, subdb)
                ctx['entries'] += 1
                subname = '%s/%s' % (name, _printable(key))
                ctx['named_subtrees'].append(_SubTree(
                    subname, subdb, _key_cmp(subdb.flags), _data_cmp(subdb.flags)))
            return

        if nflags & F_DUPDATA:
            ctx['entries'] += self._walk_subpage(ctx, pgno, i, buf, doff, dsize)
            return

        ctx['entries'] += 1     # plain single value

    def _bigdata(self, ctx, pgno, i, buf, doff, dsize, want_bytes):
        """Validate an F_BIGDATA overflow extent, mark its pages, and return
        the data bytes when `want_bytes` (freeDB IDLs need them) else None."""
        name = ctx['name']
        if self.eng['has_txnid']:
            if doff + 24 > self.psize:
                self.err('%s DB: page %d node %d F_BIGDATA node too small' % (name, pgno, i))
                return None
            op_pgno = _U64.unpack_from(buf, doff)[0]
            op_pages = _U64.unpack_from(buf, doff + 16)[0]
        else:
            if doff + 8 > self.psize:
                self.err('%s DB: page %d node %d F_BIGDATA node too small' % (name, pgno, i))
                return None
            op_pgno = _U64.unpack_from(buf, doff)[0]
            op_pages = None     # 0.9 carries the count only in the page header

        need = (self.hdrsz - 1 + dsize) // self.psize + 1
        if op_pages is not None and op_pages != need:
            self.err('%s DB: page %d node %d overflow op_pages %d != OVPAGES(%d)=%d'
                     % (name, pgno, i, op_pages, dsize, need))
        if need < 1 or op_pgno < NUM_METAS or op_pgno >= self.next_pgno \
                or op_pgno + need > self.next_pgno:
            self.err('%s DB: page %d node %d overflow extent [%d,+%d) out of range'
                     % (name, pgno, i, op_pgno, need))
            return None

        first = self.read_page(op_pgno)
        if first is None:
            self.err('%s DB: overflow page %d beyond EOF' % (name, op_pgno))
            return None
        if self._pg_pgno(first, 0) != op_pgno:
            self.err('%s DB: overflow page %d stores mp_pgno %d'
                     % (name, op_pgno, self._pg_pgno(first, 0)))
        oflags = self._pg_flags(first, 0)
        if (oflags & _TYPE_MASK) != P_OVERFLOW or not self._flags_at_rest_ok(oflags):
            self.err('%s DB: page %d node %d points at page %d which is not a '
                     'pure overflow page (flags 0x%x)'
                     % (name, pgno, i, op_pgno, oflags))
        self._check_not_dirty(name, op_pgno, first, oflags)
        hdr_pages = self._pg_pages(first, 0)
        if hdr_pages != need:
            self.err('%s DB: overflow page %d header mp_pages %d != OVPAGES(%d)=%d'
                     % (name, op_pgno, hdr_pages, dsize, need))
        for k in range(need):
            self._mark_live(op_pgno + k, '%s DB overflow' % name)
        ctx['overflow'] += need

        if want_bytes:
            ext = self.read_extent(op_pgno, need)
            if ext is not None:
                return bytes(ext[self.hdrsz:self.hdrsz + dsize])
        return None

    def _walk_subpage(self, ctx, pgno, i, buf, doff, dsize):
        """Validate an inline P_SUBP sub-page (a key's duplicate set) and
        return the number of data items it holds."""
        name = ctx['name']
        if dsize < self.hdrsz:
            self.err('%s DB: page %d node %d sub-page smaller than a header'
                     % (name, pgno, i))
            return 0
        base = doff
        sflags = self._pg_flags(buf, base)
        if not (sflags & P_SUBP):
            self.err('%s DB: page %d node %d sub-page missing P_SUBP' % (name, pgno, i))
        end = base + dsize
        dup_cmp = ctx['dup_cmp']
        if sflags & P_LEAF2:
            pad = self._pg_pad(buf, base)
            numkeys = self._numkeys(self._pg_lower(buf, base))
            usable = dsize - self.hdrsz
            if pad == 0 or pad > usable or numkeys * pad > usable:
                self.err('%s DB: page %d node %d LEAF2 sub-page bad key size %d '
                         '(%d keys, %d usable)' % (name, pgno, i, pad, numkeys, usable))
                return numkeys
            last = None
            k0 = base + self.hdrsz
            for j in range(numkeys):
                dk = bytes(buf[k0 + j * pad:k0 + j * pad + pad])
                if dup_cmp and last is not None and dup_cmp(dk, last) <= 0:
                    self.err('%s DB: page %d node %d LEAF2 dup out of order at %d'
                             % (name, pgno, i, j))
                last = dk
            return numkeys

        b = self._check_btree_bounds(buf, base, dsize,
                                     '%s DB page %d node %d sub-page' % (name, pgno, i))
        if b is None:
            return 0
        upper, numkeys = b
        last = None
        for j in range(numkeys):
            o = self._node_off(buf, base, j)
            if o + 8 > end or o < base + upper + self.pagebase:
                self.err('%s DB: page %d node %d sub-page item %d out of bounds'
                         % (name, pgno, i, j))
                continue
            dksize = _U16.unpack_from(buf, o + 6)[0]
            if o + 8 + dksize > end:
                self.err('%s DB: page %d node %d sub-page item %d overruns'
                         % (name, pgno, i, j))
                continue
            dk = bytes(buf[o + 8:o + 8 + dksize])
            if dup_cmp and last is not None and dup_cmp(dk, last) <= 0:
                self.err('%s DB: page %d node %d dup data out of order at %d'
                         % (name, pgno, i, j))
            last = dk
        return numkeys

    def _walk_leaf2(self, ctx, pgno, buf):
        # A LEAF2 page belongs to a DUPFIXED (sub-)tree: fixed-size keys packed
        # after the header, no node pointers, no data.
        name, db = ctx['name'], ctx['db']
        pad = self._pg_pad(buf, 0)
        numkeys = self._numkeys(self._pg_lower(buf, 0))
        usable = self.psize - self.hdrsz
        if pad == 0 or pad > usable or numkeys * pad > usable:
            self.err('%s DB: LEAF2 page %d bad key size %d (%d keys, %d usable)'
                     % (name, pgno, pad, numkeys, usable))
            return
        if db.pad and pad != db.pad:
            self.err('%s DB: LEAF2 page %d key size %d disagrees with md_pad %d'
                     % (name, pgno, pad, db.pad))
        k0 = self.hdrsz
        last = ctx['last_key']
        for j in range(numkeys):
            key = bytes(buf[k0 + j * pad:k0 + j * pad + pad])
            if last is not None and ctx['key_cmp'](key, last) <= 0:
                self.err('%s DB: LEAF2 page %d keys out of order at %d' % (name, pgno, j))
            last = key
        ctx['last_key'] = last
        ctx['entries'] += numkeys

    def _validate_named_subdb(self, name, pgno, i, subdb):
        # A user-visible named database (F_SUBDATA only).  Its record follows
        # the same rules the engine enforces for the core DBs.  Note its md_pad
        # is legitimately 0 even when DUPFIXED: the DUPFIXED-ness lives in its
        # dup sub-trees' LEAF2 pages, not in its own main-tree pages.
        if subdb.flags & ~PERSISTENT_FLAGS:
            self.err('%s DB: page %d node %d named sub-DB has invalid flags 0x%x'
                     % (name, pgno, i, subdb.flags))
        if _bad_db_flags(subdb.flags):
            self.err('%s DB: page %d node %d named sub-DB bad flag combination 0x%x'
                     % (name, pgno, i, subdb.flags))
        if subdb.pad > self.psize - self.hdrsz:
            self.err('%s DB: page %d node %d named sub-DB md_pad %d too large'
                     % (name, pgno, i, subdb.pad))
        if subdb.depth > CURSOR_STACK:
            self.err('%s DB: page %d node %d named sub-DB md_depth %d too deep'
                     % (name, pgno, i, subdb.depth))

    def _validate_dup_subdb(self, name, pgno, i, subdb):
        # An engine-internal record for a promoted duplicate set (mdb_cursor_put
        # "prep_subDB").  Its flags are exactly one of {0, MDB_DUPFIXED,
        # MDB_DUPFIXED|MDB_INTEGERKEY}; a DUPFIXED one carries the fixed key
        # size in md_pad and must be nonzero.  BAD_DB_FLAGS does NOT apply here
        # -- DUPFIXED without DUPSORT is exactly how these are written.
        allowed = (0, MDB_DUPFIXED, MDB_DUPFIXED | MDB_INTEGERKEY)
        if subdb.flags not in allowed:
            self.err('%s DB: page %d node %d dup sub-DB has unexpected flags 0x%x'
                     % (name, pgno, i, subdb.flags))
        if subdb.pad > self.psize - self.hdrsz:
            self.err('%s DB: page %d node %d dup sub-DB md_pad %d too large'
                     % (name, pgno, i, subdb.pad))
        if (subdb.flags & MDB_DUPFIXED) and not subdb.pad:
            self.err('%s DB: page %d node %d DUPFIXED dup sub-DB has md_pad 0'
                     % (name, pgno, i))
        if subdb.depth > CURSOR_STACK:
            self.err('%s DB: page %d node %d dup sub-DB md_depth %d too deep'
                     % (name, pgno, i, subdb.depth))

    # -- freeDB records --

    def _free_record(self, pgno, i, key, data):
        if len(key) != 8:
            self.err('freeDB: page %d node %d key size %d != 8' % (pgno, i, len(key)))
            return
        txnid = int.from_bytes(key, _ORDER)
        if txnid < 1 or txnid > self.meta.txnid:
            self.err('freeDB: record txnid %d outside [1, %d]' % (txnid, self.meta.txnid))
        if data is None:
            self.err('freeDB: page %d node %d value unreadable (overflow)' % (pgno, i))
            return
        self.free_records.append((txnid, data))

    def _decode_idl(self, txnid, data):
        if len(data) < 8 or len(data) % 8 != 0:
            self.err('freeDB: record %d value size %d is not a positive multiple '
                     'of 8' % (txnid, len(data)))
            return
        count = int.from_bytes(data[0:8], _ORDER)
        if count != len(data) // 8 - 1:
            self.err('freeDB: record %d count %d does not match value size %d'
                     % (txnid, count, len(data)))
            return
        prev = None
        for k in range(1, count + 1):
            pg = int.from_bytes(data[8 * k:8 * k + 8], _ORDER)
            if prev is not None and pg >= prev:
                self.err('freeDB: record %d page list not strictly descending at '
                         'index %d' % (txnid, k))
            prev = pg
            if pg < NUM_METAS or pg >= self.next_pgno:
                self.err('freeDB: record %d lists out-of-range page %d' % (txnid, pg))
                continue
            if self.free[pg]:
                self.err('freeDB: page %d listed in more than one record' % pg)
            self.free[pg] = 1

    def _check_cover(self):
        both = neither = 0
        first_both = first_neither = None
        for pg in range(NUM_METAS, self.next_pgno):
            live, free = self.live[pg], self.free[pg]
            if live and free:
                both += 1
                if first_both is None:
                    first_both = pg
            elif not live and not free:
                neither += 1
                if first_neither is None:
                    first_neither = pg
        if both:
            self.err('%d page(s) are both reachable and in the freeDB (first: '
                     'page %d)' % (both, first_both))
        if neither:
            self.err('%d page(s) are neither reachable nor in the freeDB -- a '
                     'leak (first: page %d)' % (neither, first_neither))


def _printable(key):
    try:
        s = key.decode('ascii')
    except Exception:
        return key.hex()
    return s if s.isprintable() else key.hex()


# --- Public API ----------------------------------------------------------

def resolve_data_path(path, subdir=None):
    """Return the path to the actual ``data.mdb`` file.

    If `subdir` is None it is inferred: a directory is treated as an LMDB
    environment directory (``<path>/data.mdb``); anything else is the data file
    itself (an environment opened with ``subdir=False``)."""
    if subdir is None:
        subdir = os.path.isdir(path)
    if subdir:
        return os.path.join(path, 'data.mdb')
    return path


def verify(path, subdir=None, meta_only=False):
    """Fully verify an LMDB data file offline.

    `path` is an environment (a directory, or a single data file); see
    `resolve_data_path`.  Returns a `VerificationResult`, a list of
    human-readable problem strings with the metadata report attached as
    ``.report``; an empty list means the selected snapshot passed every
    invariant checked.  ``.status`` distinguishes a fully verified file
    (``ok``), a good snapshot verified from only one of the two meta copies
    (``degraded``), content failure (``failed``), and the no-trustworthy-meta
    case (``insufficient``).

    ``.meta_read_bytes`` and ``.content_read_bytes`` account separately for
    metadata discovery and the data-page walk.

    Raises `VerifyError` only when verification cannot begin at all (a file
    that does not look like LMDB, or an unsupported layout).

    With ``meta_only=True`` this performs only the bounded metadata probe and
    returns a `MetaReport` instead of walking the selected snapshot.
    """
    data_path = resolve_data_path(path, subdir)
    with open(data_path, 'rb') as f:
        f.seek(0, os.SEEK_END)
        filesize = f.tell()
        verifier = _Verifier(f, filesize)
        if meta_only:
            return verifier.probe_metas()
        return verifier.verify()


def probe_meta(path, subdir=None):
    """Read only the two alternating meta copies and report on both.

    This is the bounded-discovery half of `verify`: it never walks data pages
    and reads at most a few hundred bytes per candidate page size.  On a file
    with one zero-filled or absent meta page it still reports the surviving
    copy's txnid, roots, page range and actual page size.  If neither copy is
    trustworthy, the returned `MetaReport` has ``status == 'insufficient'``
    and no selected snapshot.  The file is opened read-only and never modified.
    """
    data_path = resolve_data_path(path, subdir)
    with open(data_path, 'rb') as f:
        f.seek(0, os.SEEK_END)
        filesize = f.tell()
        return _Verifier(f, filesize).probe_metas()


# Explicit aliases for callers that describe the operation as inspection or as
# metadata-only verification.
inspect_meta = probe_meta
verify_meta = probe_meta
verify_metas = probe_meta
verify_report = verify
