# -*- coding: utf-8 -*-

"""Built-in declarative rules and the list of deliberately unprovable ones.

Only matchers whose implementation is exactly equivalent to the declarative
subset are registered here.  Matchers using loops, substring searches or
runtime length fields are listed in :data:`UNPROVABLE_REASONS` instead of
being approximated.
"""

from __future__ import absolute_import

from .declarative import branch, byte, literal, not_byte, Rule
from .types import application, archive, audio, document, font, image, video


_RULES = {}


def _fixed(offset, data, min_length=0, max_length=None):
    return branch(*literal(offset, data), min_length=min_length,
                  max_length=max_length)


def _register(cls, alternatives, note=None):
    module = cls.__module__.rsplit('.', 1)[-1]
    name = '{0}.{1}'.format(module, cls.__name__)
    _RULES[cls] = Rule(
        name=name,
        alternatives=alternatives,
        mime=getattr(cls, 'MIME', None),
        extension=getattr(cls, 'EXTENSION', None),
        note=note,
    )


def _zip_branches():
    branches = []
    for third in (0x03, 0x05, 0x07):
        for fourth in (0x04, 0x06, 0x08):
            branches.append(branch(
                byte(0, 0x50),
                byte(1, 0x4B),
                byte(2, third),
                byte(3, fourth),
                min_length=4,
            ))
    return branches


def _woff_branches(magic):
    tails = (
        b'\x00\x01\x00\x00',
        b'OTTO',
        b'true',
    )
    return [
        _fixed(0, magic + tail, min_length=8)
        for tail in tails
    ]


def _tiff_branches():
    branches = []
    for prefix in (b'II*\x00', b'MM\x00*'):
        branches.append(branch(
            *(literal(0, prefix) + (not_byte(8, 0x43),)),
            min_length=10,
        ))
        branches.append(branch(
            *(literal(0, prefix) + (byte(8, 0x43),
                                    not_byte(9, 0x52))),
            min_length=10,
        ))
    return branches


def _cr2_branches():
    return [
        branch(*(literal(0, prefix) + (byte(8, 0x43), byte(9, 0x52))),
               min_length=10)
        for prefix in (b'II*\x00', b'MM\x00*')
    ]


def _mp3_branches():
    branches = [_fixed(0, b'ID3', min_length=3)]
    for second in (0xE2, 0xE3, 0xF2, 0xF3, 0xFA, 0xFB):
        branches.append(branch(byte(0, 0xFF), byte(1, second),
                               min_length=3))
    return branches


def _open_document_branches(mime):
    encoded = mime.encode('ascii')
    return [branch(
        *(literal(0, b'PK\x03\x04') +
          literal(0x1E, b'mimetype') +
          literal(0x26, encoded)),
        min_length=0x26 + len(encoded),
    )]


def _build_rules():
    # Images
    _register(image.Dwg, [_fixed(0, b'AC10', min_length=4)])
    _register(image.Xcf, [_fixed(0, b'gimp xcf v', min_length=10)])
    _register(image.Jpeg, [branch(
        byte(0, 0xFF), byte(1, 0xD8), byte(2, 0xFF), min_length=3)])
    _register(image.Jpx, [branch(
        byte(0, 0x00), byte(1, 0x00), byte(2, 0x00), byte(3, 0x0C),
        *literal(16, b'ftypjp2 '), min_length=51)])
    _register(image.Jxl, [
        branch(byte(0, 0xFF), byte(1, 0x0A), min_length=2),
        _fixed(0, b'\x00\x00\x00\x0CJXL \r\n\x87\n', min_length=12),
    ])
    _register(image.Png, [_fixed(0, b'\x89PNG', min_length=4)])
    _register(image.Gif, [_fixed(0, b'GIF', min_length=3)])
    _register(image.Webp, [branch(
        *literal(0, b'RIFF'), *literal(8, b'WEBPVP'), min_length=14)])
    _register(image.Tiff, _tiff_branches())
    _register(image.Cr2, _cr2_branches())
    _register(image.Bmp, [_fixed(0, b'BM', min_length=2)])
    _register(image.Jxr, [_fixed(0, b'II\xBC', min_length=3)])
    _register(image.Psd, [_fixed(0, b'8BPS', min_length=4)])
    _register(image.Ico, [_fixed(0, b'\x00\x00\x01\x00', min_length=4)])
    _register(image.Dcm, [branch(
        *literal(128, b'DICM'), min_length=133)])
    _register(image.Qoi, [_fixed(0, b'qoif', min_length=4)])
    _register(image.Dds, [_fixed(0, b'DDS ', min_length=4)])

    # Video
    _register(video.M3gp, [branch(
        *literal(4, b'ftyp3gp'), min_length=11)])
    _register(video.M4v, [branch(
        *literal(0, b'\x00\x00\x00\x1CftypM4V'), min_length=11)])
    _register(video.Avi, [branch(
        *literal(0, b'RIFF'), *literal(8, b'AVI '), min_length=12)])
    _register(video.Wmv, [_fixed(0, b'\x30\x26\xB2\x75\x8E\x66\xCF\x11'
                                   b'\xA6\xD9', min_length=10)])
    _register(video.Mpeg, [branch(
        byte(0, 0x00), byte(1, 0x00), byte(2, 0x01),
        byte(3, 0xB0, mask=0xF0), min_length=4)])
    _register(video.Flv, [_fixed(0, b'FLV\x01', min_length=4)])

    # Audio
    _register(audio.Aac, [
        _fixed(0, b'\xFF\xF1', min_length=2),
        _fixed(0, b'\xFF\xF9', min_length=2),
    ])
    _register(audio.Midi, [_fixed(0, b'MThd', min_length=4)])
    _register(audio.Mp3, _mp3_branches())
    _register(audio.M4a, [
        branch(*literal(4, b'ftypM4A'), min_length=11),
        _fixed(0, b'M4A ', min_length=11),
    ])
    _register(audio.Ogg, [_fixed(0, b'OggS', min_length=4)])
    _register(audio.Flac, [_fixed(0, b'fLaC', min_length=4)])
    _register(audio.Wav, [branch(
        *literal(0, b'RIFF'), *literal(8, b'WAVE'), min_length=12)])
    _register(audio.Amr, [_fixed(0, b'#!AMR\n', min_length=12)])
    _register(audio.Aiff, [branch(
        *literal(0, b'FORM'), *literal(8, b'AIFF'), min_length=12)])

    # Fonts
    _register(font.Woff, _woff_branches(b'wOFF'))
    _register(font.Woff2, _woff_branches(b'wOF2'))
    _register(font.Ttf, [_fixed(0, b'\x00\x01\x00\x00\x00', min_length=5)])
    _register(font.Otf, [_fixed(0, b'OTTO\x00', min_length=5)])

    # Application
    _register(application.Wasm, [_fixed(
        0, b'\x00asm\x01\x00\x00\x00', min_length=8)])

    # Documents that fit the fixed-offset subset
    _register(document.Odt, _open_document_branches(document.Odt.MIME))
    _register(document.Ods, _open_document_branches(document.Ods.MIME))
    _register(document.Odp, _open_document_branches(document.Odp.MIME))

    # Archives
    _register(archive.Br, [_fixed(0, b'\xCE\xB2\xCF\x81', min_length=4)])
    _register(archive.Rpm, [_fixed(0, b'\xED\xAB\xEE\xDB', min_length=4)])
    # The historical archive matcher compares a three-byte slice with four
    # bytes, so it can never match.  An empty rule preserves that fact.
    _register(archive.Dcm, [], note='three-byte slice compared with four '
                                    'bytes; matcher is unsatisfiable')
    _register(archive.Epub, [branch(
        *(literal(0, b'PK\x03\x04') +
          literal(30, b'mimetypeapplication/epub+zip')),
        min_length=58)])
    _register(archive.Zip, _zip_branches())
    _register(archive.Tar, [branch(*literal(257, b'ustar'), min_length=262)])
    _register(archive.Rar, [
        branch(*(literal(0, b'Rar!\x1a\x07') + (byte(6, value),)),
               min_length=7)
        for value in (0x00, 0x01)
    ])
    _register(archive.Gz, [_fixed(0, b'\x1F\x8B\x08', min_length=3)])
    _register(archive.Bz2, [_fixed(0, b'BZh', min_length=3)])
    _register(archive.SevenZ, [_fixed(
        0, b'7z\xBC\xAF\x27\x1C', min_length=6)])
    _register(archive.Pdf, [
        _fixed(0, b'%PDF', min_length=4),
        _fixed(0, b'\xEF\xBB\xBF%PDF', min_length=7),
    ])
    _register(archive.Exe, [_fixed(0, b'MZ', min_length=2)])
    _register(archive.Swf, [
        branch(byte(0, first), byte(1, 0x57), byte(2, 0x53), min_length=3)
        for first in (0x46, 0x43, 0x5A)
    ])
    _register(archive.Rtf, [_fixed(0, b'{\\rtf', min_length=5)])
    _register(archive.Nes, [_fixed(0, b'NES\x1A', min_length=4)])
    _register(archive.Crx, [_fixed(0, b'Cr24', min_length=4)])
    _register(archive.Cab, [
        _fixed(0, b'MSCF', min_length=4),
        _fixed(0, b'ISc(', min_length=4),
    ])
    _register(archive.Eot, [
        branch(*(literal(8, version) +
                 literal(34, b'LP')), min_length=36)
        for version in (b'\x02\x00\x01', b'\x01\x00\x00',
                        b'\x02\x00\x02')
    ])
    _register(archive.Ps, [_fixed(0, b'%!', min_length=2)])
    _register(archive.Xz, [_fixed(
        0, b'\xFD7zXZ\x00', min_length=6)])
    _register(archive.Sqlite, [_fixed(0, b'SQLi', min_length=4)])
    _register(archive.Deb, [_fixed(
        0, b'!<arch>\ndebian-binary', min_length=21)])
    _register(archive.Ar, [_fixed(0, b'!<arch>', min_length=7)])
    _register(archive.Z, [
        _fixed(0, b'\x1F\xA0', min_length=2),
        _fixed(0, b'\x1F\x9D', min_length=2),
    ])
    _register(archive.Lzop, [_fixed(
        0, b'\x89LZO\x00\r\n\x1A', min_length=8)])
    _register(archive.Lz, [_fixed(0, b'LZIP', min_length=4)])
    _register(archive.Elf, [_fixed(0, b'\x7FELF', min_length=53)])
    _register(archive.Lz4, [_fixed(0, b'\x04\x22\x4D\x18', min_length=4)])


UNPROVABLE_REASONS = {
    image.Apng:
        'walks a variable-length PNG chunk list (adaptive Python loop)',
    image.Heic:
        'ISO-BMFF length field and compatible-brand list are variable '
        'length',
    image.Avif:
        'ISO-BMFF length field and compatible-brand list are variable '
        'length',
    video.Mp4:
        'ISO-BMFF length field and compatible-brand list are variable '
        'length',
    video.Mov:
        'ISO-BMFF length field and compatible-brand list are variable '
        'length',
    video.Mkv:
        'searches for an EBML DocType substring at an arbitrary offset',
    video.Webm:
        'searches for an EBML DocType substring at an arbitrary offset',
    document.Doc:
        'OLE document matcher searches variable substrings in ranges',
    document.Xls:
        'OLE document matcher searches variable substrings in ranges',
    document.Ppt:
        'OLE document matcher searches variable substrings in ranges',
    document.Docx:
        'ZIP entry loop and filename routing are adaptive Python code',
    document.Xlsx:
        'ZIP entry loop and filename routing are adaptive Python code',
    document.Pptx:
        'ZIP entry loop and filename routing are adaptive Python code',
    archive.Zstd:
        'recursive skippable-frame parsing depends on a runtime length field',
}


_build_rules()


def register_rule(target, declarative_rule):
    """Register a declarative rule for a matcher class or instance.

    Returns the previously registered rule, if any.  Registering an explicit
    rule is the only way to make a custom Python matcher analysable.
    """
    if not isinstance(declarative_rule, Rule):
        raise TypeError('declarative_rule must be a Rule instance')
    key = target if isinstance(target, type) else type(target)
    previous = _RULES.get(key)
    _RULES[key] = declarative_rule
    return previous


def rule_for(matcher):
    """Return the declarative rule attached to *matcher*, or ``None``."""
    if isinstance(matcher, Rule):
        return matcher
    key = matcher if isinstance(matcher, type) else type(matcher)
    return _RULES.get(key)


def unprovable_reason(matcher):
    """Return why *matcher* cannot be analysed, or ``None`` if it can."""
    key = matcher if isinstance(matcher, type) else type(matcher)
    if key in _RULES:
        return None
    reason = UNPROVABLE_REASONS.get(key)
    if reason:
        return reason
    return ('no declarative rule registered; arbitrary Python matchers are '
            'unprovable')


def builtin_rules():
    """Return a copy of the built-in class-to-rule registry."""
    return dict(_RULES)


__all__ = [
    'UNPROVABLE_REASONS', 'register_rule', 'rule_for', 'unprovable_reason',
    'builtin_rules',
]
