import pytest

from fakeredis._cache_backup_acceptance import TtlDeclaration, default_samples, run_acceptance

pytestmark = [pytest.mark.fake]


def test_cache_backup_acceptance_covers_all_object_types_and_ttl_modes():
    results = run_acceptance(emit=None)
    names = [result.name for result in results]

    for kind in ("set", "hash", "stream"):
        assert f"{kind}/ttl/{kind}-ttl" in names
        assert f"{kind}/shifted-ttl/{kind}-shifted-ttl" in names
    assert "restore/busykey" in names
    assert "restore/bad-checksum" in names
    assert "restore/bad-ttl" in names
    assert "stream/read-after-errors" in names


def test_ttl_declaration_supports_plain_and_shifted_expiry():
    assert TtlDeclaration(ttl_ms=6000).restore_ttl_ms == 6000
    assert TtlDeclaration(ttl_ms=6000, ttl_shift_ms=-1500).restore_ttl_ms == 4500
    assert TtlDeclaration().restore_ttl_ms == 0


def test_cache_backup_acceptance_reports_protocol_errors_and_stream_read():
    results = run_acceptance(emit=None)
    details = {result.name: result.detail for result in results}

    assert details["restore/busykey"].startswith("error=BUSYKEY Target key name already exists.")
    assert "DUMP payload version or checksum are wrong" in details["restore/bad-checksum"]
    assert "Invalid TTL value, must be >= 0" in details["restore/bad-ttl"]
    assert "type=stream" in details["stream/read-after-errors"]
    assert "XRANGE=" in details["stream/read-after-errors"]

    assert len(default_samples()) == 6
