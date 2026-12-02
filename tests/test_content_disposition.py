import urllib.parse

import pytest
from werkzeug import datastructures
from werkzeug import http

SAFE_CHARS = "!#$&+-.^_`|~"
CHINESE_NAME = "馆藏档案.卷宗"
ENCODED_CHINESE = urllib.parse.quote(CHINESE_NAME, safe=SAFE_CHARS)
DOCUMENTED_HEADER = (
    'attachment; filename="museum; english-backup.txt"; '
    f"filename*=UTF-8''{ENCODED_CHINESE}; "
    'name=archive; x-unknown="keep; me"'
)


def test_parse_content_disposition_preserves_name_sources() -> None:
    parsed = http.parse_content_disposition(DOCUMENTED_HEADER)

    assert parsed.disposition == "attachment"
    assert tuple(parsed) == ("attachment", parsed.options)
    assert parsed.options == http.parse_options_header(DOCUMENTED_HEADER)[1]
    assert [name.source for name in parsed.names] == ["plain", "rfc2231"]
    assert parsed.names[0].value == "museum; english-backup.txt"
    assert parsed.names[0].parameter == "filename"
    assert parsed.names[0].quoted is True
    assert parsed.names[0].preferred is False
    assert parsed.names[1].value == CHINESE_NAME
    assert parsed.names[1].parameter == "filename*"
    assert parsed.names[1].preferred is True
    assert parsed.options["filename"] == CHINESE_NAME
    assert parsed.parameters_named("name")[0].value == "archive"
    assert parsed.parameters_named("x-unknown")[0].value == "keep; me"

    ambiguity = next(
        diagnostic
        for diagnostic in parsed.diagnostics
        if diagnostic.code == "filename_source_ambiguity"
    )
    assert ambiguity.severity == "warning"
    assert ambiguity.parameter == "filename"


def test_documented_forward_and_reread_keeps_sources_distinct() -> None:
    updated = http.update_content_disposition(
        DOCUMENTED_HEADER, {"filename": "museum; english-backup.pdf"}
    )

    assert updated == (
        'attachment; filename="museum; english-backup.pdf"; '
        f"filename*=UTF-8''{ENCODED_CHINESE}; "
        'name=archive; x-unknown="keep; me"'
    )
    assert ENCODED_CHINESE in updated
    assert 'x-unknown="keep; me"' in updated

    forwarded = datastructures.Headers([("Content-Disposition", updated)])[
        "Content-Disposition"
    ]
    reread = http.parse_content_disposition(forwarded)

    assert [(name.source, name.value, name.parameter) for name in reread.names] == [
        ("plain", "museum; english-backup.pdf", "filename"),
        ("rfc2231", CHINESE_NAME, "filename*"),
    ]
    assert reread.names[0].raw == 'filename="museum; english-backup.pdf"'
    assert reread.names[1].raw == f"filename*=UTF-8''{ENCODED_CHINESE}"
    assert http.parse_options_header(forwarded) == (
        "attachment",
        {
            "filename": CHINESE_NAME,
            "name": "archive",
            "x-unknown": "keep; me",
        },
    )


def test_update_extended_chinese_extension_only() -> None:
    new_chinese_name = "馆藏档案.归档"
    new_encoded = urllib.parse.quote(new_chinese_name, safe=SAFE_CHARS)
    header = (
        'attachment; filename="museum; english-backup.txt"; '
        f"filename*=UTF-8''{ENCODED_CHINESE}"
    )

    updated = http.update_content_disposition(header, {"filename*": new_chinese_name})

    assert f"filename*=UTF-8''{new_encoded}" in updated
    assert ENCODED_CHINESE not in updated
    assert 'filename="museum; english-backup.txt"' in updated

    reread = http.parse_content_disposition(updated)
    assert [name.value for name in reread.names] == [
        "museum; english-backup.txt",
        new_chinese_name,
    ]


def test_parameter_update_iterable_updates_only_selected_parameter() -> None:
    header = 'attachment; filename="old; fallback.txt"; note="keep; me"'
    updated = http.update_content_disposition(
        header,
        [http.ParameterUpdate("filename", "new; fallback.pdf")],
    )

    assert updated == ('attachment; filename="new; fallback.pdf"; note="keep; me"')
    reread = http.parse_content_disposition(updated)
    assert [name.value for name in reread.names] == ["new; fallback.pdf"]
    assert reread.parameters_named("note")[0].value == "keep; me"


def test_duplicate_filename_sources_diagnose_and_index_selects() -> None:
    parsed = http.parse_content_disposition(
        'attachment; filename="first.txt"; filename="second.txt"'
    )

    assert [name.value for name in parsed.names] == ["first.txt", "second.txt"]
    assert parsed.options["filename"] == "second.txt"
    assert any(
        diagnostic.code == "ambiguous_filename" for diagnostic in parsed.diagnostics
    )

    with pytest.raises(http.ContentDispositionSelectionError):
        parsed.set_parameter("filename", "third.txt")

    parsed.set_parameter(0, "first-updated.txt")
    assert parsed.dump() == (
        'attachment; filename="first-updated.txt"; filename="second.txt"'
    )


def test_tuple_source_selection_updates_each_source() -> None:
    header = (
        'attachment; filename="english; fallback.txt"; '
        "filename*=UTF-8''%E4%B8%AD%E6%96%87.%E6%A1%A3%E6%A1%88"
    )
    parsed = http.parse_content_disposition(header)

    parsed.set_parameter(("filename", "plain"), "english; fallback.pdf")
    parsed.set_parameter(("filename", "rfc2231"), "中文.归档")

    reread = http.parse_content_disposition(parsed.dump())
    assert [name.value for name in reread.names] == [
        "english; fallback.pdf",
        "中文.归档",
    ]


def test_parse_rfc2231_continuations_as_one_source() -> None:
    header = (
        "form-data; name=rfc2231; "
        "filename*0*=ascii''a%20b%20; "
        'filename*1*=c%20d%20; filename*2="e f.txt"'
    )
    parsed = http.parse_content_disposition(header)

    assert parsed.options == http.parse_options_header(header)[1]
    assert len(parsed.names) == 1
    name = parsed.names[0]
    assert name.source == "continuation"
    assert name.value == "a b c d e f.txt"
    assert name.continuation_indices == (1, 2, 3)
    assert name.preferred is True


def test_unknown_parameter_and_original_key_casing_are_retained() -> None:
    header = 'attachment; FileName="Mixed; Case.txt"; X-Custom=value'
    parsed = http.parse_content_disposition(header)

    assert parsed.parameters[0].raw == 'FileName="Mixed; Case.txt"'
    assert parsed.parameters_named("x-custom")[0].raw == "X-Custom=value"

    updated = http.update_content_disposition(header, {"filename": "Mixed; Case.pdf"})
    assert updated == ('attachment; FileName="Mixed; Case.pdf"; X-Custom=value')


@pytest.mark.parametrize(
    "header",
    [
        None,
        "",
        "attachment",
        "attachment;",
        "; filename=ignored",
        'attachment; filename="a; b.txt"',
        "attachment; filename*=UTF-8''%C2%B5.txt; q=1",
        'attachment; a="unclosed; b',
    ],
)
def test_structured_options_match_flat_parser(header: str | None) -> None:
    parsed = http.parse_content_disposition(header)
    assert parsed.options == http.parse_options_header(header)[1]


def test_public_aliases_are_available() -> None:
    assert http.parse_content_disposition_header is http.parse_content_disposition
    assert http.rewrite_content_disposition is http.update_content_disposition
    assert http.edit_content_disposition is http.update_content_disposition


def test_unsupported_charset_diagnostic_survives_other_update() -> None:
    header = "attachment; filename*=BAD''%62; name=archive"
    parsed = http.parse_content_disposition(header)

    assert parsed["filename"] == "%62"
    assert parsed.get("name") == "archive"
    assert any(
        diagnostic.code == "unsupported_charset" for diagnostic in parsed.diagnostics
    )

    parsed.set_parameter("name", "archive-2")

    assert "filename*=BAD''%62" in parsed.dump()
    assert "name=archive-2" in parsed.dump()
    assert any(
        diagnostic.code == "unsupported_charset" for diagnostic in parsed.diagnostics
    )
