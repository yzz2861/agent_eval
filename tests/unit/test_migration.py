from cpe.migration import CPEMigrationReview, Mapping, review_mappings


OLD_WIDGET_10 = "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"
NEW_WIDGET_10_FS = "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"
NEW_WIDGET_ANY = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"
OLD_GADGET_10 = "cpe:2.3:a:acme:gadget:1.0:*:*:*:*:*:*:*"
NEW_WIDGET_PATTERN = "cpe:2.3:a:acme:widget:1.*:*:*:*:*:*:*:*"
OLD_LEGACY = "cpe:/a:acme:legacy:2.0"
OLD_CPE11 = "cpe:///acme:widget:1.0"
OLD_COMPOUND_CPE11 = "cpe://sun:sunos:5.9/bea:weblogic:8.1;mysql:server:5.0"


def test_review_classifies_lossless_scope_expanded_and_manual():
    review = review_mappings([
        {
            "old_cpe": OLD_CPE11,
            "new_cpe": NEW_WIDGET_10_FS,
            "sources": ["notice-1"],
            "original_constraints": ["version=1.0"],
        },
        {
            "old_cpe": OLD_WIDGET_10,
            "new_cpe": NEW_WIDGET_ANY,
            "sources": ["notice-2"],
            "original_constraints": ["version=1.0"],
        },
        {
            "old_cpe": OLD_GADGET_10,
            "new_cpe": NEW_WIDGET_ANY,
            "sources": ["notice-3"],
            "original_constraints": ["product=gadget", "version=1.0"],
        },
        {
            "old_cpe": OLD_WIDGET_10,
            "new_cpe": NEW_WIDGET_PATTERN,
            "sources": ["notice-4"],
            "original_constraints": ["version=1.0"],
        },
    ])

    categories = review.as_dict()["categories"]
    assert list(categories) == list(CPEMigrationReview.CATEGORIES)

    lossless = categories[CPEMigrationReview.LOSSLESS][0]
    assert lossless["old_version"] == "1.1"
    assert lossless["new_versions"] == ["2.3"]
    assert lossless["records"][0]["new_version"] == "2.3"
    assert lossless["records"][0]["old_format"] == "legacy"
    assert lossless["records"][0]["set_relation"] == "equal"
    assert lossless["records"][0]["retain_old_name"] is False

    expanded = categories[CPEMigrationReview.SCOPE_EXPANDED][0]
    assert expanded["original_constraints"] == ["version=1.0"]
    expanded_record = expanded["records"][0]
    assert expanded_record["changed_attributes"] == ["version"]
    assert expanded_record["set_relation"] == "proper_subset"
    assert expanded_record["retain_old_name"] is True

    expanded_records = [
        record
        for group in categories[CPEMigrationReview.SCOPE_EXPANDED]
        for record in group["records"]
    ]
    assert [record["set_relation"] for record in expanded_records] == [
        "proper_subset", "proper_subset"]
    assert all(record["retain_old_name"] for record in expanded_records)

    manual_records = [
        record
        for group in categories[CPEMigrationReview.MANUAL_REVIEW]
        for record in group["records"]
    ]
    assert [record["set_relation"] for record in manual_records] == [
        "disjoint"]
    assert all(record["retain_old_name"] for record in manual_records)

    summary = review.summary
    assert summary[CPEMigrationReview.LOSSLESS] == 1
    assert summary[CPEMigrationReview.SCOPE_EXPANDED] == 2
    assert summary[CPEMigrationReview.MANUAL_REVIEW] == 1
    assert summary["retained_old_name_example"]["old_cpe"] == OLD_WIDGET_10
    assert summary["retained_old_name_example"]["reasons"] == [
        "scope_expanded:proper_subset"]


def test_groups_are_split_by_version_and_original_constraints():
    review = review_mappings([
        {
            "old_cpe": OLD_WIDGET_10,
            "new_cpe": NEW_WIDGET_ANY,
            "sources": ["notice-1"],
            "original_constraints": ["version=1.0"],
        },
        {
            "old_cpe": OLD_LEGACY,
            "new_cpe": "cpe:2.3:a:acme:legacy:*:*:*:*:*:*:*:*",
            "sources": ["notice-2"],
            "original_constraints": ["version=2.0"],
        },
    ])

    groups = review.groups[CPEMigrationReview.SCOPE_EXPANDED]
    assert list(groups) == [
        ("2.3", ("version=1.0",)),
        ("2.3", ("version=2.0",)),
    ]
    assert groups[("2.3", ("version=2.0",))]["records"][0][
        "old_cpe"] == OLD_LEGACY


def test_backreferences_and_merged_mappings_keep_all_sources():
    review = review_mappings([
        Mapping(OLD_WIDGET_10, NEW_WIDGET_ANY, ["notice-1", "notice-2"],
                ["version=1.0"]),
        {
            "old_cpe": OLD_GADGET_10,
            "new_cpe": NEW_WIDGET_ANY,
            "sources": ["notice-2", "notice-3"],
            "original_constraints": ["product=gadget", "version=1.0"],
        },
    ])

    merged = review.merged_mappings[NEW_WIDGET_ANY]
    assert merged["old_cpes"] == [OLD_WIDGET_10, OLD_GADGET_10]
    assert merged["sources"] == [
        "notice-1", "notice-2", "notice-3"]
    assert merged["records"] == ["migration-0001", "migration-0002"]

    assert review.backreferences["notice-1"] == ["migration-0001"]
    assert review.backreferences["notice-2"] == [
        "migration-0001", "migration-0002"]
    assert review.backreferences["notice-3"] == ["migration-0002"]


def test_backreferences_do_not_duplicate_one_record_id_per_source():
    review = review_mappings([
        Mapping(OLD_WIDGET_10, NEW_WIDGET_ANY,
                ["notice-1", "notice-1", "notice-2"], ["version=1.0"])
    ])

    assert review.backreferences == {
        "notice-1": ["migration-0001"],
        "notice-2": ["migration-0001"],
    }


def test_tuple_mapping_keeps_provenance_and_original_mapping():
    review = review_mappings([
        (OLD_WIDGET_10, NEW_WIDGET_ANY, ["notice-1"], ["version=1.0"])
    ])

    record = review.records[0]
    assert record["sources"] == ["notice-1"]
    assert record["original_constraints"] == ["version=1.0"]
    assert record["original_mapping"] == {
        "old_cpe": OLD_WIDGET_10,
        "new_cpe": NEW_WIDGET_ANY,
        "sources": ["notice-1"],
        "original_constraints": ["version=1.0"],
    }


def test_constraints_are_inferred_when_caller_omits_them():
    review = review_mappings([
        {
            "old_cpe": OLD_WIDGET_10,
            "new_cpe": NEW_WIDGET_ANY,
            "source": "notice-1",
        }
    ])

    record = review.records[0]
    assert "part=a" in record["original_constraints"]
    assert "vendor=acme" in record["original_constraints"]
    assert "product=widget" in record["original_constraints"]
    assert "version=1\\.0" in record["original_constraints"]
    assert record["sources"] == ["notice-1"]
    assert review.backreferences["notice-1"] == ["migration-0001"]


def test_compound_legacy_name_that_cannot_become_one_wfn_keeps_old_name():
    review = review_mappings([
        {
            "old_cpe": OLD_COMPOUND_CPE11,
            "new_cpe": NEW_WIDGET_ANY,
            "sources": ["notice-1"],
            "original_constraints": ["compound_legacy_name"],
        }
    ])

    record = review.records[0]
    assert record["category"] == CPEMigrationReview.MANUAL_REVIEW
    assert record["set_relation"] == "wfn_conversion_failed"
    assert record["retain_old_name"] is True
    assert record["old_wfn"] is None
    assert review.retained_old_names[OLD_COMPOUND_CPE11]["sources"] == [
        "notice-1"]


def test_narrower_replacement_requires_manual_review():
    review = review_mappings([
        {
            "old_cpe": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
            "new_cpe": OLD_WIDGET_10,
            "sources": ["notice-1"],
            "original_constraints": ["product=widget"],
        }
    ])

    record = review.records[0]
    assert record["category"] == CPEMigrationReview.MANUAL_REVIEW
    assert record["set_relation"] == "replacement_narrower"
    assert record["retain_old_name"] is True
