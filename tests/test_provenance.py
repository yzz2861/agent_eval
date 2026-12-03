import yaml


DUPLICATE_DEFAULTS = """\
defaults: &log
  level: verbose
region_a:
  <<: *log
region_b:
  <<: *log
  level: debug
"""


def test_safe_loader_reports_merge_chain_for_inherited_value():
    loader = yaml.SafeLoader(DUPLICATE_DEFAULTS)
    try:
        data = loader.get_single_data()
        assert data == {
            'defaults': {'level': 'verbose'},
            'region_a': {'level': 'verbose'},
            'region_b': {'level': 'debug'},
        }

        chain = loader.get_provenance('region_a.level')
        assert chain.value == 'verbose'
        assert chain.region == 'region_a'
        assert chain.affected_line == 3
        assert any(step.kind == 'merge' for step in chain)
        assert any(step.kind == 'alias' for step in chain)
        assert any(step.kind == 'anchor' and step.anchor == 'log'
                   for step in chain)
    finally:
        loader.dispose()


def test_override_points_at_the_affected_region():
    chain = yaml.get_provenance(DUPLICATE_DEFAULTS, 'region_b.level')
    assert chain.value == 'debug'
    assert chain.region == 'region_b'
    assert chain.affected_line == 5
    assert chain.final.lineno == 7

    overridden = chain.overridden
    assert overridden
    assert overridden[0].value == 'verbose'
    assert overridden[0].note.startswith('overridden by')


def test_alias_chain_contains_use_site_and_anchor_definition():
    source = """\
defaults: &log
  level: verbose
alias_map: *log
"""
    chain = yaml.get_provenance(source, 'alias_map.level')
    assert chain.value == 'verbose'
    kinds = [step.kind for step in chain]
    assert 'alias' in kinds
    assert 'anchor' in kinds
    alias = next(step for step in chain if step.kind == 'alias')
    anchor = next(step for step in chain if step.kind == 'anchor')
    assert alias.lineno == 3
    assert anchor.lineno == 1


def test_merge_sequence_first_source_wins_and_later_duplicate_is_marked():
    source = """\
a: &a {x: 1}
b: &b {x: 2, y: 3}
target:
  <<: [*a, *b]
"""
    data = yaml.safe_load(source)
    assert data['target'] == {'x': 1, 'y': 3}

    chain = yaml.get_provenance(data, 'target.x')
    assert chain.value == 1
    assert any(step.kind == 'overridden' and step.value == 2
               for step in chain)


def test_nested_merge_uses_effective_value_of_source():
    source = """\
a: &a {x: 1}
b: &b {<<: *a, x: 2}
c: {<<: *b}
"""
    data = yaml.safe_load(source)
    assert data['b']['x'] == 2
    assert data['c']['x'] == 2

    chain = yaml.get_provenance(data, 'c.x')
    assert chain.value == 2
    assert any(step.kind == 'overridden' and step.value == 1
               for step in chain)


def test_tuple_paths_and_sequence_indexes():
    source = """\
servers: &servers
  - host: a
    port: 1
region:
  <<: *servers
  all: *servers
"""
    data, loader = yaml.safe_load_with_provenance(source)
    try:
        chain = loader.get_provenance(('region', 'all', 0, 'port'))
        assert chain.value == 1
        assert chain.path_string == 'region.all[0].port'
        assert chain.region == 'region'
    finally:
        loader.dispose()


def test_provenance_does_not_change_plain_safe_load_result():
    assert yaml.safe_load(DUPLICATE_DEFAULTS)['region_b']['level'] == 'debug'
