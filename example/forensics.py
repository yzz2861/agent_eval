import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from pywasm import forensics


wasm = forensics.build_probe_wasm()

for scenario in ('shared', 'isolated', 'duplicate_binding'):
    result = forensics.run_pair(wasm, scenario, marker_addr=0x180, marker_value=0x5A5A1234)
    record = result.as_dict()
    print(json.dumps({
        'scenario': scenario,
        'relation': record['relation'],
        'a_import': record['a']['actual_import'],
        'b_import': record['b']['actual_import'],
        'marker_in_b': record['marker']['found_in_b'],
        'b_pages': [record['growth']['b_pages_before'], record['growth']['b_pages_after']],
        'grow_interval': record['growth']['extra_region'],
        'events': [
            [e['current_instance'], e['operation'], e['interval']]
            for e in record['events']
        ],
    }, indent=2))

print(json.dumps(forensics.diagnose_import_names('host', 'buf', 'host', 'buf').as_dict(), indent=2))
print(json.dumps(forensics.run_matrix(wasm, count=256, seed=0)['summary'], indent=2))
