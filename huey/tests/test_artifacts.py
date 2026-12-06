import tempfile
import unittest

from huey import ArtifactChain
from huey import ArtifactPipeline
from huey import ArtifactRef
from huey import ArtifactStore
from huey import FileHuey
from huey import MemoryHuey
from huey import RetentionPolicy
from huey.artifacts import ArtifactNotFound
from huey.artifacts import ArtifactVersionExists
from huey.tests.base import BaseTestCase


class ArtifactStoreTests(unittest.TestCase):
    def setUp(self):
        super(ArtifactStoreTests, self).setUp()
        self.huey = MemoryHuey(utc=False)
        self.store = self.huey.artifacts

    def test_publish_versions_history_and_refs(self):
        first = self.store.publish(
            'frame', {'width': 1}, namespace='vision')
        second = self.store.publish(
            'frame', {'width': 2}, namespace='vision',
            sources=[ArtifactRef('frame', version=1, namespace='vision')])

        self.assertEqual(first.version, 1)
        self.assertEqual(second.version, 2)
        self.assertEqual(
            [record.version for record in self.store.history(
                'frame', namespace='vision')],
            [1, 2])
        self.assertEqual(
            self.store.get('frame', version=1, namespace='vision'),
            {'width': 1})
        self.assertEqual(
            self.store.resolve_ref(ArtifactRef('frame', namespace='vision')).version,
            2)
        self.assertEqual(second.sources[0].digest, first.digest)

    def test_explicit_version_conflict_and_replace(self):
        self.store.publish('value', 'one', version=1)
        with self.assertRaises(ArtifactVersionExists):
            self.store.publish('value', 'two', version=1)

        record = self.store.publish(
            'value', 'replaced', version=1, replace_existing=True)
        self.assertEqual(record.value, 'replaced')
        self.assertEqual(self.store.list_versions('value'), [1])

    def test_retention_keeps_newest_and_pinned_versions(self):
        for number in range(1, 6):
            self.store.publish('rolling', number, namespace='retention')

        deleted = self.store.apply_retention(
            'rolling', RetentionPolicy(keep_versions=2), namespace='retention')

        self.assertEqual(
            self.store.list_versions('rolling', namespace='retention'), [4, 5])
        self.assertEqual([ref.version for ref in deleted], [1, 2, 3])

        self.store.publish('pinned', 'v1', namespace='pinned', pinned=True)
        for number in range(2, 5):
            self.store.publish('pinned', 'v%s' % number, namespace='pinned')
        self.store.apply_retention(
            'pinned', RetentionPolicy(keep_versions=2), namespace='pinned')
        self.assertEqual(
            self.store.list_versions('pinned', namespace='pinned'), [1, 3, 4])

    def test_retention_max_age_uses_injected_clock(self):
        current_time = [1000.0]
        store = ArtifactStore(self.huey, clock=lambda: current_time[0])
        store.publish('age', 'old', namespace='age')
        current_time[0] = 2000.0
        store.publish('age', 'new', namespace='age')

        deleted = store.apply_retention(
            'age', RetentionPolicy(max_age=10), namespace='age', now=2000.0)

        self.assertEqual([ref.version for ref in deleted], [1])
        self.assertEqual(store.list_versions('age', namespace='age'), [2])

    def test_missing_source_is_rejected(self):
        with self.assertRaises(ArtifactNotFound):
            self.store.publish(
                'output', 'value', sources=['missing-source'])


class MicroscopyArtifactChainTests(BaseTestCase):
    def get_huey(self):
        return MemoryHuey(immediate=True, utc=False)

    def build_microscopy_chain(self, namespace='imaging'):
        @self.huey.task(
            artifact='microscopy/tiles', artifact_namespace=namespace)
        def decode(image_id):
            return ['tile:%s' % image_id]

        @self.huey.task(
            artifact='microscopy/segments', artifact_namespace=namespace,
            consumes=['microscopy/tiles'])
        def segment(tiles):
            return ['segment:%s' % tile for tile in tiles]

        @self.huey.task(
            artifact='microscopy/composite', artifact_namespace=namespace,
            consumes=['microscopy/segments'])
        def synthesize(segments):
            return 'composite:%s' % ','.join(segments)

        return decode, segment, synthesize

    def test_replace_middle_artifact_and_rerun_terminal_keeps_lineage(self):
        namespace = 'imaging'
        decode, segment, synthesize = self.build_microscopy_chain(namespace)

        pipeline = decode.s('IMG-001').then(segment).then(synthesize)
        results = self.huey.enqueue(pipeline)
        expected = [
            ['tile:IMG-001'],
            ['segment:tile:IMG-001'],
            'composite:segment:tile:IMG-001',
        ]
        self.assertEqual(results.get(preserve=True), expected)

        terminal_result = list(results)[-1]
        first_history = self.huey.artifact_history(
            'microscopy/composite', namespace=namespace)
        self.assertEqual(len(first_history), 1)
        first_record = first_history[0]
        self.assertEqual(first_record.version, 1)
        self.assertEqual(first_record.value, expected[-1])
        self.assertEqual(first_record.sources[0].name,
                         'microscopy/segments')
        self.assertEqual(first_record.sources[0].version, 1)
        self.assertEqual(terminal_result.artifact.version, 1)

        old_segments = self.huey.get_artifact(
            'microscopy/segments', version=1, namespace=namespace)
        self.assertEqual(old_segments, ['segment:tile:IMG-001'])

        corrected_segments = ['corrected-segment:IMG-001']
        replacement = self.huey.replace_artifact(
            'microscopy/segments', corrected_segments,
            namespace=namespace, reason='bad segment replaced after QC')
        self.assertEqual(replacement.version, 2)
        self.assertEqual(
            self.huey.get_artifact(
                'microscopy/segments', version=1, namespace=namespace),
            old_segments)

        pinned_source = ArtifactRef(
            'microscopy/segments', version=2, namespace=namespace)
        rerun_task = synthesize.s(
            corrected_segments,
            artifact_context={
                'consumes': [pinned_source],
                'run_id': 'rerun-corrected-middle',
            })
        rerun_result = self.huey.enqueue(rerun_task)
        new_terminal_value = 'composite:corrected-segment:IMG-001'
        self.assertEqual(rerun_result.get(preserve=True), new_terminal_value)

        history = self.huey.artifact_history(
            'microscopy/composite', namespace=namespace)
        self.assertEqual([record.version for record in history], [1, 2])
        first, second = history

        self.assertEqual(first.value, expected[-1])
        self.assertEqual(second.value, new_terminal_value)
        self.assertEqual(first.sources[0].version, 1)
        self.assertEqual(second.sources[0].version, 2)
        self.assertEqual(second.run_id, 'rerun-corrected-middle')
        self.assertNotEqual(first.task_id, second.task_id)

        self.assertEqual(
            self.huey.get_artifact(first.sources[0]), old_segments)
        self.assertEqual(
            self.huey.get_artifact(second.sources[0]), corrected_segments)
        old_segment_record = self.huey.get_artifact_record(
            'microscopy/segments', version=1, namespace=namespace)
        new_segment_record = self.huey.get_artifact_record(
            'microscopy/segments', version=2, namespace=namespace)
        self.assertEqual(first.sources[0].digest, old_segment_record.digest)
        self.assertEqual(second.sources[0].digest, new_segment_record.digest)

        # The original Huey chain/result query remains available and unchanged.
        self.assertEqual(
            terminal_result.get(preserve=True), expected[-1])
        self.assertEqual(
            self.huey.result(terminal_result.id, preserve=True), expected[-1])
        self.assertIn(terminal_result.id, self.huey.all_results())
        self.assertEqual(
            [result.get(preserve=True) for result in results], expected)

    def test_chain_link_records_predecessor_artifact_without_explicit_consumes(self):
        namespace = 'lineage'

        @self.huey.task(artifact='input', artifact_namespace=namespace)
        def load(value):
            return [value]

        @self.huey.task(artifact='output', artifact_namespace=namespace)
        def transform(items):
            return items + ['done']

        results = self.huey.enqueue(load.s('x').then(transform))
        self.assertEqual(results.get(preserve=True), [['x'], ['x', 'done']])

        load_result, transform_result = list(results)
        record = transform_result.artifact
        self.assertEqual(record.version, 1)
        self.assertEqual(len(record.sources), 1)
        self.assertEqual(record.sources[0].name, 'input')
        self.assertEqual(record.sources[0].version, 1)
        self.assertEqual(record.sources[0].task_id, load_result.id)
        self.assertEqual(record.chain_id, load_result.id)

    def test_artifact_chain_helper_pins_replacement_version(self):
        @self.huey.task()
        def decode(image_id):
            return ['frame:%s' % image_id]

        @self.huey.task()
        def segment(frames):
            return ['segments:' + frames[0]]

        @self.huey.task()
        def synthesize(segments):
            return 'picture:' + segments[0]

        self.assertIs(ArtifactPipeline, ArtifactChain)
        chain = ArtifactChain(self.huey, namespace='helper')
        chain.add_stage('decode', decode, artifact='frame')
        chain.add_stage('segment', segment, artifact='segments',
                        consumes=['frame'])
        chain.add_stage('synthesize', synthesize, artifact='picture',
                        consumes=['segments'])

        first_result = chain.run('IMG-7', run_id='run-1')
        self.assertEqual(
            first_result(),
            [['frame:IMG-7'], ['segments:frame:IMG-7'],
             'picture:segments:frame:IMG-7'])

        replacement = chain.replace('segment', ['corrected-segments'])
        self.assertEqual(replacement.version, 2)

        rerun = chain.rerun(
            'synthesize', source_versions={'segment': 2}, run_id='run-2')
        self.assertEqual(rerun.get(), 'picture:corrected-segments')

        history = chain.history('synthesize')
        self.assertEqual(
            [record.run_id for record in history], ['run-1', 'run-2'])
        self.assertEqual(
            [record.sources[0].version for record in history], [1, 2])
        self.assertEqual(history[1].value, 'picture:corrected-segments')

    def test_declared_retention_runs_after_each_artifact_publish(self):
        @self.huey.task(
            artifact='rolling', artifact_namespace='retention',
            retention=RetentionPolicy(keep_versions=2))
        def produce(number):
            return number

        for number in range(1, 5):
            result = produce(number)
            self.assertEqual(result.get(), number)

        self.assertEqual(
            self.huey.artifacts.list_versions(
                'rolling', namespace='retention'),
            [3, 4])
        records = self.huey.artifact_history(
            'rolling', namespace='retention')
        self.assertEqual([record.value for record in records], [3, 4])

    def test_artifacts_work_with_task_results_disabled(self):
        huey = MemoryHuey(immediate=True, results=False, utc=False)

        @huey.task(artifact='independent')
        def make_artifact():
            return 'artifact-value'

        self.assertIsNone(make_artifact())
        self.assertEqual(huey.get_artifact('independent'), 'artifact-value')


class ArtifactQueueSerializationTests(BaseTestCase):
    def test_serialized_chain_and_pinned_rerun(self):
        namespace = 'queue'

        @self.huey.task(artifact='tiles', artifact_namespace=namespace)
        def decode(image_id):
            return ['tile:%s' % image_id]

        @self.huey.task(
            artifact='segments', artifact_namespace=namespace,
            consumes=['tiles'])
        def segment(tiles):
            return ['segment:%s' % tiles[0]]

        @self.huey.task(
            artifact='composite', artifact_namespace=namespace,
            consumes=['segments'])
        def synthesize(segments):
            return 'final:%s' % segments[0]

        results = self.huey.enqueue(decode.s('Q').then(segment).then(synthesize))
        for _ in range(3):
            self.execute_next()

        expected = [['tile:Q'], ['segment:tile:Q'], 'final:segment:tile:Q']
        self.assertEqual(results.get(preserve=True), expected)

        self.huey.replace_artifact(
            'segments', ['corrected:Q'], namespace=namespace)
        rerun_task = synthesize.s(
            ['corrected:Q'],
            artifact_context={
                'consumes': [ArtifactRef(
                    'segments', version=2, namespace=namespace)],
                'run_id': 'queue-rerun',
            })
        rerun_result = self.huey.enqueue(rerun_task)
        self.execute_next()
        self.assertEqual(rerun_result.get(preserve=True), 'final:corrected:Q')

        history = self.huey.artifact_history(
            'composite', namespace=namespace)
        self.assertEqual([record.version for record in history], [1, 2])
        self.assertEqual([record.sources[0].version for record in history],
                         [1, 2])
        self.assertEqual(history[1].run_id, 'queue-rerun')


class FileArtifactStorageTests(unittest.TestCase):
    def test_artifact_records_persist_through_file_storage(self):
        with tempfile.TemporaryDirectory() as directory:
            huey = FileHuey(
                'artifact-file-test', path=directory, immediate=True,
                immediate_use_memory=False, utc=False)

            @huey.task(artifact='file-artifact', artifact_namespace='disk')
            def make_payload(payload):
                return payload

            result = make_payload({'ok': True})
            self.assertEqual(result.get(), {'ok': True})
            record = huey.get_artifact_record(
                'file-artifact', namespace='disk')
            self.assertEqual(record.value, {'ok': True})

            reopened = FileHuey(
                'artifact-file-test', path=directory, immediate=True,
                immediate_use_memory=False, utc=False)
            self.assertEqual(
                reopened.get_artifact(
                    'file-artifact', version=1, namespace='disk'),
                {'ok': True})
