from huey.exceptions import HueyException
from huey.registry import Message
from huey.tests.base import BaseTestCase


class TestRegistry(BaseTestCase):
    def setUp(self):
        super(TestRegistry, self).setUp()
        self.registry = self.huey._registry

    def test_register_unique(self):
        def task_a(): pass
        def task_b(): pass

        ta = self.huey.task()(task_a)
        self.assertRaises(ValueError, self.huey.task(), task_a)
        self.assertRaises(ValueError, self.huey.task(name='task_a'), task_b)

        # We can register task_b and re-register task_a providing a new name.
        tb = self.huey.task()(task_b)
        ta2 = self.huey.task(name='task_a2')(task_a)

        t1 = ta.s()
        t2 = ta2.s()
        self.assertTrue(t1.name != t2.name)

    def test_register_unregister(self):
        @self.huey.task()
        def task_a():
            pass

        self.assertTrue(task_a.unregister())
        self.assertFalse(task_a.unregister())

    def test_message_wrapping(self):
        @self.huey.task(retries=1)
        def task_a(p1, p2, p3=3, p4=None):
            pass

        task = task_a.s('v1', 'v2', p4='v4')
        message = self.registry.create_message(task)
        self.assertEqual(message.id, task.id)
        self.assertEqual(message.retries, 1)
        self.assertEqual(message.retry_delay, 0)
        self.assertEqual(message.args, ('v1', 'v2'))
        self.assertEqual(message.kwargs, {'p4': 'v4'})
        self.assertTrue(message.on_complete is None)
        self.assertTrue(message.on_error is None)
        self.assertTrue(message.expires is None)
        self.assertTrue(message.expires_resolved is None)

        task2 = self.registry.create_task(message)
        self.assertEqual(task2.id, task.id)
        self.assertEqual(task2.retries, 1)
        self.assertEqual(task2.retry_delay, 0)
        self.assertEqual(task2.args, ('v1', 'v2'))
        self.assertEqual(task2.kwargs, {'p4': 'v4'})
        self.assertTrue(task2.on_complete is None)
        self.assertTrue(task2.on_error is None)
        self.assertTrue(task2.expires is None)
        self.assertTrue(task2.expires_resolved is None)

    def test_user_task_kwarg_preserved(self):
        @self.huey.task()
        def task_t(**kwargs):
            return kwargs

        task = task_t.s(task='user-value')
        message = self.registry.create_message(task)
        self.assertEqual(message.kwargs, {'task': 'user-value'})

        task2 = self.registry.create_task(message)
        self.assertEqual(task2.kwargs, {'task': 'user-value'})
        self.assertEqual(task2.execute(), {'task': 'user-value'})

    def test_context_task_reserialization(self):
        @self.huey.task(context=True)
        def task_c(n, task=None):
            return (n, task.id)

        t = task_c.s(3)
        self.assertEqual(t.execute(), (3, t.id))

        # Executing a context task does not pollute its kwargs, so it can be
        # re-serialized (e.g. for retry) without leaking the task instance.
        self.assertEqual(t.kwargs, {})
        message = self.registry.create_message(t)
        self.assertEqual(message.kwargs, {})

    def test_missing_task(self):
        @self.huey.task()
        def task_a():
            pass

        # Serialize the task invocation.
        task = task_a.s()
        message = self.registry.create_message(task)

        # Unregister the task, which will raise an error when we try to
        # deserialize the message back into a task instance.
        self.assertTrue(task_a.unregister())
        self.assertRaises(HueyException, self.registry.create_task, message)

        # Similarly, we can no longer serialize the task to a message.
        self.assertRaises(HueyException, self.registry.create_message, task)

    def test_periodic_tasks(self):
        def task_fn(): pass
        self.huey.task(name='a')(task_fn)
        p1 = self.huey.periodic_task(lambda _: False, name='p1')(task_fn)
        p2 = self.huey.periodic_task(lambda _: False, name='p2')(task_fn)
        self.huey.task(name='b')(task_fn)

        periodic = sorted(t.name for t in self.registry.periodic_tasks)
        self.assertEqual(periodic, ['p1', 'p2'])

        self.assertTrue(p1.unregister())
        periodic = sorted(t.name for t in self.registry.periodic_tasks)
        self.assertEqual(periodic, ['p2'])

    def test_periodic_task_configs(self):
        def task_fn(): pass

        # The same task can be registered with multiple configurations.
        p1 = self.huey.periodic_task(
            lambda _: False, name='p', config='group-a', args=(1,))(task_fn)
        p2 = self.huey.periodic_task(
            lambda _: False, name='p', config='group-b',
            kwargs={'k': 2})(task_fn)

        periodic = self.registry.periodic_tasks
        self.assertEqual([t.config for t in periodic], ['group-a', 'group-b'])
        self.assertEqual([t.args for t in periodic], [(1,), ()])
        self.assertEqual([t.kwargs for t in periodic], [{}, {'k': 2}])

        # Registering the same configuration twice is an error, as is a
        # duplicate registration without a configuration.
        self.assertRaises(ValueError, self.huey.periodic_task(
            lambda _: False, name='p', config='group-a'), task_fn)
        self.assertRaises(ValueError, self.huey.periodic_task(
            lambda _: False, name='p'), task_fn)
        self.assertRaises(ValueError, self.huey.task(name='p'), task_fn)

        # A single configuration can be unregistered, leaving the task and
        # the other configuration registered.
        self.assertTrue(p1.unregister(config='group-a'))
        periodic = self.registry.periodic_tasks
        self.assertEqual([t.config for t in periodic], ['group-b'])
        self.assertFalse(p1.unregister(config='group-a'))

        # Unregistering the task removes any remaining configurations.
        self.assertTrue(p2.unregister())
        self.assertEqual(self.registry.periodic_tasks, [])

    def test_message_config(self):
        def task_fn(): pass
        self.huey.periodic_task(
            lambda _: False, name='p', config='group-a')(task_fn)

        task, = self.registry.periodic_tasks
        message = self.registry.create_message(task)
        self.assertEqual(message.config, 'group-a')

        task2 = self.registry.create_task(message)
        self.assertEqual(task2.config, 'group-a')
        self.assertEqual(task2.id, task.id)

        # Messages enqueued before the config field existed are still
        # handled, defaulting to no configuration.
        old_message = Message(*message[:-1])
        self.assertTrue(old_message.config is None)
        task3 = self.registry.create_task(old_message)
        self.assertTrue(task3.config is None)
