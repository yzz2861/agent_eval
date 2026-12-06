from collections import namedtuple

from huey.exceptions import HueyException
from huey.utils import ChordConfig


Message = namedtuple('Message', ('id', 'name', 'eta', 'retries', 'retry_delay',
                                 'priority', 'args', 'kwargs', 'on_complete',
                                 'on_error', 'expires', 'expires_resolved',
                                 'timeout', 'chord_config', 'retry_backoff',
                                 'config'))

# Automatically set missing parameters to None. This is kind-of a hack, but it
# allows us to add new parameters while continuing to be able to handle
# messages enqueued with a smaller-set of arguments.
Message.__new__.__defaults__ = (None,) * len(Message._fields)


# A single periodic registration of a task. A task may be registered multiple
# times with different configurations (e.g. the same schedule but different
# parameters). The "config" identifier gives each registration a stable
# identity that is independent of the schedule declaration, so revocation
# records remain valid when the schedule changes.
PeriodicTaskConfig = namedtuple('PeriodicTaskConfig',
                                ('task_class', 'config', 'args', 'kwargs'))


class Registry(object):
    def __init__(self):
        self._registry = {}
        self._periodic_tasks = []

    def task_to_string(self, task_class):
        return '%s.%s' % (task_class.__module__, task_class.__name__)

    def register(self, task_class, config=None, args=None, kwargs=None):
        task_str = self.task_to_string(task_class)
        if task_str in self._registry:
            # A periodic task may be registered multiple times, provided each
            # registration has a distinct configuration identifier. Other
            # duplicate registrations are an error, as before.
            if config is None or not hasattr(task_class, 'validate_datetime'):
                raise ValueError(
                    'Attempting to register a task with the same identifier '
                    'as existing task. Specify a different name= to register '
                    'this task. "%s"' % task_str)
            for entry in self._periodic_tasks:
                if (self.task_to_string(entry.task_class) == task_str and
                        entry.config == config):
                    raise ValueError(
                        'Attempting to register a periodic task with a '
                        'duplicate configuration "%s" for task "%s".'
                        % (config, task_str))
        else:
            self._registry[task_str] = task_class

        if hasattr(task_class, 'validate_datetime'):
            self._periodic_tasks.append(
                PeriodicTaskConfig(task_class, config, args, kwargs))
        return True

    def unregister(self, task_class, config=None):
        task_str = self.task_to_string(task_class)
        if config is not None:
            # Remove a single periodic configuration, leaving the task itself
            # and any other configurations registered.
            for entry in self._periodic_tasks:
                if (self.task_to_string(entry.task_class) == task_str and
                        entry.config == config):
                    self._periodic_tasks.remove(entry)
                    return True
            return False

        if task_str not in self._registry:
            return False

        del self._registry[task_str]
        if hasattr(task_class, 'validate_datetime'):
            self._periodic_tasks = [
                entry for entry in self._periodic_tasks
                if self.task_to_string(entry.task_class) != task_str]
        return True

    def string_to_task(self, task_str):
        if task_str not in self._registry:
            raise HueyException('%s not found in TaskRegistry' % task_str)
        return self._registry[task_str]

    def create_message(self, task):
        task_str = self.task_to_string(type(task))
        if task_str not in self._registry:
            raise HueyException('%s not found in TaskRegistry' % task_str)

        # Remove an injected context-task instance before serializing.
        if task.kwargs and task.kwargs.get('task') is task:
            task.kwargs.pop('task')

        on_complete = None
        if task.on_complete is not None:
            on_complete = self.create_message(task.on_complete)

        on_error = None
        if task.on_error is not None:
            on_error = self.create_message(task.on_error)

        chord_config = None
        if task.chord_config is not None:
            chord_config = (
                task.chord_config.cid,
                task.chord_config.size,
                task.chord_config.idx,
                self.create_message(task.chord_config.callback))

        return Message(
            task.id,
            task_str,
            task.eta,
            task.retries,
            task.retry_delay,
            task.priority,
            task.args,
            task.kwargs,
            on_complete,
            on_error,
            task.expires,
            task.expires_resolved,
            task.timeout,
            chord_config,
            task.retry_backoff,
            task.config)

    def create_task(self, message):
        TaskClass = self.string_to_task(message.name)

        on_complete = None
        if message.on_complete is not None:
            on_complete = self.create_task(message.on_complete)

        on_error = None
        if message.on_error is not None:
            on_error = self.create_task(message.on_error)

        chord_config = None
        if message.chord_config is not None:
            cid, size, idx, cb_ser = message.chord_config
            callback = self.create_task(cb_ser)
            chord_config = ChordConfig(cid, size, idx, callback)

        # Only pass the configuration when one was declared, so custom task
        # classes that do not accept it keep working.
        kwargs = {}
        if message.config is not None:
            kwargs['config'] = message.config

        return TaskClass(
            message.args,
            message.kwargs,
            message.id,
            message.eta,
            message.retries,
            message.retry_delay,
            message.priority,
            message.expires,
            on_complete,
            on_error,
            message.expires_resolved,
            message.timeout,
            chord_config,
            message.retry_backoff,
            **kwargs)

    @property
    def periodic_tasks(self):
        tasks = []
        for entry in self._periodic_tasks:
            # Only pass the configuration when one was declared, so custom
            # task classes that do not accept it keep working.
            if entry.config is None:
                tasks.append(entry.task_class(entry.args, entry.kwargs))
            else:
                tasks.append(entry.task_class(entry.args, entry.kwargs,
                                              config=entry.config))
        return tasks
