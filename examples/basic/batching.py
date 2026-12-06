"""Show how ``{% batch %}`` merges repeated note lookups into one request."""

import asyncio

from jinja2 import BatchExtension
from jinja2 import Environment


class FakeNoteBackend:
    def __init__(self):
        self.request_count = 0
        self.batches = []

    def fetch(self, keys):
        keys = list(keys)
        self.request_count += 1
        self.batches.append(keys)
        return {key: f"note-{key}" for key in keys}

    async def fetch_async(self, keys):
        await asyncio.sleep(0)
        return self.fetch(keys)


clauses = [
    {"id": 1, "note_id": "a"},
    {"id": 2, "note_id": "a"},
    {"id": 3, "note_id": "b"},
    {"id": 4, "note_id": "c"},
]

template = (
    "{% batch backend.fetch as note %}"
    "{% for clause in clauses %}"
    "{{ clause.id }} -> {{ note(clause.note_id) }}\n"
    "{% endfor %}"
    "{% endbatch %}"
)

backend = FakeNoteBackend()
env = Environment(extensions=[BatchExtension])
print(env.from_string(template).render(backend=backend, clauses=clauses))
print("sync batches:", backend.batches)
print("sync request count:", backend.request_count)

async_backend = FakeNoteBackend()
async_env = Environment(extensions=[BatchExtension], enable_async=True)


async def main():
    result = await async_env.from_string(template).render_async(
        backend=async_backend, clauses=clauses
    )
    print(result)
    print("async batches:", async_backend.batches)
    print("async request count:", async_backend.request_count)


asyncio.run(main())
