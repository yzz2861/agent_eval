# Copyright Amethyst Reese
# Licensed under the MIT license

"""Reference publishing workflow on top of the transaction executor."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, Optional

from .transactions import Clock, SavepointContext, SystemClock, TransactionExecutor

ContentProvider = Callable[[str], Awaitable[Dict[str, Any]]]

PUBLICATION_SCHEMA = """
CREATE TABLE IF NOT EXISTS publications (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft',
    revision INTEGER NOT NULL DEFAULT 1,
    generated_at REAL NOT NULL
)
"""

UPSERT_PUBLICATION = """
INSERT INTO publications (
    id, title, body, status, revision, generated_at
) VALUES (?, ?, ?, 'published', 1, ?)
ON CONFLICT(id) DO UPDATE SET
    title = excluded.title,
    body = excluded.body,
    status = 'published',
    revision = publications.revision + 1,
    generated_at = excluded.generated_at
"""


@dataclass(frozen=True)
class GeneratedPublication:
    publish_id: str
    title: str
    body: str
    generated_at: float


class PublishService:
    """Generate expensive content once and make database replay idempotent."""

    def __init__(
        self,
        executor: TransactionExecutor,
        content_provider: ContentProvider,
        clock: Optional[Clock] = None,
    ) -> None:
        self.executor = executor
        self.content_provider = content_provider
        self.clock: Clock = clock or SystemClock()
        self.generation_calls = 0
        self._cache: Dict[str, GeneratedPublication] = {}

    async def generate(self, publish_id: str) -> GeneratedPublication:
        cached = self._cache.get(publish_id)
        if cached is not None:
            return cached

        self.generation_calls += 1
        content = await self.content_provider(publish_id)
        generated_at = content.get("generated_at")
        publication = GeneratedPublication(
            publish_id=publish_id,
            title=str(content["title"]),
            body=str(content["body"]),
            generated_at=float(
                generated_at if generated_at is not None else self.clock.now()
            ),
        )
        self._cache[publish_id] = publication
        return publication

    async def prepare(
        self,
        publish_id: str,
        context: SavepointContext,
    ) -> GeneratedPublication:
        """Re-preparable database action.

        The content provider is cached by publish ID, so replaying this action
        after a savepoint rollback or connection reopen does not call the
        expensive content generator again.
        """
        publication = await self.generate(publish_id)
        await context.execute(
            UPSERT_PUBLICATION,
            (
                publication.publish_id,
                publication.title,
                publication.body,
                publication.generated_at,
            ),
        )
        return publication

    async def publish(self, publish_id: str) -> GeneratedPublication:
        return await self.executor.run(
            lambda context: self.prepare(publish_id, context)
        )
