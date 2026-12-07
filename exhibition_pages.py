"""Reference exhibition (展区) page application on top of SnapshotRouter.

The module defines the small domain model used by the read-heavy page
scenario -- exhibitions, zones, pages and page sections -- and
ExhibitionPageService which loads a page together with its associated
zone/exhibition values and sections inside a single pinned business read.

Every read goes through SnapshotRouter.run_business_read (or route), so the
join/relationship loads, the explicit atomic block and the prefetch call all
execute against the one file chosen by the version policy.  Writes go through
router.write on the primary and advance the shared version marker in the
same transaction.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

import peewee as pw
from peewee import CharField, ForeignKeyField, IntegerField, Model, TextField
from playhouse.shortcuts import prefetch

from playhouse.snapshot_router import (
    RouteDecision,
    SnapshotRouter,
    bump_version,
)

database_proxy = pw.DatabaseProxy()


class Exhibition(Model):
    code = CharField(unique=True, max_length=64)
    name = CharField(max_length=128)

    class Meta:
        database = database_proxy
        table_name = 'exhibition'


class Zone(Model):
    exhibition = ForeignKeyField(
        Exhibition, backref='zones', column_name='exhibition_id')
    name = CharField(max_length=128)
    sort_order = IntegerField(default=0)

    class Meta:
        database = database_proxy
        table_name = 'zone'


class Page(Model):
    zone = ForeignKeyField(
        Zone, backref='pages', column_name='zone_id', null=True)
    slug = CharField(unique=True, max_length=128)
    title = CharField(max_length=255)
    status = CharField(max_length=32, default='published')
    revision = IntegerField(default=1)

    class Meta:
        database = database_proxy
        table_name = 'page'


class PageSection(Model):
    page = ForeignKeyField(
        Page, backref='sections', column_name='page_id')
    kind = CharField(max_length=32, default='text')
    title = CharField(max_length=255, null=True)
    body = TextField(null=True)
    sort_order = IntegerField(default=0)

    class Meta:
        database = database_proxy
        table_name = 'page_section'


PAGE_MODELS = [Exhibition, Zone, Page, PageSection]


@dataclass
class SectionView:
    id: int
    kind: str
    title: Optional[str]
    body: Optional[str]
    sort_order: int

    @classmethod
    def from_model(cls, section: PageSection) -> 'SectionView':
        return cls(
            id=section.id,
            kind=section.kind,
            title=section.title,
            body=section.body,
            sort_order=section.sort_order)


@dataclass
class PageBundle:
    page_id: int
    slug: str
    title: str
    status: str
    revision: int
    exhibition_code: str
    exhibition_name: str
    zone_name: str
    sections: List[SectionView] = field(default_factory=list)
    section_count: int = 0
    lazy_section_bodies: List[Optional[str]] = field(default_factory=list)
    prefetched_titles: List[str] = field(default_factory=list)
    prefetched_section_counts: Dict[int, int] = field(default_factory=dict)
    route_name: Optional[str] = None
    route_reason: Optional[str] = None
    driver_path: Optional[str] = None
    business_id: Optional[str] = None

    def associated_values(self) -> Dict[str, Any]:
        """Flat snapshot of the page plus its cross-model associated values."""
        return {
            'page_id': self.page_id,
            'slug': self.slug,
            'title': self.title,
            'status': self.status,
            'revision': self.revision,
            'exhibition_code': self.exhibition_code,
            'exhibition_name': self.exhibition_name,
            'zone_name': self.zone_name,
            'sections': [
                {'id': s.id, 'kind': s.kind, 'title': s.title,
                 'body': s.body, 'sort_order': s.sort_order}
                for s in self.sections],
        }


class ExhibitionPageService:
    """Read/write service for exhibition pages with snapshot routing."""

    def __init__(self, router: SnapshotRouter):
        self.router = router
        database_proxy.initialize(router)

    @classmethod
    def create(cls,
               primary_path: str,
               replica_paths: Sequence[str] = (),
               **router_kwargs: Any) -> 'ExhibitionPageService':
        router = SnapshotRouter(primary_path, list(replica_paths),
                                **router_kwargs)
        return cls(router)

    def create_schema(self) -> None:
        self.router.create_tables(PAGE_MODELS)

    def seed_world(self,
                   *,
                   exhibition_code: str = 'expo-1',
                   exhibition_name: str = '未来科技展区',
                   zone_name: str = '主展区',
                   zone_sort_order: int = 1) -> tuple:
        with self.router.write(business_id='seed-world'):
            with self.router.atomic():
                exhibition = Exhibition.create(
                    code=exhibition_code, name=exhibition_name)
                zone = Zone.create(
                    exhibition=exhibition, name=zone_name,
                    sort_order=zone_sort_order)
        return exhibition, zone

    def publish_page(self,
                     *,
                     slug: str,
                     title: str,
                     sections: Sequence[Dict[str, Any]],
                     zone_name: str = '主展区',
                     exhibition_code: str = 'expo-1',
                     status: str = 'published',
                     revision: Optional[int] = None,
                     business_id: Optional[str] = None) -> tuple:
        """Create or replace a page and its sections on the primary.

        The page write, section replacement and version bump commit in one
        atomic transaction, so a reader carrying the returned version as
        min_version either sees the new data on a caught-up snapshot or is
        routed to the primary.
        """
        with self.router.write(business_id=business_id or ('write-' + slug)):
            with self.router.atomic():
                exhibition = Exhibition.get(Exhibition.code == exhibition_code)
                zone = Zone.get(Zone.exhibition == exhibition,
                                Zone.name == zone_name)
                page = Page.get_or_none(Page.slug == slug)
                if page is None:
                    page = Page.create(
                        zone=zone, slug=slug, title=title, status=status,
                        revision=revision or 1)
                else:
                    page.title = title
                    page.status = status
                    if revision is not None:
                        page.revision = revision
                    page.save()
                    PageSection.delete().where(
                        PageSection.page == page).execute()
                for index, section in enumerate(sections):
                    PageSection.create(
                        page=page,
                        kind=section.get('kind', 'text'),
                        title=section.get('title'),
                        body=section.get('body'),
                        sort_order=section.get('sort_order', index))
                version = bump_version(self.router)
        return page, version

    def get_page_bundle(self,
                         page_id: Optional[int] = None,
                         slug: Optional[str] = None,
                         *,
                         min_version: Optional[int] = None,
                         business_id: Optional[str] = None,
                         attempts: int = 1) -> PageBundle:
        if page_id is None and slug is None:
            raise ValueError('Either page_id or slug is required.')
        return self.router.run_business_read(
            lambda db, decision: self._load_page_bundle(
                page_id, slug, decision),
            min_version=min_version,
            business_id=business_id or ('page-' + str(slug or page_id)),
            attempts=attempts)

    def _load_page_bundle(self,
                          page_id: Optional[int],
                          slug: Optional[str],
                          decision: RouteDecision) -> PageBundle:
        # Cross-model join: page -> zone -> exhibition with associated
        # values projected as a dict on the pinned connection.
        join_query = (
            Page.select(
                Page.id, Page.slug, Page.title, Page.status, Page.revision,
                Zone.id.alias('zone_id'), Zone.name.alias('zone_name'),
                Exhibition.code.alias('exhibition_code'),
                Exhibition.name.alias('exhibition_name'))
            .join(Zone, on=(Page.zone == Zone.id))
            .join(Exhibition, on=(Zone.exhibition == Exhibition.id)))
        if page_id is not None:
            join_query = join_query.where(Page.id == page_id)
        else:
            join_query = join_query.where(Page.slug == slug)
        row = join_query.dicts().first()
        if row is None:
            raise Page.DoesNotExist('Page not found: id=%r slug=%r' % (
                page_id, slug))

        # Canonical relationship loading through foreign-key descriptors;
        # every descriptor resolves through the same pinned router.
        page = Page.get(Page.id == row['id'])
        zone = page.zone
        exhibition = zone.exhibition
        lazy_sections = list(
            page.sections.order_by(PageSection.sort_order, PageSection.id))

        # Explicit atomic block with a nested savepoint on the same route.
        with self.router.atomic():
            section_count = (
                PageSection.select()
                .where(PageSection.page == page)
                .count())
            with self.router.savepoint():
                first_section = (
                    PageSection.select()
                    .where(PageSection.page == page)
                    .order_by(PageSection.sort_order, PageSection.id)
                    .first())

        # Prefetch related sections for the published page list; its queries
        # run through the same router and therefore the same file.
        published = list(prefetch(
            Page.select().where(Page.status == 'published').order_by(Page.id),
            PageSection.select().order_by(
                PageSection.sort_order, PageSection.id)))
        prefetched_page = next((item for item in published
                                if item.id == page.id), page)
        prefetched_sections = list(prefetched_page.sections)
        prefetched_counts = {item.id: len(list(item.sections))
                            for item in published}

        bundle = PageBundle(
            page_id=row['id'],
            slug=row['slug'],
            title=row['title'],
            status=row['status'],
            revision=row['revision'],
            exhibition_code=row['exhibition_code'],
            exhibition_name=row['exhibition_name'],
            zone_name=row['zone_name'],
            sections=[SectionView.from_model(s) for s in lazy_sections],
            section_count=section_count,
            lazy_section_bodies=[s.body for s in lazy_sections],
            prefetched_titles=[item.title for item in published],
            prefetched_section_counts=prefetched_counts,
            route_name=decision.selected_name,
            route_reason=decision.reason,
            driver_path=decision.driver_path,
            business_id=decision.business_id)
        bundle.first_section_id = (
            first_section.id if first_section is not None else None)
        bundle.prefetched_section_bodies = [
            s.body for s in prefetched_sections]
        return bundle


def build_service(primary_path: str,
                  replica_paths: Sequence[str] = (),
                  **router_kwargs: Any) -> ExhibitionPageService:
    """Convenience factory matching the common build_* naming."""
    return ExhibitionPageService.create(
        primary_path, replica_paths, **router_kwargs)
