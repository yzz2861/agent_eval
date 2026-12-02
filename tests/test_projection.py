import collections

import pytest

from marshmallow import Schema, fields


class Tracked:
    """Mixin where every public value is a counted property."""

    def __init__(self, **values):
        self.reads = collections.Counter()
        for key, value in values.items():
            setattr(self, f"_{key}", value)

    def _read(self, key):
        self.reads[key] += 1
        return getattr(self, f"_{key}")


class Worker(Tracked):
    def __init__(self, **kwargs):
        allowed = kwargs.pop("allowed", ())
        super().__init__(**kwargs)
        self.allowed = set(allowed)

    @property
    def name(self):
        return self._read("name")

    @property
    def phone(self):
        return self._read("phone")

    @property
    def salary(self):
        return self._read("salary")

    @property
    def medical_note(self):
        return self._read("medical_note")

    @property
    def site(self):
        return self._read("site")

    @property
    def lead(self):
        return self._read("lead")

    @property
    def salary_internal(self):
        return self._read("salary_internal")


class SiteData(Tracked):
    @property
    def site(self):
        return self._read("site")

    @property
    def medical_note(self):
        return self._read("medical_note")

    @property
    def rate(self):
        return self._read("rate")


class CrewData(Tracked):
    @property
    def name(self):
        return self._read("name")

    @property
    def phone(self):
        return self._read("phone")

    @property
    def salary(self):
        return self._read("salary")


class Site(Schema):
    site = fields.Str()
    medical_note = fields.Str()
    rate = fields.Int()


class Crew(Schema):
    name = fields.Str()
    phone = fields.Str()
    salary = fields.Int()


class WorkerSchema(Schema):
    name = fields.Str()
    phone = fields.Str()
    salary = fields.Int()
    medical_note = fields.Str()
    site = fields.Nested(Site)
    lead = fields.Pluck(Crew, "name")
    salary_band = fields.Method("get_salary_band", depends=("salary",))
    badge = fields.Method("get_badge", depends=("medical_note",))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.method_calls = collections.Counter()

    def get_salary_band(self, obj):
        self.method_calls["salary_band"] += 1
        return obj.salary + 1

    def get_badge(self, obj):
        self.method_calls["badge"] += 1
        return obj.medical_note


def _worker(allowed, name="A", **extra):
    site = SiteData(site="site", medical_note="restricted", rate=3)
    lead = CrewData(name="name", phone="666", salary=200)
    return Worker(
        name=name,
        phone="555",
        salary=100,
        medical_note="restricted",
        site=site,
        lead=lead,
        allowed=allowed,
        **extra,
    )


def test_per_record_projection_never_reads_hidden_properties():
    schema = WorkerSchema()
    first = _worker({"name", "phone"})
    second = _worker({"name", "salary", "salary_band"}, name="B")

    assert schema.dump(first, only=lambda obj: obj.allowed) == {
        "name": "A",
        "phone": "555",
    }
    assert schema.dump(second, only=lambda obj: obj.allowed) == {
        "name": "B",
        "salary": 100,
        "salary_band": 101,
    }

    assert first.reads["salary"] == 0
    assert first.reads["medical_note"] == 0
    assert first.site.reads == {}
    assert first.lead.reads == {}
    assert second.reads["medical_note"] == 0
    assert second.site.reads == {}
    assert second.lead.reads == {}
    assert schema.method_calls["badge"] == 0


def test_many_uses_a_different_projection_for_each_item():
    schema = WorkerSchema()
    first = _worker({"phone"}, name="A")
    second = _worker({"name", "site", "site.site"}, name="B")
    result = schema.dump([first, second], many=True, only=lambda obj: obj.allowed)

    assert result == [
        {"phone": "555"},
        {"name": "B", "site": {"site": "site"}},
    ]
    assert first.reads["name"] == 0
    assert second.site.reads["medical_note"] == 0
    assert second.site.reads["rate"] == 0


def test_nested_mapping_and_pluck_share_projection_semantics():
    schema = WorkerSchema()
    worker = _worker(set())

    result = schema.dump(
        worker,
        only={"name": True, "site": {"site": True}, "lead": {"name": True}},
    )

    assert result == {
        "name": "A",
        "site": {"site": "site"},
        "lead": "name",
    }
    assert worker.site.reads == {"site": 1}
    assert worker.lead.reads == {"name": 1}


def test_pluck_is_omitted_when_its_plucked_child_is_not_selected():
    schema = WorkerSchema()
    worker = _worker(set())

    assert schema.dump(worker, only={"lead.phone"}) == {}
    assert worker.lead.reads == {}


def test_method_dependency_that_is_trimmed_is_not_called_or_read():
    schema = WorkerSchema()
    worker = _worker(set())

    assert schema.dump(worker, only={"badge"}) == {}
    assert schema.method_calls["badge"] == 0
    assert worker.reads["medical_note"] == 0

    result = schema.dump(worker, only={"medical_note", "badge"})
    assert result == {"medical_note": "restricted", "badge": "restricted"}
    assert schema.method_calls["badge"] == 1


def test_excluding_a_method_dependency_suppresses_the_method():
    schema = WorkerSchema()
    worker = _worker(set())

    assert schema.dump(
        worker, only={"medical_note", "badge"}, exclude={"medical_note"}
    ) == {}
    assert schema.method_calls["badge"] == 0
    assert worker.reads["medical_note"] == 0


def test_exclude_applies_to_nested_fields_without_mutating_bound_schema():
    schema = WorkerSchema()
    worker = _worker(set())
    bound_fields = list(schema.dump_fields.items())

    assert schema.dump(worker, exclude={"site": {"medical_note", "rate"}}) == {
        "name": "A",
        "phone": "555",
        "salary": 100,
        "medical_note": "restricted",
        "site": {"site": "site"},
        "lead": "name",
        "salary_band": 101,
        "badge": "restricted",
    }

    assert list(schema.dump_fields.items()) == bound_fields
    assert schema.only is None


def test_projection_alias_and_unknown_field_validation():
    schema = WorkerSchema()
    worker = _worker(set())

    assert schema.dump(worker, projection={"name"}) == {"name": "A"}
    with pytest.raises(TypeError, match="only.*projection"):
        schema.dump(worker, only={"name"}, projection={"phone"})
    with pytest.raises(ValueError, match="Invalid fields"):
        schema.dump(worker, only={"missing"})
    with pytest.raises(ValueError, match="scalar field"):
        schema.dump(worker, only={"name": {"first"}})


def test_method_dependency_can_name_a_field_attribute():
    class SalarySchema(Schema):
        salary = fields.Int(attribute="salary_internal")
        band = fields.Method("get_band", depends=("salary_internal",))

        def get_band(self, obj):
            return obj.salary_internal + 1

    worker = _worker(set(), salary_internal=10)
    schema = SalarySchema()

    assert schema.dump(worker, only={"band"}) == {}
    assert schema.dump(worker, only={"salary", "band"}) == {
        "salary": 10,
        "band": 11,
    }
