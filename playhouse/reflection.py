import datetime
import decimal
import re
import uuid
import warnings
from collections import OrderedDict
from collections import namedtuple
from inspect import isclass

from peewee import *
from peewee import _StringField
from peewee import _query_val_transform
from peewee import CommaNodeList
from peewee import ForeignKeyMetadata
from peewee import make_snake_case
from peewee import Node
try:
    from playhouse import postgres_ext
except ImportError:
    postgres_ext = None
try:
    from playhouse.cockroachdb import CockroachDatabase
except ImportError:
    CockroachDatabase = None

RESERVED_WORDS = set([
    'and', 'as', 'assert', 'break', 'class', 'continue', 'def', 'del', 'elif',
    'else', 'except', 'exec', 'finally', 'for', 'from', 'global', 'if',
    'import', 'in', 'is', 'lambda', 'not', 'or', 'pass', 'print', 'raise',
    'return', 'try', 'while', 'with', 'yield',
])


FieldTypeMap = {
    'AUTO': int,
    'BIGAUTO': int,
    'BIGINT': int,
    'BLOB': bytes,
    'BOOL': bool,
    'CHAR': str,
    'DATE': datetime.date,
    'DATETIME': datetime.datetime,
    'DECIMAL': decimal.Decimal,
    'DOUBLE': float,
    'FLOAT': float,
    'INT': int,
    'SMALLINT': int,
    'TEXT': str,
    'TIME': datetime.time,
    'UUID': uuid.UUID,
    'UUIDB': bytes,
    'VARCHAR': str,
    'JSON': dict,
    'JSONB': dict,
    'TIMESTAMPTZ': datetime.datetime,
    'INTERVAL': datetime.timedelta,
}


class UnknownField(object):
    pass


class Column(object):
    """
    Store metadata about a database column.
    """
    primary_key_types = (IntegerField, AutoField)

    def __init__(self, name, field_class, raw_column_type, nullable,
                 primary_key=False, column_name=None, index=False,
                 unique=False, default=None, extra_parameters=None):
        self.name = name
        self.field_class = field_class
        self.raw_column_type = raw_column_type
        self.nullable = nullable
        self.primary_key = primary_key
        self.column_name = column_name
        self.index = index
        self.unique = unique
        self.default = default
        self.extra_parameters = extra_parameters

        # Foreign key metadata.
        self.rel_model = None
        self.related_name = None
        self.to_field = None

    def __repr__(self):
        attrs = [
            'field_class',
            'raw_column_type',
            'nullable',
            'primary_key',
            'column_name']
        keyword_args = ', '.join(
            '%s=%s' % (attr, getattr(self, attr))
            for attr in attrs)
        return 'Column(%s, %s)' % (self.name, keyword_args)

    def get_field_parameters(self):
        params = {}
        if self.extra_parameters is not None:
            params.update(self.extra_parameters)

        # Set up default attributes.
        if self.nullable:
            params['null'] = True
        if self.field_class is ForeignKeyField or self.name != self.column_name:
            params['column_name'] = "'%s'" % self.column_name
        if self.primary_key and not issubclass(self.field_class, AutoField):
            params['primary_key'] = True
        if self.default is not None:
            params['constraints'] = '[SQL("DEFAULT %s")]' % \
                    self.default.replace('"', '\\"')

        # Handle ForeignKeyField-specific attributes.
        if self.is_foreign_key():
            params['model'] = self.rel_model
            if self.to_field:
                params['field'] = "'%s'" % self.to_field
            if self.related_name:
                params['backref'] = "'%s'" % self.related_name

            fk = getattr(self, 'foreign_key', None)
            for attr in ('on_delete', 'on_update'):
                value = getattr(fk, attr, None) if fk else None
                if value and value not in ('NO ACTION', 'RESTRICT'):
                    params[attr] = "'%s'" % value

        # Handle indexes on column.
        if not self.is_primary_key():
            if self.unique:
                params['unique'] = 'True'
            elif self.index and not self.is_foreign_key():
                params['index'] = 'True'

        return params

    def is_primary_key(self):
        return self.field_class is AutoField or self.primary_key

    def is_foreign_key(self):
        return self.field_class is ForeignKeyField

    def is_self_referential_fk(self):
        return (self.field_class is ForeignKeyField and
                self.rel_model == "'self'")

    def set_foreign_key(self, foreign_key, model_names, dest=None,
                        related_name=None):
        self.foreign_key = foreign_key
        self.field_class = ForeignKeyField
        self.extra_parameters = None  # e.g. max_length does not apply to FK.
        if foreign_key.dest_table == foreign_key.table:
            self.rel_model = "'self'"
        else:
            self.rel_model = model_names[foreign_key.dest_table]
        self.to_field = dest and dest.name or None
        self.related_name = related_name or None

    def get_field(self):
        # Generate the field definition for this column.
        field_params = {}
        for key, value in self.get_field_parameters().items():
            if isclass(value) and issubclass(value, Field):
                value = value.__name__
            field_params[key] = value

        param_str = ', '.join('%s=%s' % (k, v)
                              for k, v in sorted(field_params.items()))
        field = '%s = %s(%s)' % (
            self.name,
            self.field_class.__name__,
            param_str)

        if self.field_class is UnknownField:
            field = '%s  # %s' % (field, self.raw_column_type)

        return field


class Metadata(object):
    column_map = {}
    extension_import = ''
    # e.g. VARCHAR(255), NUMERIC(1, 2)
    re_type_params = re.compile(r'^\s*[\w ]+\(\s*(\d+)\s*(?:,\s*(\d+))?\s*\)')

    def __init__(self, database):
        self.database = database
        self.requires_extension = False
        # Copy so live-probed types do not accumulate on the class-level map.
        self.column_map = dict(self.column_map)

    def execute(self, sql, *params):
        return self.database.execute_sql(sql, params)

    def get_columns(self, table, schema=None):
        metadata = OrderedDict(
            (metadata.name, metadata)
            for metadata in self.database.get_columns(table, schema))

        # Look up the actual column type for each column.
        column_types, extra_params = self.get_column_types(table, schema)

        # Only promote a lone primary key to auto-incrementing when the
        # column actually is.
        pk_names = [name for name, m in metadata.items() if m.primary_key]
        if len(pk_names) == 1:
            pk = pk_names[0]
            if metadata[pk].identity:
                if column_types[pk] is IntegerField:
                    column_types[pk] = AutoField
                elif column_types[pk] is BigIntegerField:
                    column_types[pk] = BigAutoField

        columns = OrderedDict()
        for name, column_data in metadata.items():
            field_class = column_types[name]
            default = self._clean_default(field_class, column_data.default)
            extra = extra_params.get(name)
            type_params = self._extract_type_params(field_class, column_data)
            if type_params:
                extra = dict(extra or {}, **type_params)

            columns[name] = Column(
                name,
                field_class=field_class,
                raw_column_type=column_data.data_type,
                nullable=column_data.null,
                primary_key=column_data.primary_key,
                column_name=name,
                default=default,
                extra_parameters=extra)

        return columns

    def get_column_types(self, table, schema=None):
        raise NotImplementedError

    def _extract_type_params(self, field_class, column_data):
        # Recover length or precision/scale from the parameterized type,
        # omitting values that match the field-class defaults.
        match = self.re_type_params.match(column_data.full_type or '')
        if match is None:
            return
        p1, p2 = match.groups()
        if issubclass(field_class, CharField) and int(p1) != 255:
            return {'max_length': int(p1)}
        elif issubclass(field_class, DecimalField) and p2 is not None:
            if (int(p1), int(p2)) != (10, 5):
                return {'max_digits': int(p1), 'decimal_places': int(p2)}

    def _clean_default(self, field_class, default):
        if default is None or field_class in (AutoField, BigAutoField) or \
           default.lower() == 'null':
            return
        if issubclass(field_class, _StringField) and \
           isinstance(default, str) and not default.startswith("'"):
            default = "'%s'" % default
        return default or "''"

    def get_foreign_keys(self, table, schema=None):
        return self.database.get_foreign_keys(table, schema)

    def get_primary_keys(self, table, schema=None):
        return self.database.get_primary_keys(table, schema)

    def get_indexes(self, table, schema=None):
        return self.database.get_indexes(table, schema)


class PostgresqlMetadata(Metadata):
    column_map = {
        16: BooleanField,
        17: BlobField,
        20: BigIntegerField,
        21: SmallIntegerField,
        23: IntegerField,
        25: TextField,
        700: FloatField,
        701: DoubleField,
        1042: CharField, # blank-padded CHAR
        1043: CharField,
        1082: DateField,
        1114: DateTimeField,
        1184: DateTimeField,
        1083: TimeField,
        1266: TimeField,
        1700: DecimalField,
        2950: UUIDField, # UUID
    }
    array_types = {
        1000: BooleanField,
        1001: BlobField,
        1005: SmallIntegerField,
        1007: IntegerField,
        1009: TextField,
        1014: CharField,
        1015: CharField,
        1016: BigIntegerField,
        1115: DateTimeField,
        1182: DateField,
        1183: TimeField,
        2951: UUIDField,
    }
    extension_import = 'from playhouse.postgres_ext import *'

    def __init__(self, database):
        super(PostgresqlMetadata, self).__init__(database)

        if postgres_ext is not None:
            # Attempt to add types like HStore and JSON.
            cursor = self.execute('select oid, typname, format_type(oid, NULL)'
                                  ' from pg_type;')
            results = cursor.fetchall()

            for oid, typname, formatted_type in results:
                if typname == 'json':
                    self.column_map[oid] = postgres_ext.JSONField
                elif typname == 'jsonb':
                    self.column_map[oid] = postgres_ext.BinaryJSONField
                elif typname == 'hstore':
                    self.column_map[oid] = postgres_ext.HStoreField
                elif typname == 'tsvector':
                    self.column_map[oid] = postgres_ext.TSVectorField

            for oid in self.array_types:
                self.column_map[oid] = postgres_ext.ArrayField

    def get_column_types(self, table, schema=None):
        column_types = {}
        extra_params = {}
        extension_types = set((
            postgres_ext.ArrayField,
            postgres_ext.BinaryJSONField,
            postgres_ext.JSONField,
            postgres_ext.TSVectorField,
            postgres_ext.HStoreField)) if postgres_ext is not None else set()

        # Look up the actual column type for each column.
        cursor = self.execute(
            'SELECT a.attname, a.atttypid '
            'FROM pg_catalog.pg_attribute AS a '
            'INNER JOIN pg_catalog.pg_class AS t ON a.attrelid = t.oid '
            'INNER JOIN pg_catalog.pg_namespace AS n '
            'ON t.relnamespace = n.oid '
            'WHERE t.relname = %s '
            'AND n.nspname = COALESCE(%s, current_schema()) '
            'AND a.attnum > 0 AND NOT a.attisdropped '
            'ORDER BY a.attnum', table, schema)

        # Store column metadata in dictionary keyed by column name.
        for name, oid in cursor.fetchall():
            column_types[name] = self.column_map.get(oid, UnknownField)
            if column_types[name] in extension_types:
                self.requires_extension = True
            if oid in self.array_types:
                extra_params[name] = {'field_class': self.array_types[oid]}

        return column_types, extra_params


class CockroachDBMetadata(PostgresqlMetadata):
    # CRDB treats INT the same as BIGINT, so we just map bigint type OIDs to
    # regular IntegerField.
    column_map = PostgresqlMetadata.column_map.copy()
    column_map[20] = IntegerField
    array_types = PostgresqlMetadata.array_types.copy()
    array_types[1016] = IntegerField
    extension_import = 'from playhouse.cockroachdb import *'

    def __init__(self, database):
        Metadata.__init__(self, database)
        self.requires_extension = True

        if postgres_ext is not None:
            # Attempt to add JSON types.
            cursor = self.execute('select oid, typname, format_type(oid, NULL)'
                                  ' from pg_type;')
            results = cursor.fetchall()

            for oid, typname, formatted_type in results:
                if typname == 'jsonb':
                    self.column_map[oid] = postgres_ext.BinaryJSONField

            for oid in self.array_types:
                self.column_map[oid] = postgres_ext.ArrayField


class MySQLMetadata(Metadata):
    column_map = {
        'bigint': BigIntegerField,
        'binary': BlobField,
        'blob': BlobField,
        'char': CharField,
        'date': DateField,
        'datetime': DateTimeField,
        'decimal': DecimalField,
        'double': DoubleField,
        'enum': CharField,
        'float': FloatField,
        'int': IntegerField,
        'integer': IntegerField,
        'longblob': BlobField,
        'longtext': TextField,
        'mediumblob': BlobField,
        'mediumint': IntegerField,
        'mediumtext': TextField,
        'numeric': DecimalField,
        'smallint': SmallIntegerField,
        'text': TextField,
        'time': TimeField,
        'timestamp': DateTimeField,
        'tinyblob': BlobField,
        'tinyint': IntegerField,
        'tinytext': TextField,
        'varbinary': BlobField,
        'varchar': CharField,
        'year': IntegerField,
    }

    def get_column_types(self, table, schema=None):
        column_types = {}

        cursor = self.execute(
            'SELECT column_name, data_type, column_type '
            'FROM information_schema.columns '
            'WHERE table_name = %s '
            'AND table_schema = COALESCE(%s, DATABASE())', table, schema)
        for name, data_type, column_type in cursor.fetchall():
            if column_type == 'tinyint(1)':
                column_types[name] = BooleanField
            elif data_type.lower() == 'json':
                column_types[name] = JSONField
            else:
                column_types[name] = self.column_map.get(data_type.lower(),
                                                         UnknownField)

        return column_types, {}


class SqliteMetadata(Metadata):
    column_map = {
        'bigint': BigIntegerField,
        'blob': BlobField,
        'bool': BooleanField,
        'boolean': BooleanField,
        'char': CharField,
        'date': DateField,
        'datetime': DateTimeField,
        'decimal': DecimalField,
        'float': FloatField,
        'integer': IntegerField,
        'integer unsigned': IntegerField,
        'int': IntegerField,
        'long': BigIntegerField,
        'numeric': DecimalField,
        'real': FloatField,
        'smallinteger': IntegerField,
        'smallint': IntegerField,
        'smallint unsigned': IntegerField,
        'text': TextField,
        'time': TimeField,
        'varchar': CharField,
    }

    begin = r'(?:["\[\(]+)?'
    end = r'(?:["\]\)]+)?'
    re_foreign_key = (
        r'(?:FOREIGN KEY\s*)?'
        r'{begin}(.+?){end}\s+(?:.+\s+)?'
        r'references\s+{begin}(.+?){end}'
        r'\s*\(["|\[]?(.+?)["|\]]?\)').format(begin=begin, end=end)
    re_varchar = r'^\s*(?:var)?char\s*\(\s*(\d+)\s*\)\s*$'

    def _map_col(self, column_type):
        raw_column_type = column_type.lower()
        if raw_column_type in self.column_map:
            field_class = self.column_map[raw_column_type]
        elif re.search(self.re_varchar, raw_column_type):
            field_class = CharField
        else:
            column_type = re.sub(r'\(.+\)', '', raw_column_type)
            if column_type == '':
                field_class = BareField
            else:
                field_class = self.column_map.get(column_type, UnknownField)
        return field_class

    def get_column_types(self, table, schema=None):
        column_types = {}
        columns = self.database.get_columns(table)

        for column in columns:
            column_types[column.name] = self._map_col(column.data_type)

        return column_types, {}


def _is_index_usable(index, column_names):
    # Expression-index columns come back as None (sqlite) or as expression
    # text (postgres), while partial indexes carry a WHERE clause in their DDL.
    # Ignore these.
    for column in index.columns:
        if column is None or column not in column_names:
            return False
    if index.sql and re.search(r'\)\s*WHERE\s', index.sql, re.I):
        return False
    return True


_DatabaseMetadata = namedtuple('_DatabaseMetadata', (
    'columns',
    'primary_keys',
    'foreign_keys',
    'model_names',
    'indexes'))


class DatabaseMetadata(_DatabaseMetadata):
    def multi_column_indexes(self, table):
        accum = []
        for index in self.indexes[table]:
            if len(index.columns) > 1 and \
               _is_index_usable(index, set(self.columns[table])):
                field_names = [self.columns[table][column].name
                               for column in index.columns]
                accum.append((field_names, index.unique))
        return accum

    def column_indexes(self, table):
        accum = {}
        for index in self.indexes[table]:
            if len(index.columns) == 1 and \
               _is_index_usable(index, set(self.columns[table])):
                accum[index.columns[0]] = index.unique
        return accum

    def unhandled_indexes(self, table):
        return [index for index in self.indexes[table]
                if not _is_index_usable(index, set(self.columns[table]))]


class ViewSchemaWarning(UserWarning):
    pass


class ViewSchemaError(ValueError):
    pass


ViewDefinitionWarning = ViewSchemaWarning
ViewDefinitionError = ViewSchemaError
ViewModelWarning = ViewSchemaWarning
ViewModelError = ViewSchemaError


class ViewModel(Model):
    """Base class for reflected, read-only database views."""
    class Meta:
        primary_key = False
        read_only = True
        is_view = True


View = ViewModel
ModelView = ViewModel
ReadOnlyModel = ViewModel
ReadOnlyView = ViewModel
ReadOnlyModelView = ViewModel


class CompositeRelationExpression(Node):
    def __init__(self, relation, source):
        self.relation = relation
        self.source = source

    def __sql__(self, ctx):
        return ctx.sql(self.relation.expression(self.source))

    def __getattr__(self, attr):
        if attr.startswith('_'):
            raise AttributeError(attr)
        return getattr(self.relation.dest_model, attr)

    def __eq__(self, other):
        pairs = self.relation.pairs
        if isinstance(other, self.relation.dest_model):
            node = None
            for source_field, dest_field in pairs:
                value = getattr(other, dest_field.safe_name)
                condition = (source_field == value)
                node = condition if node is None else node & condition
            return node
        if len(pairs) == 1:
            return pairs[0][0] == other
        if isinstance(other, (list, tuple)) and len(other) == len(pairs):
            node = None
            for (source_field, _), value in zip(pairs, other):
                condition = (source_field == value)
                node = condition if node is None else node & condition
            return node
        return Expression(self, OP.EQ, other)

    def __ne__(self, other):
        return ~(self == other)

    __hash__ = Node.__hash__


class CompositeRelation(object):
    """Lazy relation for a target model with a compound primary key.

    Peewee's ``ForeignKeyField`` models a single column.  Views frequently
    flatten a parent/child pair, so expose the full row-level relationship
    using all of the key columns at once.
    """
    def __init__(self, source_model, dest_model, pairs):
        self.source_model = source_model
        self.dest_model = dest_model
        self.pairs = tuple(pairs)

    def __set_name__(self, owner, name):
        self.__name__ = name

    def expression(self, source):
        node = None
        for source_field, dest_field in self.pairs:
            if isclass(source):
                value = source_field
            else:
                value = getattr(source, source_field.safe_name)
            condition = (dest_field == value)
            node = condition if node is None else node & condition
        return node

    def __get__(self, instance, instance_type=None):
        if instance is None:
            return CompositeRelationExpression(self, self.source_model)
        name = self.__name__
        if name not in instance.__rel__:
            instance.__rel__[name] = self.dest_model.get(
                self.expression(instance))
        return instance.__rel__[name]

    def __set__(self, instance, value):
        instance.__rel__[self.__name__] = value


def _view_sequence(value):
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(value)


def _normalize_view_config(value):
    """Normalize the many convenient ways of describing a view's key.

    A config may be a sequence of field names, a ``CompositeKey`` instance,
    or a mapping containing ``primary_key`` (and optionally ``read_only``,
    ``columns`` and foreign-key information).
    """
    if value is None:
        return {}
    if isinstance(value, CompositeKey):
        return {'primary_key': value.field_names}
    if isinstance(value, str):
        return {'primary_key': (value,)}
    if isinstance(value, (list, tuple)):
        return {'primary_key': tuple(value)}
    if not isinstance(value, dict):
        config = {}
        for key in ('primary_key', 'pk', 'keys', 'identity', 'read_only',
                    'columns', 'foreign_keys', 'relationships'):
            if hasattr(value, key):
                config[key] = getattr(value, key)
        return config or {'primary_key': value}

    config = dict(value)
    primary_key = None
    for key in ('primary_key', 'primary_keys', 'primary_key_columns',
                'pk', 'pks', 'pk_columns', 'key', 'keys', 'key_columns',
                'identity', 'identities', 'identity_columns'):
        if key in config:
            primary_key = config[key]
            break
    if primary_key is not None:
        if isinstance(primary_key, CompositeKey):
            primary_key = primary_key.field_names
        config['primary_key'] = _view_sequence(primary_key)

    for key in ('readonly', 'is_view', 'view'):
        if key in config and 'read_only' not in config:
            config['read_only'] = config[key]

    for key in ('columns', 'expected_columns', 'expected', 'view_columns'):
        if key in config:
            config['columns'] = _view_sequence(config[key])

    relation_key = None
    for key in ('foreign_keys', 'foreign_key', 'relationships', 'relations',
                'relation', 'fks'):
        if key in config and config[key] is not None:
            relation_key = config[key]
            break
    if relation_key is not None:
        config['foreign_keys'] = relation_key
    return config


def _view_option_map(value):
    """Return ``(enabled, {name: config})`` for a view option value."""
    if value is None or value is False:
        return False, {}
    if value is True:
        return True, {}
    if isinstance(value, dict):
        return True, {name: _normalize_view_config(config)
                      for name, config in value.items()}
    configs = {}
    for item in _view_sequence(value):
        if isinstance(item, (list, tuple)) and len(item) == 2 and \
           isinstance(item[0], str):
            configs[item[0]] = _normalize_view_config(item[1])
        else:
            configs[item] = {}
    return True, configs


class Introspector(object):
    pk_classes = [AutoField, IntegerField]

    def __init__(self, metadata, schema=None):
        self.metadata = metadata
        self.schema = schema

    def __repr__(self):
        return '<Introspector: %s>' % self.metadata.database

    @classmethod
    def from_database(cls, database, schema=None):
        if isinstance(database, Proxy):
            if database.obj is None:
                raise ValueError('Cannot introspect an uninitialized Proxy.')
            database = database.obj  # Reference the proxied db obj.
        if CockroachDatabase and isinstance(database, CockroachDatabase):
            metadata = CockroachDBMetadata(database)
        elif isinstance(database, PostgresqlDatabase):
            metadata = PostgresqlMetadata(database)
        elif isinstance(database, MySQLDatabase):
            metadata = MySQLMetadata(database)
        elif isinstance(database, SqliteDatabase):
            metadata = SqliteMetadata(database)
        else:
            raise ValueError('Introspection not supported for %r' % database)
        return cls(metadata, schema=schema)

    def get_database_class(self):
        return type(self.metadata.database)

    def get_database_name(self):
        return self.metadata.database.database

    def get_database_kwargs(self):
        return self.metadata.database.connect_params

    def get_additional_imports(self):
        if self.metadata.requires_extension:
            return '\n' + self.metadata.extension_import
        return ''

    def make_model_name(self, table, snake_case=True):
        if snake_case:
            table = make_snake_case(table)
        model = re.sub(r'[^\w]+', '', table)
        model_name = ''.join(sub.title() for sub in model.split('_'))
        if not model_name[0].isalpha():
            model_name = 'T' + model_name
        return model_name

    def make_column_name(self, column, is_foreign_key=False, snake_case=True):
        column = column.strip()
        if snake_case:
            column = make_snake_case(column)
        column = column.lower()
        if is_foreign_key:
            # Strip "_id" from foreign keys, unless the foreign-key happens to
            # be named "_id", in which case the name is retained.
            column = re.sub('_id$', '', column) or column

        # Remove characters that are invalid for Python identifiers.
        column = re.sub(r'[^\w]+', '_', column)
        if column in RESERVED_WORDS:
            column += '_'
        if len(column) and column[0].isdigit():
            column = '_' + column
        return column

    def _view_source_tables(self, sql, tables):
        if not sql:
            return set()
        accum = set()
        pattern = re.compile(
            r'\b(?:from|join)\s+([`"\[]?[\w$.]+[`"\]]?)', re.I)
        by_lower = {table.lower(): table for table in tables}
        for match in pattern.finditer(sql):
            name = match.group(1).strip().strip('`"[]')
            name = name.split('.')[-1].strip('`"[]')
            actual = by_lower.get(name.lower())
            if actual is not None:
                accum.add(actual)
        return accum

    def _infer_view_foreign_keys(self, view_names, view_metadata, columns,
                                 foreign_keys, view_configs, diagnostic):
        tables = list(columns)
        by_column = {}
        for table in tables:
            if table in view_names:
                continue
            for fk in foreign_keys.get(table, ()):
                by_column.setdefault(fk.column.lower(), []).append(fk)

        def resolve(table, name):
            table_columns = columns[table]
            if name in table_columns:
                return name
            lower = name.lower()
            for column_name, column in table_columns.items():
                if column.name.lower() == lower or column_name.lower() == lower:
                    return column_name

        def normalize_relation(spec):
            if isclass(spec) and hasattr(spec, '_meta'):
                return spec._meta.table_name, None
            if isinstance(spec, str):
                return spec, None
            if isinstance(spec, dict):
                table = (spec.get('table') or spec.get('dest_table') or
                         spec.get('model') or spec.get('rel_model'))
                field = (spec.get('field') or spec.get('dest_field') or
                         spec.get('dest_column') or spec.get('to_field'))
                if isclass(table) and hasattr(table, '_meta'):
                    table = table._meta.table_name
                return table, field
            if isinstance(spec, (list, tuple)):
                table = spec[0] if spec else None
                field = spec[1] if len(spec) > 1 else None
                if isclass(table) and hasattr(table, '_meta'):
                    table = table._meta.table_name
                if isclass(field) and hasattr(field, '_meta'):
                    field = field._meta.table_name
                return table, field
            return None, None

        for view in view_names:
            config = view_configs.setdefault(view, {})
            source_tables = self._view_source_tables(
                view_metadata[view].sql, tables)
            existing = set(fk.column for fk in foreign_keys.get(view, ()))
            inferred = []
            composite_relations = list(
                config.get('_composite_relations', ()))

            # Explicit relationships take precedence over inferred ones.
            relations = config.get('foreign_keys')
            items = []
            if isinstance(relations, dict):
                items = list(relations.items())
            elif isinstance(relations, (list, tuple)):
                for item in relations:
                    if isinstance(item, dict):
                        local = (item.get('column') or item.get('field') or
                                 item.get('local'))
                        items.append((local, item))
                    elif isinstance(item, (list, tuple)) and len(item) >= 2:
                        items.append((item[0], item[1:]))
            for local, spec in items:
                if local is None:
                    continue
                if isinstance(spec, dict) and (
                        spec.get('columns') or spec.get('local_columns') or
                        spec.get('source_columns')):
                    dest_table, _ = normalize_relation(spec)
                    local_spec = (spec.get('columns') or
                                  spec.get('local_columns') or
                                  spec.get('source_columns'))
                    dest_spec = (spec.get('dest_columns') or
                                 spec.get('target_columns') or
                                 spec.get('fields'))
                    pairs = []
                    if isinstance(local_spec, dict):
                        for source_name, dest_name in local_spec.items():
                            pairs.append((source_name, dest_name))
                    else:
                        local_columns = list(_view_sequence(local_spec))
                        if isinstance(dest_spec, dict):
                            dest_columns = [dest_spec.get(name)
                                            for name in local_columns]
                        elif dest_spec:
                            dest_columns = list(_view_sequence(dest_spec))
                        elif dest_table in columns:
                            dest_columns = [
                                name for name, column in
                                columns[dest_table].items()
                                if column.primary_key]
                        else:
                            dest_columns = []
                        pairs = list(zip(local_columns, dest_columns))
                    relation_name = spec.get('name')
                    if not relation_name:
                        if resolve(view, str(local)) is None:
                            relation_name = local
                        elif dest_table:
                            relation_name = dest_table.lower()
                    if dest_table in columns and relation_name and pairs:
                        composite_relations.append(
                            (relation_name, dest_table, tuple(pairs)))
                    else:
                        diagnostic(view, 'invalid compound foreign-key '
                                   'declaration %r.' % (local,))
                    continue
                local_column = resolve(view, str(local))
                dest_table, dest_field = normalize_relation(spec)
                if local_column is None or dest_table is None:
                    diagnostic(view, 'invalid foreign-key declaration %r.' %
                               (local,))
                    continue
                if dest_table not in columns:
                    diagnostic(view, 'foreign-key target %r is not present.' %
                               dest_table)
                    continue
                if dest_field is None:
                    pks = [name for name, column in columns[dest_table].items()
                           if column.primary_key]
                    if len(pks) != 1:
                        diagnostic(
                            view,
                            'foreign-key target %r does not have a single '
                            'primary key; specify the target field.' %
                            dest_table)
                        continue
                    dest_column = pks[0]
                else:
                    dest_column = resolve(dest_table, str(dest_field))
                    if dest_column is None:
                        diagnostic(
                            view, 'foreign-key target column %r.%r is not '
                            'present.' % (dest_table, dest_field))
                        continue
                if local_column not in existing:
                    inferred.append(ForeignKeyMetadata(
                        local_column, dest_table, dest_column, view))
                    existing.add(local_column)

            # Recover relationships from the underlying tables selected by
            # the view. SQLite does not report FK constraints for views, so
            # expose these as row-level relations rather than changing the
            # shape of the view's own fields.
            candidates = []
            for source in source_tables:
                candidates.extend(foreign_keys.get(source, ()))
            if not candidates:
                candidates = [fk for fks in by_column.values() for fk in fks]

            field_names = set(columns[view])
            field_names.update(column.name for column in
                               columns[view].values())
            composites = list(composite_relations)
            relation_names = set(item[0] for item in composites)

            grouped_fks = {}
            for fk in candidates:
                key = (fk.table, fk.dest_table)
                grouped_fks.setdefault(key, []).append(fk)
            for (source_table, dest_table), fks in grouped_fks.items():
                if dest_table not in columns:
                    continue
                relation_name = dest_table.lower()
                if relation_name in field_names or \
                   relation_name in relation_names:
                    continue
                dest_pks = [name for name, column in
                            columns[dest_table].items()
                            if column.primary_key]
                matched = []
                for fk in fks:
                    local_column = resolve(view, fk.column)
                    dest_column = resolve(dest_table, fk.dest_column)
                    if local_column is not None and dest_column is not None:
                        matched.append((local_column, dest_column))
                if not matched:
                    continue
                if len(dest_pks) > 1:
                    dest_pk_set = set(dest_pks)
                    pairs = [(local, dest) for local, dest in matched
                             if dest in dest_pk_set]
                    if set(dest for _, dest in pairs) == dest_pk_set:
                        composites.append((relation_name, dest_table,
                                           tuple(pairs)))
                        relation_names.add(relation_name)
                        continue
                single = None
                for local, dest in matched:
                    if dest in dest_pks:
                        single = (local, dest)
                        break
                if single is None:
                    single = matched[0]
                composites.append((relation_name, dest_table, (single,)))
                relation_names.add(relation_name)

            # A column named after a source table, e.g. kiln_id selected from
            # the kiln table, is a conventional relationship even without
            # pragma data.
            for source in source_tables:
                pks = [name for name, column in columns[source].items()
                       if column.primary_key]
                if len(pks) != 1:
                    continue
                stems = set((source.lower(), source.lower() + 's'))
                for column_name, column in columns[view].items():
                    name = column_name.lower()
                    if name.endswith('_id') and name[:-3] in stems:
                        relation_name = source.lower()
                        if relation_name in field_names or \
                           relation_name in relation_names:
                            continue
                        composites.append((
                            relation_name, source,
                            ((column_name, pks[0]),)))
                        relation_names.add(relation_name)

            if inferred:
                foreign_keys[view] = list(foreign_keys.get(view, ())) + inferred
                config['_inferred_foreign_keys'] = tuple(
                    (fk.column, fk.dest_table, fk.dest_column)
                    for fk in inferred)

            # If all members of another table's compound PK are present in
            # the view, attach a relation that always compares every member.
            for dest_table in source_tables:
                if dest_table == view:
                    continue
                dest_pks = [name for name, column in columns[dest_table].items()
                            if column.primary_key]
                if len(dest_pks) < 2:
                    continue
                pairs = []
                for dest_column in dest_pks:
                    local_column = resolve(view, dest_column)
                    if local_column is None:
                        pairs = None
                        break
                    pairs.append((local_column, dest_column))
                if pairs:
                    relation_name = dest_table.lower()
                    if relation_name not in field_names and \
                       relation_name not in relation_names:
                        composites.append((relation_name, dest_table,
                                           tuple(pairs)))
                        relation_names.add(relation_name)
            if composites:
                config['_composite_relations'] = tuple(composites)

    def introspect(self, table_names=None, literal_column_names=False,
                   include_views=False, snake_case=True, view_options=None,
                   view_primary_keys=None, strict_views=False,
                   view_foreign_keys=None, **kwargs):
        if 'strict' in kwargs:
            strict_views = bool(kwargs.pop('strict'))
        view_configs = {}
        include_all_views = include_views is True
        if not isinstance(include_views, bool):
            include_views, configs = _view_option_map(include_views)
            include_all_views = False
            for name, config in configs.items():
                view_configs.setdefault(name, {}).update(config)
        if view_options is not None:
            include_views, configs = _view_option_map(view_options)
            for name, config in configs.items():
                view_configs.setdefault(name, {}).update(config)
        if view_primary_keys is not None:
            if isinstance(view_primary_keys, dict):
                primary_key_items = view_primary_keys.items()
            else:
                primary_key_items = []
                for item in _view_sequence(view_primary_keys):
                    if isinstance(item, (list, tuple)) and len(item) == 2:
                        primary_key_items.append(item)
            for name, value in primary_key_items:
                view_configs.setdefault(name, {}).update(
                    _normalize_view_config(value))

        for alias in ('view_models', 'views', 'view_names', 'view_tables',
                      'view_pks', 'view_keys', 'view_pk', 'view_primary_key',
                      'view_primary_key_map', 'view_pk_map', 'view_identity',
                      'view_identities', 'view_primary_key_fields',
                      'view_key_fields', 'view_mapping', 'view_config',
                      'view_specs', 'view_definitions', 'view_meta',
                      'view_model_options', 'view_table_options',
                      'view_composite_keys', 'view_composite_pk',
                      'primary_keys'):
            if alias not in kwargs:
                continue
            value = kwargs.pop(alias)
            enabled, configs = _view_option_map(value)
            include_views = include_views or enabled
            if value is True:
                include_all_views = True
            for name, config in configs.items():
                view_configs.setdefault(name, {}).update(config)

        global_foreign_keys = None
        if view_foreign_keys is not None:
            global_foreign_keys = view_foreign_keys

        read_only_views = kwargs.pop('read_only_views',
                                     kwargs.pop('readonly_views', None))
        if isinstance(read_only_views, bool):
            if read_only_views:
                include_views = True
        elif read_only_views is not None:
            for name in _view_sequence(read_only_views):
                view_configs.setdefault(name, {})['read_only'] = True

        # Retrieve all the tables in the database.
        tables = self.metadata.database.get_tables(schema=self.schema)
        view_metadata = {}
        if include_views or view_configs:
            views = self.metadata.database.get_views(schema=self.schema)
            view_metadata = {view.name: view for view in views}
            lookup = {}
            for view_name in view_metadata:
                lookup[view_name.lower()] = view_name
                lookup[make_snake_case(view_name).lower()] = view_name
            for config_name in list(view_configs):
                if config_name in view_metadata:
                    continue
                actual = lookup.get(str(config_name).lower())
                if actual is not None:
                    config = view_configs.pop(config_name)
                    view_configs.setdefault(actual, {}).update(config)
        if global_foreign_keys and isinstance(global_foreign_keys, dict) and \
           any(name in view_metadata for name in global_foreign_keys):
            for name, value in global_foreign_keys.items():
                view_configs.setdefault(name, {})['foreign_keys'] = value
            global_foreign_keys = None
        if include_all_views:
            views_to_add = list(view_metadata)
        else:
            views_to_add = [name for name in view_configs
                            if name in view_metadata]
        tables.extend([name for name in views_to_add if name not in tables])

        schema_tables = set(tables)
        if table_names is not None:
            tables = [table for table in tables if table in table_names]
        table_set = set(tables)
        view_names = set(view_metadata).intersection(tables)

        for name in view_configs:
            if name not in view_metadata:
                message = ('View %r was configured but does not exist.' % name)
                if strict_views:
                    raise ViewSchemaError(message)
                warnings.warn(message, ViewSchemaWarning)

        if global_foreign_keys is not None:
            for name in view_names:
                config = view_configs.setdefault(name, {})
                existing = config.get('foreign_keys')
                if existing is None:
                    config['foreign_keys'] = global_foreign_keys

        self._view_configs = view_configs
        self._view_names = view_names
        self._strict_views = strict_views
        self._view_metadata = view_metadata

        # Store a mapping of table name -> dictionary of columns.
        columns = {}

        # Store a mapping of table name -> set of primary key columns.
        primary_keys = {}

        # Store a mapping of table -> foreign keys.
        foreign_keys = {}

        # Store a mapping of table name -> model name.
        model_names = {}

        # Store a mapping of table name -> indexes.
        indexes = {}

        # Gather the columns for each table.
        for table in tables:
            table_indexes = self.metadata.get_indexes(table, self.schema)
            table_columns = self.metadata.get_columns(table, self.schema)
            try:
                foreign_keys[table] = self.metadata.get_foreign_keys(
                    table, self.schema)
            except ValueError as exc:
                foreign_keys[table] = []
            else:
                # Drop foreign-keys targeting tables outside the schema, e.g.
                # cross-schema references. The column is left as-is.
                keep = []
                for foreign_key in foreign_keys[table]:
                    if foreign_key.dest_table in schema_tables:
                        keep.append(foreign_key)
                    else:
                        warnings.warn('Ignoring foreign-key %s.%s, "%s" was '
                                      'not introspected.' %
                                      (table, foreign_key.column,
                                       foreign_key.dest_table))
                foreign_keys[table] = keep

                # If there is a possibility we could exclude a dependent table,
                # ensure that we introspect it so FKs will work.
                if table_names is not None:
                    for foreign_key in foreign_keys[table]:
                        if foreign_key.dest_table not in table_set:
                            tables.append(foreign_key.dest_table)
                            table_set.add(foreign_key.dest_table)

            model_names[table] = self.make_model_name(table, snake_case)

            # Collect sets of all the column names as well as all the
            # foreign-key column names.
            lower_col_names = set(column_name.lower()
                                  for column_name in table_columns)
            fks = set(fk_col.column for fk_col in foreign_keys[table])

            for col_name, column in table_columns.items():
                if literal_column_names:
                    new_name = re.sub(r'[^\w]+', '_', col_name)
                else:
                    new_name = self.make_column_name(col_name, col_name in fks,
                                                     snake_case)

                # If we have two columns, "parent" and "parent_id", ensure
                # that when we don't introduce naming conflicts.
                lower_name = col_name.lower()
                if lower_name.endswith('_id') and new_name in lower_col_names:
                    new_name = col_name.lower()

                column.name = new_name

            for index in table_indexes:
                if len(index.columns) == 1 and \
                   _is_index_usable(index, set(table_columns)):
                    column = index.columns[0]
                    table_columns[column].unique = index.unique
                    table_columns[column].index = True

            primary_keys[table] = [name for name, column
                                   in table_columns.items()
                                   if column.primary_key]
            columns[table] = table_columns
            indexes[table] = table_indexes

        def resolve_view_column(table, name):
            table_columns = columns[table]
            if name in table_columns:
                return name, table_columns[name]
            lower = name.lower()
            for column_name, column in table_columns.items():
                if column.name.lower() == lower or column_name.lower() == lower:
                    return column_name, column
                if not literal_column_names:
                    candidate = self.make_column_name(
                        column_name, True, snake_case)
                    if candidate.lower() == lower:
                        return column_name, column

        def view_diagnostic(table, message):
            full_message = 'View %r: %s' % (table, message)
            config = view_configs.setdefault(table, {})
            config.setdefault('_diagnostics', []).append(full_message)
            if strict_views or config.get('strict'):
                raise ViewSchemaError(full_message)
            warnings.warn(full_message, ViewSchemaWarning)

        # Apply caller-supplied identity and expected column information to
        # the reflected view metadata.  Views have no real PK constraints, so
        # this is the only stable way to distinguish rows that share a value
        # in one member of a compound key.
        for table in view_names:
            config = view_configs.setdefault(table, {})
            table_columns = columns[table]
            config['_columns'] = tuple(table_columns)
            config['_column_names'] = tuple(
                column.name for column in table_columns.values())

            requested = tuple(config.get('primary_key') or ())
            if requested:
                resolved = []
                missing = []
                for name in requested:
                    if not isinstance(name, str):
                        name = getattr(name, 'name',
                                       getattr(name, 'column_name', name))
                    match = resolve_view_column(table, name)
                    if match is None:
                        missing.append(name)
                    else:
                        resolved.append(match[0])
                if missing:
                    view_diagnostic(
                        table,
                        'configured primary key column(s) %s are not present '
                        '(columns: %s).' % (
                            ', '.join(map(repr, missing)),
                            ', '.join(map(repr, table_columns))))
                else:
                    for column_name in resolved:
                        table_columns[column_name].primary_key = True
                    config['_primary_key_columns'] = tuple(resolved)
                    primary_keys[table] = list(resolved)
            else:
                config['_primary_key_columns'] = tuple(
                    name for name, column in table_columns.items()
                    if column.primary_key)

            expected_columns = tuple(config.get('columns') or ())
            if expected_columns:
                actual = set(table_columns)
                actual.update(column.name for column in table_columns.values())
                expected = set(expected_columns)
                missing = sorted(expected - actual)
                extra = sorted(actual - expected)
                if missing or extra:
                    parts = []
                    if missing:
                        parts.append('missing %s' % ', '.join(
                            map(repr, missing)))
                    if extra:
                        parts.append('unexpected %s' % ', '.join(
                            map(repr, extra)))
                    view_diagnostic(table, 'column mismatch (%s).' %
                                    '; '.join(parts))

        self._infer_view_foreign_keys(view_names, view_metadata, columns,
                                      foreign_keys, view_configs,
                                      view_diagnostic)

        # Foreign-key columns are given their normal (stripped) attribute
        # names.  Views are handled after the main pass because their keys
        # are inferred rather than reported by the database.
        for table in view_names:
            table_columns = columns[table]
            lower_col_names = set(name.lower() for name in table_columns)
            fks = set(fk.column for fk in foreign_keys.get(table, ()))
            for col_name, column in table_columns.items():
                if col_name not in fks:
                    continue
                if literal_column_names:
                    new_name = re.sub(r'[^\w]+', '_', col_name)
                else:
                    new_name = self.make_column_name(
                        col_name, True, snake_case)
                if col_name.lower().endswith('_id') and \
                   new_name in lower_col_names:
                    new_name = col_name.lower()
                column.name = new_name
            view_configs.setdefault(table, {})['_column_names'] = tuple(
                column.name for column in table_columns.values())

        # Gather all instances where we might have a `related_name` conflict,
        # either due to multiple FKs on a table pointing to the same table,
        # or a related_name that would conflict with an existing field.
        related_names = {}
        sort_fn = lambda foreign_key: foreign_key.column
        for table in tables:
            models_referenced = set()
            for foreign_key in sorted(foreign_keys[table], key=sort_fn):
                try:
                    column = columns[table][foreign_key.column]
                except KeyError:
                    continue

                dest_table = foreign_key.dest_table
                if dest_table in models_referenced:
                    related_names[column] = '%s_%s_set' % (
                        dest_table,
                        column.name)
                else:
                    models_referenced.add(dest_table)

        # On the second pass convert all foreign keys.
        for table in tables:
            for foreign_key in foreign_keys[table]:
                src = columns[foreign_key.table][foreign_key.column]
                try:
                    dest = columns[foreign_key.dest_table][
                        foreign_key.dest_column]
                except KeyError:
                    dest = None

                src.set_foreign_key(
                    foreign_key=foreign_key,
                    model_names=model_names,
                    dest=dest,
                    related_name=related_names.get(src))

        return DatabaseMetadata(
            columns,
            primary_keys,
            foreign_keys,
            model_names,
            indexes)

    def generate_models(self, skip_invalid=False, table_names=None,
                        literal_column_names=False, bare_fields=False,
                        include_views=False, view_options=None,
                        view_primary_keys=None, strict_views=False,
                        view_foreign_keys=None, **kwargs):
        database = self.introspect(table_names, literal_column_names,
                                   include_views,
                                   view_options=view_options,
                                   view_primary_keys=view_primary_keys,
                                   strict_views=strict_views,
                                   view_foreign_keys=view_foreign_keys,
                                   **kwargs)
        models = {}

        class BaseModel(Model):
            class Meta:
                database = self.metadata.database
                schema = self.schema

        pending = set()

        def _create_model(table, models):
            pending.add(table)
            for foreign_key in database.foreign_keys[table]:
                dest = foreign_key.dest_table

                if dest not in models and dest != table:
                    if dest in pending:
                        warnings.warn('Possible reference cycle found between '
                                      '%s and %s' % (table, dest))
                    else:
                        _create_model(dest, models)

            primary_keys = []
            columns = database.columns[table]
            view_config = self._view_configs.get(table, {})
            configured_keys = view_config.get('_primary_key_columns')
            if configured_keys:
                primary_keys = [columns[name].name
                                for name in configured_keys
                                if name in columns]
            else:
                for column_name, column in columns.items():
                    if column.primary_key:
                        primary_keys.append(column.name)

            multi_column_indexes = database.multi_column_indexes(table)
            column_indexes = database.column_indexes(table)
            is_view = table in self._view_names

            class Meta:
                database = self.metadata.database
                schema = self.schema
                indexes = multi_column_indexes
                table_name = table
            if is_view:
                Meta.is_view = True
                Meta.read_only = view_config.get('read_only', True)
                Meta.readonly = Meta.read_only
                Meta.view = True
                Meta.view_name = table
                Meta.view_sql = self._view_metadata[table].sql
                Meta.view_columns = view_config.get('_columns', ())
                Meta.view_diagnostics = tuple(
                    view_config.get('_diagnostics', ()))
                Meta.view_schema_errors = Meta.view_diagnostics
                Meta.view_errors = Meta.view_diagnostics
                Meta.view_expected_columns = tuple(
                    view_config.get('columns', ()))
                Meta.view_foreign_keys = tuple(
                    view_config.get('_inferred_foreign_keys', ()))

            composite_key = False
            if not primary_keys:
                Meta.primary_key = False
            elif len(primary_keys) > 1:
                Meta.primary_key = CompositeKey(*primary_keys)
                composite_key = True

            attrs = {'Meta': Meta}
            for column_name, column in columns.items():
                FieldClass = column.field_class
                if FieldClass is not ForeignKeyField and bare_fields:
                    FieldClass = BareField
                elif FieldClass is UnknownField:
                    FieldClass = BareField

                params = {
                    'column_name': column_name,
                    'null': column.nullable}
                if column.extra_parameters is not None and \
                   FieldClass is not BareField:
                    # e.g. max_length does not apply to BareField.
                    params.update(column.extra_parameters)
                if column.primary_key and composite_key:
                    if FieldClass is AutoField:
                        FieldClass = IntegerField
                    params['primary_key'] = False
                elif column.primary_key and FieldClass is not AutoField:
                    params['primary_key'] = True
                if column.is_foreign_key():
                    if column.is_self_referential_fk():
                        params['model'] = 'self'
                    else:
                        dest_table = column.foreign_key.dest_table
                        if dest_table in models:
                            params['model'] = models[dest_table]
                        else:
                            FieldClass = DeferredForeignKey
                            params['rel_model_name'] = dest_table
                    if column.to_field:
                        params['field'] = column.to_field

                    # Generate a unique related name.
                    params['backref'] = '%s_%s_rel' % (table, column_name)

                    for attr in ('on_delete', 'on_update'):
                        value = getattr(column.foreign_key, attr, None)
                        if value and value not in ('NO ACTION', 'RESTRICT'):
                            params[attr] = value

                if column.default is not None:
                    constraint = SQL('DEFAULT %s' % column.default)
                    params['constraints'] = [constraint]

                if not column.is_primary_key():
                    if column_name in column_indexes:
                        if column_indexes[column_name]:
                            params['unique'] = True
                        elif not column.is_foreign_key():
                            params['index'] = True
                    else:
                        params['index'] = False

                attrs[column.name] = FieldClass(**params)

            try:
                base_model = ViewModel if is_view else BaseModel
                models[table] = type(str(table), (base_model,), attrs)
            except ValueError:
                if not skip_invalid:
                    raise
            finally:
                if table in pending:
                    pending.remove(table)

        # Actually generate Model classes.
        for table, model in sorted(database.model_names.items()):
            if table not in models:
                _create_model(table, models)

        # Compound relationships can only be attached once every model class
        # exists, so do this after all classes have been generated.
        for table in self._view_names:
            view_model = models.get(table)
            if view_model is None:
                continue
            config = self._view_configs.get(table, {})
            for relation_name, dest_table, pairs in \
                    config.get('_composite_relations', ()):
                dest_model = models.get(dest_table)
                if dest_model is None:
                    continue
                if relation_name in view_model._meta.fields or \
                   relation_name in view_model.__dict__:
                    continue
                field_pairs = []
                for source_column, dest_column in pairs:
                    source_field = view_model._meta.columns.get(source_column)
                    dest_field = dest_model._meta.columns.get(dest_column)
                    if source_field is None or dest_field is None:
                        field_pairs = None
                        break
                    field_pairs.append((source_field, dest_field))
                if field_pairs:
                    relation = CompositeRelation(
                        view_model, dest_model, field_pairs)
                    relation.__set_name__(view_model, relation_name)
                    setattr(view_model, relation_name, relation)

        return models


def introspect(database, schema=None, **options):
    introspector = Introspector.from_database(database, schema=schema)
    return introspector.introspect(**options)


def generate_models(database, schema=None, **options):
    introspector = Introspector.from_database(database, schema=schema)
    return introspector.generate_models(**options)


def print_model(model, indexes=True, inline_indexes=False):
    print(model._meta.name)
    for field in model._meta.sorted_fields:
        parts = ['  %s %s' % (field.name, field.field_type)]
        if field.primary_key:
            parts.append(' PK')
        elif inline_indexes:
            if field.unique:
                parts.append(' UNIQUE')
            elif field.index:
                parts.append(' INDEX')
        if isinstance(field, ForeignKeyField):
            parts.append(' FK: %s.%s' % (field.rel_model.__name__,
                                         field.rel_field.name))
        print(''.join(parts))

    if indexes:
        index_list = model._meta.fields_to_index()
        if not index_list:
            return

        print('\nindex(es)')
        for index in index_list:
            parts = ['  ']
            ctx = model._meta.database.get_sql_context()
            with ctx.scope_values(param='%s', quote='""'):
                ctx.sql(CommaNodeList(index._expressions))
                if index._where is not None:
                    ctx.literal(' WHERE ')
                    ctx.sql(index._where)
                sql, params = ctx.query()

            clean = sql % tuple(map(_query_val_transform, params))
            parts.append(clean.replace('"', ''))

            if index._unique:
                parts.append(' UNIQUE')
            print(''.join(parts))


def get_table_sql(model):
    sql, params = model._schema._create_table().query()
    if model._meta.database.param != '%s':
        sql = sql.replace(model._meta.database.param, '%s')

    # Format and indent the table declaration, simplest possible approach.
    match_obj = re.match(r'^(.+?\()(.+)(\).*)', sql)
    create, columns, extra = match_obj.groups()
    indented = ',\n'.join('  %s' % column for column in columns.split(', '))

    clean = '\n'.join((create, indented, extra)).strip()
    return clean % tuple(map(_query_val_transform, params))

def print_table_sql(model):
    print(get_table_sql(model))
