import io
import json
import os
import shutil
import tempfile
import unittest

from sqlalchemy import create_engine
from sqlalchemy import text

from alembic import command
from alembic.config import Config
from alembic.runtime.offline import BatchExecutor
from alembic.runtime.offline import load_batches
from alembic.script import ScriptDirectory


class OfflineBatchTest(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="alembic-batches-")
        self.script_dir = os.path.join(self.base, "scripts")
        self.offline_db = os.path.join(self.base, "offline.db")
        self.online_db = os.path.join(self.base, "online.db")

        self.config = Config(
            os.path.join(self.base, "alembic.ini"),
            toml_file=os.path.join(self.base, "pyproject.toml"),
        )
        self.config.set_main_option("script_location", self.script_dir)
        self.config.set_main_option(
            "sqlalchemy.url", "sqlite:///" + self.offline_db
        )
        command.init(self.config, self.script_dir)
        self._write_revisions()

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def _write_revisions(self):
        script = ScriptDirectory.from_config(self.config)
        first = script.generate_revision(
            "rev1", "rev1", refresh=True, head="base"
        )
        with open(first.path, "w") as f:
            f.write(
                """\
revision = "rev1"
down_revision = None

from alembic import op

def upgrade():
    op.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, note TEXT)")
    op.execute("CREATE TABLE audit (note TEXT)")
    op.execute("CREATE TRIGGER t_ins AFTER INSERT ON t BEGIN "
               "INSERT INTO audit (note) VALUES ('literal;with;semis'); "
               "INSERT INTO audit (note) VALUES (NEW.note); END")

def downgrade():
    op.execute("DROP TRIGGER t_ins")
    op.execute("DROP TABLE audit")
    op.execute("DROP TABLE t")
"""
            )

        script = ScriptDirectory.from_config(self.config)
        second = script.generate_revision(
            "rev2", "rev2", refresh=True, head="rev1"
        )
        with open(second.path, "w") as f:
            f.write(
                """\
revision = "rev2"
down_revision = "rev1"

from alembic import op

def upgrade():
    op.execute("INSERT INTO t (note) VALUES ('from;migration')")

def downgrade():
    op.execute("DELETE FROM t WHERE note = 'from;migration'")
"""
            )

    def _offline_batches(self):
        buffer = io.StringIO()
        self.config.output_buffer = buffer
        command.upgrade(
            self.config, "head", sql=True, batch_output=True
        )
        return buffer.getvalue()

    def _online_database(self):
        online = Config(
            os.path.join(self.base, "alembic.ini"),
            toml_file=os.path.join(self.base, "pyproject.toml"),
        )
        online.set_main_option("script_location", self.script_dir)
        online.set_main_option("sqlalchemy.url", "sqlite:///" + self.online_db)
        command.upgrade(online, "head")

    @staticmethod
    def _exercise(database):
        engine = create_engine("sqlite:///" + database)
        with engine.connect() as connection:
            connection.execute(
                text("INSERT INTO t (note) VALUES ('after;load')")
            )
            connection.commit()
            rows = connection.execute(
                text("SELECT note FROM audit ORDER BY note")
            ).scalars().all()
            version = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        engine.dispose()
        return rows, version

    def test_plain_sql_output_is_still_default(self):
        buffer = io.StringIO()
        self.config.output_buffer = buffer
        command.upgrade(self.config, "head", sql=True)

        output = buffer.getvalue()
        self.assertFalse(output.lstrip().startswith("{"))
        self.assertIn("'literal;with;semis'", output)
        self.assertIn("INSERT INTO alembic_version", output)

    def test_batches_keep_statements_and_version_points(self):
        output = self._offline_batches()
        batches = load_batches(output)

        self.assertEqual([batch.batch for batch in batches], [1, 2])
        self.assertEqual(batches[0].version_before, [])
        self.assertEqual(batches[0].version_after, ["rev1"])
        self.assertEqual(batches[1].version_before, ["rev1"])
        self.assertEqual(batches[1].version_after, ["rev2"])
        self.assertEqual(batches[0].transaction_mode, "none")

        trigger = [
            stmt
            for stmt in batches[0].statements
            if stmt.startswith("CREATE TRIGGER")
        ]
        self.assertEqual(len(trigger), 1)
        self.assertIn("'literal;with;semis'", trigger[0])
        self.assertTrue(trigger[0].rstrip().endswith("END;"))

    def test_offline_batch_execution_matches_online_migration(self):
        output = self._offline_batches()

        engine = create_engine("sqlite:///" + self.offline_db)
        with engine.connect() as connection:
            BatchExecutor(connection).execute(output)
            connection.commit()
        engine.dispose()

        offline_rows, offline_version = self._exercise(self.offline_db)
        self._online_database()
        online_rows, online_version = self._exercise(self.online_db)

        self.assertEqual(offline_rows, online_rows)
        self.assertEqual(offline_version, online_version)
        self.assertIn("literal;with;semis", offline_rows)


if __name__ == "__main__":
    unittest.main()
