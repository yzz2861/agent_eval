# SPDX-License-Identifier: Apache-2.0
import ast
import textwrap

import testtools

from bandit.core import context as b_context
from bandit.plugins import async_resource_cleanup as plugin


def _find_async_function(tree, name=None):
    for node in tree.body:
        if not isinstance(node, ast.AsyncFunctionDef):
            continue
        if name is None or node.name == name:
            return node
    raise AssertionError("no matching async function")


def _run(source, name=None):
    source = textwrap.dedent(source)
    tree = ast.parse(source)
    function = _find_async_function(tree, name)
    context = b_context.Context(
        {
            "node": function,
            "import_aliases": {},
            "imports": set(),
            "filename": "test_async_resource_cleanup.py",
            "file_data": source,
            "lineno": function.lineno,
            "linerange": [function.lineno],
        }
    )
    return plugin.async_resource_cleanup(context)


class AsyncResourceCleanupTests(testtools.TestCase):
    def test_plugin_registration(self):
        self.assertEqual("B114", plugin.async_resource_cleanup._test_id)
        self.assertIn(
            "AsyncFunctionDef", plugin.async_resource_cleanup._checks
        )

    def test_unshielded_finally_await_reports_missing_completion(self):
        issue = _run(
            """
            import asyncio

            async def handler():
                connection = await acquire()
                try:
                    await work()
                finally:
                    await connection.aclose()
            """
        )
        self.assertIsNotNone(issue)
        self.assertIn("connection", issue.text)
        self.assertIn("cleanup started", issue.text)
        self.assertIn("no shield completion evidence", issue.text)
        self.assertIn("possible-leak path", issue.text)

    def test_double_cancellation_path_is_visible(self):
        issue = _run(
            """
            import asyncio

            async def handler():
                connection = await acquire()
                try:
                    await work()
                finally:
                    await connection.aclose()
            """
        )
        self.assertIsNotNone(issue)
        self.assertIn("cancellation at await L", issue.text)
        self.assertIn("finally edge", issue.text)
        self.assertIn("cancellation at cleanup await L", issue.text)

    def test_shielded_finally_await_is_safe(self):
        issue = _run(
            """
            import asyncio

            async def handler():
                connection = await acquire()
                try:
                    await work()
                finally:
                    await asyncio.shield(connection.aclose())
            """
        )
        self.assertIsNone(issue)

    def test_nested_shield_is_safe(self):
        issue = _run(
            """
            import asyncio

            async def handler():
                connection = await acquire()
                try:
                    await work()
                finally:
                    await asyncio.shield(
                        asyncio.shield(connection.aclose())
                    )
            """
        )
        self.assertIsNone(issue)

    def test_synchronous_release_is_safe(self):
        issue = _run(
            """
            import asyncio

            async def handler():
                connection = await acquire()
                try:
                    await work()
                finally:
                    connection.close()
            """
        )
        self.assertIsNone(issue)

    def test_awaited_close_is_treated_as_suspending(self):
        issue = _run(
            """
            import asyncio

            async def handler():
                connection = await acquire()
                try:
                    await work()
                finally:
                    await connection.close()
            """
        )
        self.assertIsNotNone(issue)
        self.assertIn("cleanup started", issue.text)

    def test_shielded_cleanup_scope_is_safe(self):
        issue = _run(
            """
            import anyio

            async def handler():
                connection = await acquire()
                with anyio.CancelScope(shield=True):
                    try:
                        await work()
                    finally:
                        await connection.aclose()
            """
        )
        self.assertIsNone(issue)

    def test_unknown_async_helper_is_conservative(self):
        issue = _run(
            """
            import asyncio

            async def handler():
                connection = await acquire()
                try:
                    await work()
                finally:
                    await audit()
                    connection.close()
            """
        )
        self.assertIsNotNone(issue)
        self.assertIn("unknown async helper audit()", issue.text)
        self.assertIn("may suspend before release completion", issue.text)

    def test_cancellation_handler_cleanup_is_reported(self):
        issue = _run(
            """
            import asyncio

            async def handler():
                connection = await acquire()
                try:
                    await work()
                except asyncio.CancelledError:
                    await connection.aclose()
                    raise
                connection.close()
            """
        )
        self.assertIsNotNone(issue)
        self.assertIn("second cancellation", issue.text)
        self.assertIn("except L", issue.text)

    def test_nested_cancellation_handler_with_shield_is_safe(self):
        issue = _run(
            """
            import asyncio

            async def handler():
                connection = await acquire()
                try:
                    try:
                        await work()
                    except asyncio.CancelledError:
                        raise
                except asyncio.CancelledError:
                    await asyncio.shield(connection.aclose())
                    raise
                connection.close()
            """
        )
        self.assertIsNone(issue)

    def test_missing_release_on_cancellation_path_is_reported(self):
        issue = _run(
            """
            async def handler():
                connection = await acquire()
                await work()
            """
        )
        self.assertIsNotNone(issue)
        self.assertIn("no release adapter completed", issue.text)

    def test_finally_entry_is_distinct_from_completion(self):
        issue = _run(
            """
            async def handler():
                connection = await acquire()
                try:
                    await work()
                finally:
                    pass
            """
        )
        self.assertIsNotNone(issue)
        self.assertIn("cleanup started at L", issue.text)
        self.assertIn("no release adapter completed", issue.text)

    def test_parameter_resource_is_reported(self):
        issue = _run(
            """
            import asyncio

            async def handler(connection):
                try:
                    await work()
                finally:
                    await connection.aclose()
            """
        )
        self.assertIsNotNone(issue)
        self.assertIn("acquisition not modeled", issue.text)

    def test_unawaited_async_release_is_reported(self):
        issue = _run(
            """
            import asyncio

            async def handler():
                connection = await acquire()
                try:
                    await work()
                finally:
                    connection.aclose()
            """
        )
        self.assertIsNotNone(issue)
        self.assertIn("invoked without await", issue.text)

    def test_unshielded_async_with_exit_is_reported(self):
        issue = _run(
            """
            async def handler():
                async with acquire() as connection:
                    await work()
            """
        )
        self.assertIsNotNone(issue)
        self.assertIn("implicit __aexit__", issue.text)
        self.assertIn("cleanup started", issue.text)

    def test_shielded_async_with_exit_is_safe(self):
        issue = _run(
            """
            import anyio

            async def handler():
                with anyio.CancelScope(shield=True):
                    async with acquire() as connection:
                        await work()
            """
        )
        self.assertIsNone(issue)

    def test_no_resources_no_issue(self):
        issue = _run(
            """
            import asyncio

            async def handler():
                await work()
                return 1
            """
        )
        self.assertIsNone(issue)

    def test_returned_resource_is_ownership_transfer(self):
        issue = _run(
            """
            async def factory():
                connection = await acquire()
                return connection
            """
        )
        self.assertIsNone(issue)

    def test_tuple_acquisition_shares_release_group(self):
        issue = _run(
            """
            import asyncio

            async def handler():
                reader, writer = await asyncio.open_connection("h", 1)
                try:
                    await reader.read()
                finally:
                    writer.close()
            """
        )
        self.assertIsNone(issue)

    def test_nested_async_function_is_not_attributed_to_parent(self):
        issue = _run(
            """
            async def outer():
                async def inner():
                    connection = await acquire()
                    await work()
                return inner
            """
        )
        self.assertIsNone(issue)
