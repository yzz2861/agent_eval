#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import unittest

import dlint
from dlint.linters.helpers.bad_display_protocol_use import (
    BadDisplayProtocolUseLinter,
)


SECRET_MODEL = {
    'example.Secret': {
        'str': True,
        'repr': False,
        'format': False,
    },
}


def get_linter(model=None, adapters=None):
    class Linter(BadDisplayProtocolUseLinter):
        _code = 'DUOXXX'
        _error_tmpl = 'DUOXXX error message'

        @property
        def display_protocols(self):
            return model or SECRET_MODEL

        @property
        def approved_adapters(self):
            return adapters or {}

    return Linter()


class TestBadDisplayProtocolUse(dlint.test.base.BaseTest):

    def assert_results(self, source, expected, linter=None):
        linter = linter or get_linter()
        linter.visit(self.get_ast_node(source))
        results = [
            (result.lineno, result.col_offset)
            for result in linter.get_results()
        ]
        assert results == expected

    def test_direct_display_protocols(self):
        self.assert_results(
            """
            from example import Secret
            value = Secret()
            str(value)
            repr(value)
            format(value)
            "{}".format(value)
            "%s" % value
            "%r" % value
            f"{value}"
            f"{value!r}"
            f"{value:>10}"
            """,
            [
                (5, 0),
                (6, 0),
                (7, 0),
                (9, 0),
                (11, 2),
                (12, 2),
            ],
        )

    def test_fstring_conversions_and_width(self):
        self.assert_results(
            """
            from example import Secret
            value = Secret()
            f"{value!s:>12}"
            f"{value!r:>12}"
            f"{value!a}"
            f"{value:>12}"
            """,
            [
                (5, 2),
                (6, 2),
                (7, 2),
            ],
        )

    def test_container_nesting(self):
        self.assert_results(
            """
            from example import Secret
            value = Secret()
            str([value])
            str([[value]])
            str({"key": value})
            str((value,))
            str([str(value)])
            repr([value])
            """,
            [
                (4, 0),
                (5, 0),
                (6, 0),
                (7, 0),
                (9, 0),
            ],
        )

    def test_approved_adapter(self):
        linter = get_linter(adapters={'mask': True})
        self.assert_results(
            """
            from example import Secret
            value = Secret()
            mask(value)
            repr(mask(value))
            str([mask(value)])
            logger.info("%r", mask(value))
            """,
            [],
            linter=linter,
        )

    def test_delayed_logging_arguments(self):
        self.assert_results(
            """
            import logging
            from example import Secret
            value = Secret()
            logging.info("%s", value)
            logging.warning("%r", value)
            logger.info("%(x)s", {"x": value})
            logger.info("%(x)r", {"x": value})
            logger.info("%s", [value])
            logger.info(value)
            logger.info("%d", value)
            """,
            [
                (6, 0),
                (8, 0),
                (9, 0),
                (11, 0),
            ],
        )

    def test_unknown_delayed_logging_format(self):
        self.assert_results(
            """
            from example import Secret
            value = Secret()
            logger.info(get_format(), value)
            """,
            [
                (4, 0),
            ],
        )

    def test_source_declared_model(self):
        self.assert_results(
            """
            from example import Secret
            DISPLAY_PROTOCOLS = {
                "Secret": {"str": True, "repr": False, "format": False},
            }
            value = Secret()
            str(value)
            repr(value)
            """,
            [
                (8, 0),
            ],
        )

    def test_annotation_declared_object(self):
        self.assert_results(
            """
            from example import Secret

            def show(value: Secret):
                str(value)
                repr(value)
            """,
            [
                (6, 4),
            ],
        )


if __name__ == "__main__":
    unittest.main()
