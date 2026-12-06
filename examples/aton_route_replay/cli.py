"""Command-line entry point for replaying AtoN route selection."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
from pathlib import Path

from .explain import DEFAULT_CREDENTIALS_PATH
from .explain import explain_selection
from .explain import load_credentials
from .explain import render_report_text
from .explain import render_trace_text
from .explain import replay_credentials
from .service import create_app


def make_parser() -> argparse.ArgumentParser:
    """Create the command-line parser for the replay entry point."""
    parser = argparse.ArgumentParser(
        prog='python -m examples.aton_route_replay',
        description='Replay Falcon route selection and explain method resolution.',
    )
    subparsers = parser.add_subparsers(dest='command', required=True)

    explain_parser = subparsers.add_parser(
        'explain', help='Explain one method/path selection without calling it.'
    )
    explain_parser.add_argument(
        '--method', '-X', default='GET', help='HTTP method to resolve.'
    )
    explain_parser.add_argument(
        '--path',
        '-p',
        required=True,
        help=('Request path, e.g. /api/aton/v2/ATON-123456.'),
    )
    explain_parser.add_argument(
        '--query-string', default=None, help='Raw query string without a leading ?.'
    )
    explain_parser.add_argument(
        '--format', choices=('text', 'json'), default='text', help='Output format.'
    )
    explain_parser.add_argument(
        '--export',
        type=Path,
        default=None,
        help='Write the request and trace as a reusable selection credential.',
    )

    replay_parser = subparsers.add_parser(
        'replay', help='Replay the exported credential bundle and method matrix.'
    )
    replay_parser.add_argument(
        '--credentials',
        type=Path,
        default=DEFAULT_CREDENTIALS_PATH,
        help='Path to selection_credentials.json.',
    )
    replay_parser.add_argument(
        '--report', type=Path, default=None, help='Optional JSON report output path.'
    )
    replay_parser.add_argument(
        '--format', choices=('text', 'json'), default='text', help='Output format.'
    )

    serve_parser = subparsers.add_parser(
        'serve', help='Serve the example AtoN service with the stdlib WSGI server.'
    )
    serve_parser.add_argument('--host', default='127.0.0.1', help='Bind host.')
    serve_parser.add_argument('--port', type=int, default=8000, help='Bind port.')
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = make_parser()
    args = parser.parse_args(argv)

    if args.command == 'explain':
        app = create_app()
        trace = explain_selection(
            app,
            args.method,
            args.path,
            query_string=args.query_string,
        )
        if args.export is not None:
            args.export.parent.mkdir(parents=True, exist_ok=True)
            credential = {
                'schema': 'aton-route-selection-credential/v1',
                'request': {
                    'method': args.method.upper(),
                    'path': args.path,
                    'query_string': args.query_string,
                },
                'trace': trace,
            }
            args.export.write_text(
                json.dumps(credential, ensure_ascii=False, indent=2, sort_keys=True)
                + '\n',
                encoding='utf-8',
            )
        if args.format == 'json':
            print(json.dumps(trace, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            print(render_trace_text(trace))
        return 0

    if args.command == 'serve':
        from wsgiref.simple_server import make_server

        server = make_server(args.host, args.port, create_app())
        actual_port = server.server_address[1]
        base_url = f'http://{args.host}:{actual_port}'
        print(f'Serving AtoN material service on {base_url}')
        print(
            'Diagnostic entry: '
            f'{base_url}/__route-selection/explain?'
            'method=GET&path=/api/aton/legacy/ATON-123456'
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0

    bundle = load_credentials(args.credentials)
    report = replay_credentials(bundle)
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + '\n',
            encoding='utf-8',
        )

    if args.format == 'json':
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(render_report_text(report))
    return 0 if report['ok'] else 1


if __name__ == '__main__':  # pragma: no cover
    raise SystemExit(main())
