#!/usr/bin/env python
# -*- coding: utf-8 -*-
#
# Copyright (C) 2020 Richard Hughes <richard@hughsie.com>
#
# SPDX-License-Identifier: LGPL-2.1+
#
# pylint: disable=wrong-import-position

import sys
import os
import argparse

sys.path.append(os.path.realpath("."))

from cabarchive import CabArchive, CabFile, NotSupportedError


def main():
    parser = argparse.ArgumentParser(description="Process cabinet archives.")
    parser.add_argument(
        "--decompress",
        action="store_true",
        help="decompress the archives",
        default=False,
    )
    parser.add_argument(
        "--create",
        action="store_true",
        help="create an archive",
        default=False,
    )
    parser.add_argument(
        "--info",
        action="store_true",
        help="Show the files inside the archive",
        default=True,
    )
    parser.add_argument(
        "--profile",
        action="store_true",
        help="Decompress and compress a file to profiling",
        default=True,
    )
    parser.add_argument(
        "--outdir",
        type=str,
        help="Specify the output directory for decompression",
        default=".",
    )
    parser.add_argument(
        "--encoding",
        type=str,
        help="Code page for legacy (non-UTF-8) CAB filenames",
        default=None,
    )

    if len(sys.argv) == 1:
        print("No input files given")
        return 1

    args, argv = parser.parse_known_args()
    if args.decompress:
        for fn in argv:
            arc = CabArchive()
            try:
                with open(fn, "rb") as f:
                    arc.parse(f.read(), encoding=args.encoding)
            except NotSupportedError as e:
                print(f"Failed to parse: {str(e)}")
                return 1
            print(f"Parsing {fn}:")
            for error in arc.errors:
                print(f"Skipping name: {error}", file=sys.stderr)
            if args.info:
                for cffile in arc.entries:
                    if cffile.filename is not None:
                        print(cffile.filename)
                    else:
                        raw = cffile.raw_filename or b""
                        print(f"<invalid-name-{cffile.entry_index}> (0x{raw.hex()})")
            used_paths = set()
            for cffile in arc.entries:
                if cffile.filename is None:
                    continue
                out_name = cffile.filename
                path = os.path.join(args.outdir, out_name)
                if path in used_paths:
                    base, ext = os.path.splitext(out_name)
                    suffix = 2
                    while path in used_paths:
                        out_name = f"{base}#{suffix}{ext}"
                        path = os.path.join(args.outdir, out_name)
                        suffix += 1
                used_paths.add(path)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "wb") as f:
                    print(f"Writing {out_name}:")
                    f.write(cffile.buf)
    elif args.create:
        arc = CabArchive()
        try:
            print(f"Creating {argv[0]}:")
        except IndexError:
            print("Expected: ARCHIVE [FILE]...")
            return 1
        for fn in argv[1:]:
            with open(fn, "rb") as f:
                arc[os.path.basename(fn)] = CabFile(buf=f.read())
        with open(argv[0], "wb") as f:
            f.write(arc.save())
    elif args.profile:
        import cProfile

        for fn in argv:
            arc = CabArchive()
            print(f"Parsing {fn}:")
            with open(fn, "rb") as f:
                with cProfile.Profile() as pr:
                    arc.parse(f.read())
                pr.print_stats()
            print(f"Showing {fn}:")
            for fn in arc:
                print(fn)
            print(f"Writing {fn}:")
            with cProfile.Profile() as pr:
                _ = arc.save()
                pr.print_stats()

    return 0


if __name__ == "__main__":
    main()
