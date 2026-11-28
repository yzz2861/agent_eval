"""CLI：python -m pe_release_clearance <manifest.json> [--as-of YYYY-MM-DD]"""

from __future__ import annotations

import argparse
import json
from datetime import date

from .loader import load_manifest
from .models import parse_date
from .service import ClearanceService


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="pe_release_clearance",
        description="PE 离线发布前核销服务：按地区推断发版是否可独立成交",
    )
    parser.add_argument("manifest", help="离线发版清单 JSON 路径")
    parser.add_argument(
        "--as-of",
        default=date.today().isoformat(),
        help="核销基准日，默认今天（YYYY-MM-DD）",
    )
    args = parser.parse_args(argv)

    release, regions, trust_store = load_manifest(args.manifest)
    service = ClearanceService(trust_store)
    report = service.verify(release, regions, parse_date(args.as_of))
    print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

