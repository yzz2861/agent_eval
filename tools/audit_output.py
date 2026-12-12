#!/usr/bin/env python3
import csv
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
CSV_PATH = ROOT / "build" / "output_audit.csv"
REPORT = ROOT / "build" / "audit_report.txt"
NL = chr(10)

def chroma(row, col):
    return (0x10 + ((row * 17 + col) & 0x3F)) if col % 2 == 0 else (0xA0 + ((row * 17 + col) & 0x3F))

def luma(row, col):
    return (0x20 + row * 11 + col * 5) & 0xFF

def specs():
    rows = [("tp", r, 5, False) for r in range(64)]
    for k in range(4):
        b = 100 + 3 * k
        rows += [("mix", b, 1, False), ("mix", b + 1, 5, False), ("mix", b + 2, 6, False)]
    rows += [("edge", 200, 1, True), ("edge", 201, 5, False), ("edge", 202, 6, False)]
    return rows

def expected():
    out = []
    for phase, row, width, special in specs():
        for col in range(width):
            phase_id = {"tp": 0, "mix": 1, "edge": 2}[phase]
            if special and width == 1:
                cb, cr = 128, 0x96
            elif col % 2 == 0:
                cb = chroma(row, col)
                if col + 1 < width:
                    cr = chroma(row, col + 1)
                elif col >= 2:
                    cr = chroma(row, col - 1)
                else:
                    cr = 128
            else:
                cb, cr = chroma(row, col - 1), chroma(row, col)
            out.append(dict(phase=phase_id, row=row, col=col, y=luma(row, col),
                            cb=cb, cr=cr, first=int(col == 0), last=int(col == width - 1)))
    return out

def main():
    actual = list(csv.DictReader(CSV_PATH.open(newline="")))
    want = expected()
    errors = []
    if len(actual) != len(want):
        errors.append(f"count {len(actual)} != {len(want)}")
    for i, (got, exp) in enumerate(zip(actual, want)):
        vals = dict(phase=int(got["phase"]), row=int(got["row"]), col=int(got["col"]),
                    y=int(got["y"], 16), cb=int(got["cb"], 16), cr=int(got["cr"], 16),
                    first=int(got["first"]), last=int(got["last"]))
        for key, value in vals.items():
            if value != exp[key]:
                errors.append(f"#{i} {key}: got {value} want {exp[key]}")

    tp = [int(r["time_ns"]) for r in actual if int(r["phase"]) == 0]
    gaps = [tp[i] - tp[i - 1] for i in range(1, len(tp))]
    bad_gaps = [g for g in gaps if g != 10]
    source = [chroma(r, c) for r in range(64) for c in range(5)]
    legacy = 0
    for p in range(320):
        a = 2 * (p // 2)
        if source[a] != want[p]["cb"] or source[a + 1] != want[p]["cr"]:
            legacy += 1

    stall_lines = ["Stall events: build/stall_events.csv not found"]
    stall_path = ROOT / "build" / "stall_events.csv"
    if stall_path.exists():
        events = list(csv.DictReader(stall_path.open(newline="")))
        input_events = [e for e in events if e["kind"] == "input"]
        output_events = [e for e in events if e["kind"] == "output"]
        input_rows = {}
        for event in input_events:
            row_id = int(event["row"])
            input_rows[row_id] = input_rows.get(row_id, 0) + 1
        mixed_rows = {row: count for row, count in sorted(input_rows.items()) if 100 <= row <= 111}
        stall_lines = [
            f"input_stall_cycles={len(input_events)} output_stall_cycles={len(output_events)}",
            f"input_stall_cycles_on_width_1_5_6_rows={mixed_rows}",
        ]

    lines = [
        "Line chroma expander audit",
        f"records actual={len(actual)} expected={len(want)}",
        f"field mismatches={len(errors)}",
        f"throughput outputs={len(tp)} bad_10ns_gaps={len(bad_gaps)}",
        f"legacy global-parity mismatches={legacy}/320",
        "",
        *stall_lines,
        "",
        "Marker audit:",
    ]
    for row, width in [(0,5),(1,5),(63,5),(100,1),(101,5),(102,6),(200,1),(201,5),(202,6)]:
        rs = [r for r in actual if int(r["row"]) == row]
        lines.append(f"row={row:3d} width={width} n={len(rs)} first={[r['first'] for r in rs]} last={[r['last'] for r in rs]}")
    lines += ["", "First 12 outputs:"]
    for r in actual[:12]:
        lines.append(f"t={r['time_ns']:>5} idx={r['out_index']:>3} r={r['row']:>3} c={r['col']} Y={r['y']} Cb={r['cb']} Cr={r['cr']} F={r['first']} L={r['last']}")
    special = [r for r in actual if int(r["row"]) == 200][0]
    lines += ["", f"Cr-only width-1: {special}"]
    REPORT.write_text(NL.join(lines) + NL, encoding="utf-8")
    print(NL.join(lines))
    if errors or bad_gaps or len(tp) != 320 or legacy != 192 or not stall_path.exists():
        print("AUDIT_FAIL", errors[:10], file=sys.stderr)
        return 1
    print("AUDIT_PASS")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
