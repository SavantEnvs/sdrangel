#!/usr/bin/env python3
"""Generate fuzz_bgl seeds: section-based BGL files with a waypoint section (FSX/P3D 0x22 records and
MSFS 2024 0x108 records), laid out as sdrbase/util/bglwaypointreader.cpp reads them.

Usage: gen_bgl_seeds.py <out dir>
"""
import os
import struct
import sys

MAGIC1, MAGIC2, HEADER = 0x19920201, 0x08051803, 0x38


def icao(ident, shift):
    value = 0
    for ch in ident:
        value = value * 38 + (ord(ch) - ord("0") + 2 if ch.isdigit() else ord(ch) - ord("A") + 12)
    return value << shift


def lon(deg):
    return int(round((deg + 180.0) * (3.0 * 0x10000000) / 360.0))


def lat(deg):
    return int(round((90.0 - deg) * (2.0 * 0x10000000) / 180.0))


def record(ident, la, lo, msfs2024=False, wtype=2, airways=b""):
    if msfs2024:
        body = struct.pack("<BBiifQII", wtype, 0, lon(lo), lat(la), -1.5, icao(ident, 6), 0x123, 0)
        rtype = 0x108
    else:
        body = struct.pack("<BBiifII", wtype, len(airways) // 20, lon(lo), lat(la), 2.0, icao(ident, 5), 0x456)
        rtype = 0x22
    body += airways
    return struct.pack("<HI", rtype, 6 + len(body)) + body


def bgl(records, extra_section=True):
    sections = [(0x22, 0, 1)]
    if extra_section:
        sections.insert(0, (0x03, 0, 0))   # an airport section the reader skips
    table_off = HEADER
    sub_off = table_off + 20 * len(sections)
    rec_off = sub_off + 16
    data = b"".join(records)
    out = struct.pack("<IIIIII", MAGIC1, HEADER, 0x12345678, 0x01D9ABCD, MAGIC2, len(sections))
    out += b"\x00" * (HEADER - len(out))
    for stype, flag, count in sections:
        if stype == 0x22:
            out += struct.pack("<IIIII", stype, flag, count, sub_off, 16)
        else:
            out += struct.pack("<IIIII", stype, flag, 0, 0, 0)
    out += struct.pack("<iiii", 0x2B4, len(records), rec_off, len(data))
    return out + data


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    airway = struct.pack("<IIIff", 0x11, icao("UL9", 5), icao("BIGNO", 5), 10000.0, 30000.0)
    seeds = {
        "fsx_waypoints.bgl": bgl([record("BIGNO", 51.5, -0.5), record("NPOLE", 90.0, 0.0),
                                  record("AB123", -33.9, 151.2, airways=airway)]),
        "msfs2024_waypoints.bgl": bgl([record("WPTNAME1", 47.45, 8.56, msfs2024=True),
                                       record("KJFK1", 40.64, -73.78, msfs2024=True)], extra_section=False),
        "mixed.bgl": bgl([record("ALPHA", 10.0, 20.0), record("BRAVO2", -10.0, -20.0, msfs2024=True)]),
    }
    for name, data in seeds.items():
        with open(os.path.join(out, name), "wb") as f:
            f.write(data)


if __name__ == "__main__":
    main()
