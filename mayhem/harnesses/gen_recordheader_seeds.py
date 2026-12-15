#!/usr/bin/env python3
"""Generate seeds for fuzz_recordheader: SDRangel .wav recordings with an auxi chunk, a plain PCM .wav and .sdriq headers.

Usage: gen_recordheader_seeds.py <mayhem dir>
"""
import os
import struct
import sys
import zlib


def wav(sdrangel=True, channels=2, bits=16, rate=48000, freq=145000000, nsamples=16):
    fmt = struct.pack("<HHIIHH", 1, channels, rate, rate * channels * bits // 8, channels * bits // 8, bits)
    chunks = b"fmt " + struct.pack("<I", len(fmt)) + fmt
    if sdrangel:
        st = struct.pack("<8H", 2024, 1, 1, 1, 12, 0, 0, 0)
        auxi = st + st + struct.pack("<9I", freq, rate, 0, 0, 0, 0, 0, 0, 0) + b"\x00" * 96
        chunks += b"auxi" + struct.pack("<I", len(auxi)) + auxi
        info = b"INFO" + b"ISFT" + struct.pack("<I", 12) + b"SDRangel 7\x00\x00"
        chunks += b"LIST" + struct.pack("<I", len(info)) + info
    data = b"\x01\x00\xff\xff" * nsamples
    chunks += b"data" + struct.pack("<I", len(data)) + data
    return b"RIFF" + struct.pack("<I", 4 + len(chunks)) + b"WAVE" + chunks


def sdriq(rate=96000, freq=435000000, ts=1700000000000, size=16):
    hdr = struct.pack("<IQQII", rate, freq, ts, size, 0)
    return hdr + struct.pack("<I", zlib.crc32(hdr)) + b"\x00\x01" * 32


def main():
    root = sys.argv[1]
    rec_dir = os.path.join(root, "fuzz_recordheader", "testsuite")
    os.makedirs(rec_dir, exist_ok=True)
    recs = {
        "sdrangel_iq16.wav": wav(),
        "sdrangel_iq24.wav": wav(bits=24, freq=7100000),
        "plain_mono.wav": wav(sdrangel=False, channels=1),
        "record.sdriq": sdriq(),
        "record24.sdriq": sdriq(size=24),
    }
    for name, data in recs.items():
        with open(os.path.join(rec_dir, name), "wb") as f:
            f.write(data)


if __name__ == "__main__":
    main()
