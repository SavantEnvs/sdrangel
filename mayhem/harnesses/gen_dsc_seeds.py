#!/usr/bin/env python3
"""Generate fuzz_dsc seeds: real DSC (ITU-R M.493) bit streams, as dscdemodsink.cpp feeds DSCDecoder.

Each message is laid out as the decoder expects it (sdrbase/util/dsc.cpp, DSCDecoder::decodeSymbol and
DSCMessage::decode): DX phasing (125 x6) and RX phasing (111..104) interleaved DX/RX, the message
repeated on both with RX lagging by two symbols, EOS, ECC (XOR of the symbols from the second format
specifier through EOS). Each 10-bit symbol is the 7 information bits LSB first, then the count of
zero bits, MSB first. Seed file: byte 0 = phasing offset (fuzz_dsc.cc), then the bits, MSB first.

Usage: gen_dsc_seeds.py <out dir>
"""
import os
import sys

EOS, REQ, ACK = 127, 117, 122


def digits(s):
    """Decimal digit string (even length) -> DSC symbols, two digits per symbol."""
    return [int(s[i:i + 2]) for i in range(0, len(s), 2)]


def message(body, eos):
    """Format specifier (twice) + body + EOS + ECC."""
    msg = [body[0]] + body + [eos]
    ecc = 0
    for s in msg[1:]:
        ecc ^= s
    return msg + [ecc]


def stream(msg, offset):
    """Interleaved DX/RX symbol stream; the decoder starts after the first 10 - offset phasing symbols
    when offset != 0 (DSCDecoder::init), or right at the first DX message symbol when offset == 0."""
    eos = msg[-2]
    dx = [125] * 6 + msg + [eos, eos]
    rx = [111, 110, 109, 108, 107, 106, 105, 104] + msg
    out = []
    for i in range(max(len(dx), len(rx))):
        out.append(dx[i] if i < len(dx) else eos)
        out.append(rx[i] if i < len(rx) else eos)
    # out[0..2] = 125 111 125 is what the demod sink detects before calling init(offset);
    # out[3 + 9 - offset .. 11] are checked as phasing; out[12] is the first DX message symbol.
    start = 12 - offset if offset else 12
    return out[start:]


def encode(symbols):
    bits = []
    for s in symbols:
        for i in range(7):
            bits.append((s >> i) & 1)
        zeros = 7 - bin(s).count("1")
        for i in (2, 1, 0):
            bits.append((zeros >> i) & 1)
    while len(bits) % 8:
        bits.append(0)
    return bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8))


SELF = digits("2320001230")      # MMSI 232000123 + trailing 0
OTHER = digits("2350099990")
NO_FREQ = [126, 126, 126]

MESSAGES = {
    # Distress alert: nature (sinking), position, time, subsequent comms (F3E/G3E).
    "distress_alert": message([112] + SELF + [105] + digits("0512300145") + digits("1234") + [100], EOS),
    # Routine selective call, F3E/G3E all modes, no frequency information.
    "selective_routine": message([120] + OTHER + [100] + SELF + [100, 126] + NO_FREQ + NO_FREQ, REQ),
    # All ships safety call on 2182 kHz (frequency digits 002182 -> 00 21 82) and channel 16 (390016).
    "allships_safety": message([116, 108] + SELF + [100, 126] + digits("002182") + digits("390016"), EOS),
    # Geographic area urgency call (NW sector) with a position.
    "geographic_urgency": message([102] + digits("1501000510") + [110] + SELF + [109, 126]
                                  + [55] + digits("23000145"), EOS),
    # Distress acknowledgement for all ships: distress id, time, subsequent comms.
    "distress_ack": message([116, 112] + SELF + [110] + OTHER + digits("8888") + [100], EOS),
    # Automatic (PSTN) call with frequency and an odd-length phone number.
    "automatic_call": message([123] + OTHER + [100] + SELF + [100, 126] + digits("40218200")[:4]
                              + [105] + digits("0441234567"), ACK),
}


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for name, msg in MESSAGES.items():
        for offset in (0, 9):
            with open(os.path.join(out, f"{name}_off{offset}.bin"), "wb") as f:
                f.write(bytes([offset]) + encode(stream(msg, offset)))
    # Two messages back to back (the harness re-inits after each, like the sink).
    with open(os.path.join(out, "two_messages_off9.bin"), "wb") as f:
        f.write(bytes([9]) + encode(stream(MESSAGES["selective_routine"], 9)
                                    + stream(MESSAGES["distress_alert"], 9)))


if __name__ == "__main__":
    main()
