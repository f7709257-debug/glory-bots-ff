
"""Self-contained wire helpers shared by the BR / CS match engines and Homer.

The game protocol uses an OICQ-style TEA block cipher (16 rounds, CBC with the
previous plaintext *and* previous ciphertext chained), a 7-bit CRC and
LEB128 / zigzag varints.  These helpers are byte-for-byte compatible with the
reference implementations under ``canonical BR client`` and
``canonical CS client half fixed``.

Nothing in this module performs I/O or imports anything outside the standard
library, so every match module stays importable without a network.
"""
from __future__ import annotations

import struct
from typing import Iterable, Optional

_DELTA = 0x9E3779B9
_ROUNDS = 16
_M32 = 0xFFFFFFFF
_SALT_LEN = 2
_ZERO_LEN = 7
_FIELD_SIZES = {0: 1, 1: 2, 2: 2, 3: 1, 4: 2}


# ---------------------------------------------------------------------------
# TEA (OICQ variant)
# ---------------------------------------------------------------------------

def _tea_enc_block(blk: bytes, k) -> bytes:
    y, z = struct.unpack("<2I", blk)
    s = 0
    for _ in range(_ROUNDS):
        s = (s + _DELTA) & _M32
        y = (y + ((((z << 4) & _M32) + k[0]) ^ (z + s) ^ ((z >> 5) + k[1]))) & _M32
        z = (z + ((((y << 4) & _M32) + k[2]) ^ (y + s) ^ ((y >> 5) + k[3]))) & _M32
    return struct.pack("<2I", y, z)


def _tea_dec_block(blk: bytes, k) -> bytes:
    y, z = struct.unpack("<2I", blk)
    s = (_DELTA << 4) & _M32
    for _ in range(_ROUNDS):
        z = (z - ((((y << 4) & _M32) + k[2]) ^ (y + s) ^ ((y >> 5) + k[3]))) & _M32
        y = (y - ((((z << 4) & _M32) + k[0]) ^ (z + s) ^ ((z >> 5) + k[1]))) & _M32
        s = (s - _DELTA) & _M32
    return struct.pack("<2I", y, z)


def _words(key: bytes):
    return list(struct.unpack("<4I", bytes(key)[:16]))


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _oicq_pad(payload: bytes) -> bytes:
    """[pad_len][0][0][pad bytes][payload][7 zero bytes]."""
    pad_len = (8 - (len(payload) + _SALT_LEN + _ZERO_LEN + 1) % 8) % 8
    return bytes([pad_len, 0, 0]) + bytes(pad_len) + bytes(payload) + bytes(_ZERO_LEN)


def tea_encrypt(data: bytes, key: bytes) -> bytes:
    """Encrypt *data* with the OICQ-style TEA used by every game channel."""
    if not key or len(key) < 16:
        raise ValueError("tea_encrypt requires a 16-byte key")
    k = _words(key)
    plain = _oicq_pad(bytes(data))
    out = bytearray(len(plain))
    iv_p = iv_c = bytes(8)
    for off in range(0, len(plain), 8):
        blk = _xor(plain[off:off + 8], iv_c)
        out[off:off + 8] = _xor(_tea_enc_block(blk, k), iv_p)
        iv_p, iv_c = blk, bytes(out[off:off + 8])
    return bytes(out)


def tea_decrypt(buf: bytes, key: bytes) -> Optional[bytes]:
    """Reverse :func:`tea_encrypt`; ``None`` on a bad CRC/pad/length."""
    if not key or len(key) < 16 or len(buf) < 16 or len(buf) % 8:
        return None
    k = _words(key)
    pad = _tea_dec_block(buf[0:8], k)[0] & 7
    out_len = len(buf) - pad - 1 - _SALT_LEN - _ZERO_LEN
    if out_len < 0:
        return None
    plain = bytearray(len(buf))
    iv_p = iv_c = bytes(8)
    for off in range(0, len(buf), 8):
        c = buf[off:off + 8]
        blk = _tea_dec_block(_xor(c, iv_p), k)
        plain[off:off + 8] = _xor(blk, iv_c)
        iv_p, iv_c = blk, c
    at = 1 + pad + _SALT_LEN
    if bytes(plain[at + out_len:]) != bytes(_ZERO_LEN):
        return None
    return bytes(plain[at:at + out_len])


# ---------------------------------------------------------------------------
# CRC-7
# ---------------------------------------------------------------------------

def _build_crc7_table():
    table = []
    for b in range(256):
        c = 0
        for i in range(8):
            top = ((c >> 6) & 1) ^ ((b >> (7 - i)) & 1)
            c = (c << 1) & 0x7F
            if top:
                c ^= 0x09
        table.append(c)
    return table


_CRC7 = _build_crc7_table()


def crc7_byte(crc: int, b: int) -> int:
    return _CRC7[((crc << 1) ^ b) & 0xFF]


def crc7_u16(crc: int, v: int) -> int:
    return crc7_byte(crc7_byte(crc, v & 0xFF), (v >> 8) & 0xFF)


def crc7_buf(crc: int, data: bytes) -> int:
    for b in data:
        crc = _CRC7[((crc << 1) ^ b) & 0xFF]
    return crc


# ---------------------------------------------------------------------------
# Varints / zigzag
# ---------------------------------------------------------------------------

def uleb_encode(n: int) -> bytes:
    n &= 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def zigzag_encode(n: int) -> bytes:
    n = int(n)
    return uleb_encode((n << 1) ^ (n >> 63))


def zigzag_decode(n: int) -> int:
    return (n >> 1) ^ -(n & 1)


def read_varint(data: bytes, p: int):
    v = i = 0
    while True:
        c = data[p + i]
        v |= (c & 0x7F) << (7 * i)
        i += 1
        if not c & 0x80:
            return v, p + i


def put_varint(out: bytearray, v: int) -> None:
    v = int(v)
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)


def put_zigvarint(out: bytearray, v: int) -> None:
    put_varint(out, (int(v) << 1) ^ (int(v) >> 63))


def put_string(out: bytearray, s: str) -> None:
    raw = str(s).encode("utf-8")
    put_zigvarint(out, len(raw))
    out += raw


# ---------------------------------------------------------------------------
# Shared header encoder
# ---------------------------------------------------------------------------

def encode_header(layout: Iterable[int], so: int, cmd: int, oid: Optional[int],
                  flags: int, length: int, k: int, v80: int) -> bytes:
    """Mask one header using a field-order layout and the key-derived bytes."""
    values = {0: so, 1: cmd, 2: oid if oid is not None else 0,
              3: flags, 4: length}
    out = bytearray()
    for code in layout:
        code = int(code)
        val = int(values.get(code, 0) or 0)
        if _FIELD_SIZES.get(code, 1) == 1:
            out.append((val & 0xFF) ^ k)
        else:
            v = ((val & 0xFFFF) ^ v80) & 0xFFFF
            out += struct.pack("<H", v)
    return bytes(out)


def parse_layout(mask) -> list:
    """Accept a digit string or a sequence of field ids."""
    if isinstance(mask, str):
        return [int(c) for c in mask.strip() if c.isdigit()]
    return [int(c) for c in mask]


def layouts_from_mask(mask) -> tuple:
    """Return (full_layout, non-RUDP layout) for a CS-style mask."""
    ru = parse_layout(mask)
    nr = [c for c in ru if c != 2]
    return ru, nr


# ---------------------------------------------------------------------------
# Small logging adapter (log may be a plain callable or (level, message))
# ---------------------------------------------------------------------------

def call_log(log, message: str, level: str = "info") -> None:
    """Best-effort logging that tolerates the common logger signatures."""
    if not callable(log):
        return
    attempts = (
        lambda: log(message, level),
        lambda: log(level, message),
        lambda: log(message),
    )
    for attempt in attempts:
        try:
            attempt()
            return
        except TypeError:
            continue
        except Exception:
            return

