
"""Protocol primitives for the Glory squad worker.

Pure-Python port of the reusable pieces from ``canonical client`` (app.py,
ffcore.py, ff_udp.py, protoencoder.py and protodecoder.py).  No network access
happens at import time and nothing outside the Python standard library plus
``pycryptodome`` is required.

The public surface is intentionally a superset of the build contract so the
match / gateway / clan modules can import the exact names used by the old code.
"""
from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Any, Dict, Iterable, Optional, Tuple, Union

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# ---------------------------------------------------------------------------
# Constants (protocol constants copied verbatim from the working client)
# ---------------------------------------------------------------------------
AES_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69,
                 117, 104, 54, 37, 90, 99, 94, 56])
AES_IV = bytes([54, 111, 121, 90, 68, 114, 50, 50,
                69, 51, 121, 99, 104, 106, 77, 37])
KEYSTREAM = bytes([
    0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x32, 0x30, 0x31, 0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31,
    0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30,
])
HEX_KEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
API_KEY = HEX_KEY.encode()

GUEST_TOKEN_URL = "https://ffmconnect.live.gop.garenanow.com/oauth/guest/token/grant"
X_GA_SV = "1789534056"
PLAY_VER_FALLBACK = "1.132.1"

BytesLike = Union[bytes, bytearray, str]


def _as_bytes(value: BytesLike) -> bytes:
    """Coerce a *binary* payload to bytes: raw bytes pass through, hex text decodes.

    This helper is for AES keys/IVs, ciphertext and framed hex payloads, where a
    hex-looking string really does mean binary data.  It must NOT be used for
    protobuf fields: protobuf strings are always text on the wire, even when
    they happen to consist only of hex digits (``group_id``, device fingerprints,
    region labels, versions).  See :func:`_pb_wire_bytes` for that path.
    """
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        cleaned = value.replace(" ", "").replace("\n", "").replace("\r", "")
        try:
            return bytes.fromhex(cleaned)
        except ValueError:
            return value.encode("utf-8")
    raise TypeError("expected bytes or hex string, got %r" % type(value))


def _pb_wire_bytes(value: BytesLike) -> bytes:
    """Encode a length-delimited protobuf value like the canonical client.

    ``canonical CS client`` uses ``val.encode('utf-8') if isinstance(val, str)
    else val`` in ``_pb_length``.  In particular it never calls
    ``bytes.fromhex()`` on a string, so ``"7e585d55"`` stays eight ASCII bytes
    instead of becoming four raw bytes.  Numeric fields are unaffected; they are
    encoded by :func:`_pb_varint` in :func:`create_proto`.
    """
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError("expected bytes or str for protobuf field, got %r" % type(value))


# ---------------------------------------------------------------------------
# Signature
# ---------------------------------------------------------------------------
def generate_signature(payload: str) -> str:
    """HMAC-SHA256 over the exact JSON string sent to the GOP endpoint."""
    return hmac.new(API_KEY, str(payload).encode("utf-8"), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------
# Varint / ULEB / zigzag
# ---------------------------------------------------------------------------
def encode_varint(n: int) -> bytes:
    n = int(n)
    if n < 0:
        n &= 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            b |= 0x80
        out.append(b)
        if not n:
            break
    return bytes(out)


# ``uleb_encode`` is the public name used by the contract; they are identical.
uleb_encode = encode_varint


def uleb_decode(data: BytesLike, offset: Optional[int] = None):
    """Decode a ULEB128 varint.

    With one argument returns the integer value.  With an explicit ``offset``
    returns ``(value, new_offset)`` so it can drop into the old varint readers.
    """
    buf = _as_bytes(data)
    pos = int(offset or 0)
    result = 0
    shift = 0
    while pos < len(buf):
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            break
        shift += 7
        if shift > 70:
            raise ValueError("varint too long")
    if offset is None:
        return result
    return result, pos


def decode_varint(data: BytesLike, offset: int = 0) -> Tuple[Optional[int], int]:
    """Old-style helper: always returns ``(value, new_offset)``."""
    try:
        value, pos = uleb_decode(data, offset)
        return value, pos
    except Exception:
        return None, int(offset)


def zigzag_encode(value: int) -> bytes:
    """Signed integer -> zigzag varint bytes (matches the game wire format)."""
    value = int(value)
    z = (value << 1) if value >= 0 else ((-value) << 1) - 1
    return encode_varint(z)


def zigzag_decode(value: Union[int, BytesLike]) -> int:
    """Inverse of :func:`zigzag_encode`.

    Accepts either an already-decoded integer or the raw varint bytes.
    """
    if not isinstance(value, int):
        value = uleb_decode(value)
    return (value >> 1) ^ -(value & 1)


# ---------------------------------------------------------------------------
# Protobuf (hand-rolled; accepts BOTH string and int field keys)
# ---------------------------------------------------------------------------
def _pb_varint(field: int, val: int) -> bytes:
    return encode_varint((int(field) << 3) | 0) + encode_varint(int(val))


def _pb_length(field: int, val: BytesLike) -> bytes:
    # Canonical create_proto() UTF-8-encodes strings here; never hex-decode them.
    enc = _pb_wire_bytes(val)
    return encode_varint((int(field) << 3) | 2) + encode_varint(len(enc)) + enc


def create_proto(fields: Dict[Any, Any]) -> bytes:
    """Encode a dict into protobuf wire bytes.

    Field keys may be ints or numeric strings (old code uses ``"19"`` etc.).
    Nested dicts/lists recurse, bytes and str are length-delimited.
    """
    packet = bytearray()
    if not isinstance(fields, dict):
        return bytes(packet)
    for field, value in fields.items():
        try:
            field = int(field)
        except (TypeError, ValueError):
            continue
        if isinstance(value, dict):
            packet.extend(_pb_length(field, create_proto(value)))
        elif isinstance(value, (list, tuple)):
            for item in value:
                if isinstance(item, dict):
                    packet.extend(_pb_length(field, create_proto(item)))
                elif isinstance(item, str):
                    packet.extend(_pb_length(field, item))
                elif isinstance(item, (bytes, bytearray)):
                    packet.extend(_pb_length(field, bytes(item)))
                elif isinstance(item, bool):
                    packet.extend(_pb_varint(field, 1 if item else 0))
                elif isinstance(item, int):
                    packet.extend(_pb_varint(field, item))
        elif value is None:
            continue
        elif isinstance(value, bool):
            packet.extend(_pb_varint(field, 1 if value else 0))
        elif isinstance(value, int):
            packet.extend(_pb_varint(field, value))
        elif isinstance(value, str):
            packet.extend(_pb_length(field, value))
        elif isinstance(value, (bytes, bytearray)):
            packet.extend(_pb_length(field, bytes(value)))
    return bytes(packet)


# Friendly aliases used by older modules.
create_protobuf_packet = create_proto
fields_to_protobuf = create_proto


def encode_proto_std(fields: Dict[Any, Any]) -> bytes:
    """Encoder used by MajorRegister (sorted keys, no nested messages)."""
    out = bytearray()
    for key in sorted(fields, key=lambda k: int(k)):
        value = fields[key]
        field = int(key)
        if isinstance(value, bool):
            out += _pb_varint(field, int(value))
        elif isinstance(value, int):
            out += _pb_varint(field, value)
        elif isinstance(value, (str, bytes, bytearray)):
            out += _pb_length(field, value)
    return bytes(out)


_encode_proto_std = encode_proto_std


def decode_protobuf_2(data: BytesLike) -> Dict[int, Any]:
    """Minimal protobuf decoder -> ``{field_number: value}``."""
    buf = _as_bytes(data)
    result: Dict[int, Any] = {}
    offset = 0
    length = len(buf)
    while offset < length:
        header, offset = decode_varint(buf, offset)
        if header is None:
            break
        field, wire = header >> 3, header & 0x7
        if wire == 0:
            value, offset = decode_varint(buf, offset)
            if value is not None:
                result[field] = value
        elif wire == 2:
            size, offset = decode_varint(buf, offset)
            if size is None or offset + size > length:
                break
            chunk = buf[offset:offset + int(size)]
            offset += int(size)
            try:
                text = chunk.decode("utf-8")
                result[field] = text if text else chunk.hex()
            except UnicodeDecodeError:
                nested = decode_protobuf_2(chunk)
                result[field] = nested if nested else chunk.hex()
        elif wire == 1:
            offset += 8
        elif wire == 5:
            offset += 4
        elif wire == 3:  # deprecated group start
            offset += 4
        else:
            break
    return result


def extract_raw_fields(data: BytesLike) -> Dict[int, bytes]:
    """Decode length-delimited fields to raw bytes (used for key/IV pairs)."""
    buf = _as_bytes(data)
    result: Dict[int, bytes] = {}
    offset = 0
    length = len(buf)
    while offset < length:
        header, offset = decode_varint(buf, offset)
        if header is None:
            break
        field, wire = header >> 3, header & 0x7
        if wire == 0:
            _, offset = decode_varint(buf, offset)
        elif wire == 2:
            size, offset = decode_varint(buf, offset)
            if size is None or offset + size > length:
                break
            result[field] = buf[offset:offset + int(size)]
            offset += int(size)
        elif wire == 1:
            offset += 8
        elif wire == 5:
            offset += 4
        else:
            break
    return result


def decode_protobuf_dict(data: BytesLike) -> Dict[str, Dict[str, Any]]:
    """Decode into ``{"field": {"wire_type": ..., "data": ...}}`` shape."""
    buf = _as_bytes(data)
    out: Dict[str, Dict[str, Any]] = {}
    offset = 0
    while offset < len(buf):
        header, offset = decode_varint(buf, offset)
        if header is None:
            break
        field, wire = header >> 3, header & 0x7
        if wire == 0:
            value, offset = decode_varint(buf, offset)
            out[str(field)] = {"wire_type": "varint", "data": value}
        elif wire == 2:
            size, offset = decode_varint(buf, offset)
            if size is None or offset + size > len(buf):
                break
            chunk = buf[offset:offset + int(size)]
            offset += int(size)
            try:
                text = chunk.decode("utf-8")
                out[str(field)] = {"wire_type": "string", "data": text}
            except UnicodeDecodeError:
                out[str(field)] = {"wire_type": "bytes", "data": chunk.hex()}
        elif wire == 1:
            out[str(field)] = {"wire_type": "fixed64", "data": buf[offset:offset + 8].hex()}
            offset += 8
        elif wire == 5:
            out[str(field)] = {"wire_type": "fixed32", "data": buf[offset:offset + 4].hex()}
            offset += 4
        else:
            break
    return out


# ---------------------------------------------------------------------------
# AES helpers
# ---------------------------------------------------------------------------
def encrypt_aes(hex_or_bytes: BytesLike) -> bytes:
    """AES-128-CBC + PKCS#7 with the fixed protocol key/IV; returns bytes."""
    plain = _as_bytes(hex_or_bytes)
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(plain, AES.block_size))


def decrypt_aes(data: BytesLike) -> bytes:
    """AES-128-CBC decrypt + unpad; returns bytes."""
    cipher = _as_bytes(data)
    plain = AES.new(AES_KEY, AES.MODE_CBC, AES_IV).decrypt(cipher)
    try:
        return unpad(plain, AES.block_size)
    except ValueError:
        n = plain[-1] if plain else 0
        if 0 < n <= AES.block_size and plain[-n:] == bytes([n]) * n:
            return plain[:-n]
        return plain


def encrypt_aes_hex(hex_or_bytes: BytesLike) -> str:
    """Compatibility helper returning a hex string (old ``encrypt_aes``)."""
    return encrypt_aes(hex_or_bytes).hex()


def decrypt_aes_hex(data: BytesLike) -> str:
    return decrypt_aes(data).hex()


def encrypt_api(plain_hex: BytesLike) -> str:
    """Legacy API helper: hex in -> hex out (fixed key/IV)."""
    return encrypt_aes_hex(plain_hex)


def decrypt_api(cipher_hex: BytesLike) -> str:
    return decrypt_aes_hex(cipher_hex)


def encrypt_packet(plain_hex: BytesLike, key: BytesLike, iv: BytesLike) -> str:
    cipher = AES.new(_as_bytes(key), AES.MODE_CBC, _as_bytes(iv))
    return cipher.encrypt(pad(_as_bytes(plain_hex), AES.block_size)).hex()


def decrypt_packet(packet: BytesLike, key: BytesLike, iv: BytesLike) -> str:
    cipher = AES.new(_as_bytes(key), AES.MODE_CBC, _as_bytes(iv))
    return unpad(cipher.decrypt(_as_bytes(packet)), AES.block_size).hex()


def aes_encrypt(payload: bytes, key: BytesLike, iv: BytesLike) -> bytes:
    return AES.new(_as_bytes(key), AES.MODE_CBC, _as_bytes(iv)).encrypt(
        pad(bytes(payload), AES.block_size)
    )


def aes_decrypt(payload: bytes, key: BytesLike, iv: BytesLike) -> bytes:
    plain = AES.new(_as_bytes(key), AES.MODE_CBC, _as_bytes(iv)).decrypt(bytes(payload))
    return unpad(plain, AES.block_size)


def create_packet(proto_hex: BytesLike, prefix: str, key: BytesLike,
                  iv: BytesLike) -> bytes:
    """Frame an encrypted protobuf packet with the ``prefix + 8-hex length`` header."""
    k = _as_bytes(key)
    v = _as_bytes(iv)
    pk = _as_bytes(proto_hex)
    encrypted = AES.new(k, AES.MODE_CBC, v).encrypt(pad(pk, AES.block_size)).hex()
    length_hex = hex(len(encrypted) // 2)[2:]
    if len(length_hex) % 2:
        length_hex = "0" + length_hex
    prefix = str(prefix)
    pad_len = max(0, 12 - len(prefix) - len(length_hex))
    return bytes.fromhex(prefix + ("0" * pad_len) + length_hex + encrypted)


def _dec_to_hex(n: int) -> str:
    result = hex(int(n))[2:]
    return ("0" + result) if len(result) == 1 else result


def with_header(packet_hex: BytesLike, key: BytesLike, iv: BytesLike,
                prefix: str) -> bytes:
    encrypted = encrypt_packet(packet_hex, key, iv)
    length = _dec_to_hex(len(encrypted) // 2)
    header = str(prefix) + ("0" * (8 - len(length))) + length
    return bytes.fromhex(header + encrypted)


# ---------------------------------------------------------------------------
# TEA (little-endian 16-round block cipher + CBC mode used by the UDP channel)
# ---------------------------------------------------------------------------
DELTA = 0x9E3779B9
ROUNDS = 16
M32 = 0xFFFFFFFF
SALT_LEN = 2
ZERO_LEN = 7


def _tea_enc_block(block: bytes, key_words) -> bytes:
    y, z = struct.unpack("<2I", block)
    s = 0
    for _ in range(ROUNDS):
        s = (s + DELTA) & M32
        y = (y + ((((z << 4) & M32) + key_words[0]) ^ (z + s) ^ ((z >> 5) + key_words[1]))) & M32
        z = (z + ((((y << 4) & M32) + key_words[2]) ^ (y + s) ^ ((y >> 5) + key_words[3]))) & M32
    return struct.pack("<2I", y, z)


def _tea_dec_block(block: bytes, key_words) -> bytes:
    y, z = struct.unpack("<2I", block)
    s = (DELTA << 4) & M32
    for _ in range(ROUNDS):
        z = (z - ((((y << 4) & M32) + key_words[2]) ^ (y + s) ^ ((y >> 5) + key_words[3]))) & M32
        y = (y - ((((z << 4) & M32) + key_words[0]) ^ (z + s) ^ ((z >> 5) + key_words[1]))) & M32
        s = (s - DELTA) & M32
    return struct.pack("<2I", y, z)


def tea_encrypt_len(n: int) -> int:
    total = 1 + SALT_LEN + int(n) + ZERO_LEN
    rem = total % 8
    return total + (8 - rem if rem else 0)


def tea_cbc_encrypt(data: bytes, key: BytesLike,
                    iv: BytesLike = b"\x00" * 8) -> bytes:
    """TEA in CBC mode with the game's 1-byte pad + salt + zero-tail layout."""
    words = list(struct.unpack("<4I", _as_bytes(key)[:16]))
    length = tea_encrypt_len(len(data))
    pad_len = length - (1 + SALT_LEN + len(data) + ZERO_LEN)
    plain = bytearray(length)
    plain[0] = pad_len
    start = 1 + pad_len + SALT_LEN
    plain[start:start + len(data)] = data
    out = bytearray(length)
    prev_plain = bytes(_as_bytes(iv)[:8] or bytes(8))
    prev_cipher = prev_plain
    for off in range(0, length, 8):
        block = bytes(a ^ b for a, b in zip(plain[off:off + 8], prev_cipher))
        cipher = bytes(a ^ b for a, b in zip(_tea_enc_block(block, words), prev_plain))
        out[off:off + 8] = cipher
        prev_plain, prev_cipher = block, cipher
    return bytes(out)


def tea_cbc_decrypt(buf: BytesLike, key: BytesLike,
                    iv: BytesLike = b"\x00" * 8) -> Optional[bytes]:
    data = _as_bytes(buf)
    if len(data) < 16 or len(data) % 8:
        return None
    words = list(struct.unpack("<4I", _as_bytes(key)[:16]))
    plain = bytearray(len(data))
    prev_plain = bytes(_as_bytes(iv)[:8] or bytes(8))
    prev_cipher = prev_plain
    for off in range(0, len(data), 8):
        cipher = data[off:off + 8]
        block_in = bytes(a ^ b for a, b in zip(cipher, prev_plain))
        block = _tea_dec_block(block_in, words)
        plain[off:off + 8] = bytes(a ^ b for a, b in zip(block, prev_cipher))
        prev_plain, prev_cipher = block, cipher
    pad_len = plain[0] & 7
    out_len = len(data) - pad_len - 1 - SALT_LEN - ZERO_LEN
    if out_len < 0:
        return None
    start = 1 + pad_len + SALT_LEN
    if bytes(plain[start + out_len:]) != bytes(ZERO_LEN):
        return None
    return bytes(plain[start:start + out_len])


def tea_enc(data: bytes, key: BytesLike) -> bytes:
    """Default zero-IV TEA encryption used by the RUDP channel."""
    return tea_cbc_encrypt(data, key)


def tea_dec(buf: BytesLike, key: BytesLike) -> Optional[bytes]:
    return tea_cbc_decrypt(buf, key)


# ---------------------------------------------------------------------------
# CRC7
# ---------------------------------------------------------------------------
def _make_crc7_table() -> bytes:
    table = bytearray(256)
    for b in range(256):
        c = 0
        for i in range(8):
            top = ((c >> 6) & 1) ^ ((b >> (7 - i)) & 1)
            c = (c << 1) & 0x7F
            if top:
                c ^= 0x09
        table[b] = c
    return bytes(table)


CRC7_TABLE = _make_crc7_table()
CRC7 = CRC7_TABLE


def crc7_byte(crc: int, b: int) -> int:
    return CRC7_TABLE[((crc << 1) ^ (b & 0xFF)) & 0xFF] & 0x7F


def crc7_u16(crc: int, value: int) -> int:
    return crc7_byte(crc7_byte(crc, value & 0xFF), (value >> 8) & 0xFF)


def crc7_buff(crc_or_data, data: Optional[BytesLike] = None) -> int:
    """CRC7 over bytes.

    Both ``crc7_buff(payload)`` (initial CRC 0) and ``crc7_buff(crc, payload)``
    (running CRC) are accepted.
    """
    if data is None:
        crc, buf = 0, _as_bytes(crc_or_data)
    else:
        crc, buf = int(crc_or_data) & 0x7F, _as_bytes(data)
    for byte in buf:
        crc = CRC7_TABLE[((crc << 1) ^ byte) & 0xFF] & 0x7F
    return crc


def crc7_sync(data: BytesLike) -> int:
    return crc7_buff(data)

