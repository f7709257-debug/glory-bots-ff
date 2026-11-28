
"""Per-account TCP gateway to the game's functional (squad) server.

This module is intentionally instance-scoped: one :class:`GameGateway` per account.
The TCP startup / keepalive / packet reader and the team packet builders follow
the **normal** CS Glory reference (``canonical CS client`` ONLY).  In
particular the canonical client forces client version ``1.134.14`` for team
packets and never hex-decodes protobuf *string* fields.

No module-level mutable state is kept.  All callbacks are stored on the instance.
"""
from __future__ import annotations

import asyncio
import socket
import time
from typing import Any, Callable, Iterable, Optional

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from squad_worker import config

try:  # Agent 1 owns protocol/; fall back only for isolated imports.
    from squad_worker.protocol import crypto as _proto_crypto
except Exception:  # pragma: no cover - protocol package always present in production
    _proto_crypto = None  # type: ignore[assignment]

try:
    from squad_worker.protocol import starconfig as _starconfig
except Exception:  # pragma: no cover
    _starconfig = None  # type: ignore[assignment]

try:
    from squad_worker.protocol.pb import StartMatch_pb2 as _StartMatch_pb2
except Exception:  # pragma: no cover - optional protobuf patching
    _StartMatch_pb2 = None  # type: ignore[assignment]

try:
    from squad_worker.protocol.pb import thunderFF_pb2 as _ThunderFF_pb2
except Exception:  # pragma: no cover - optional protobuf patching
    _ThunderFF_pb2 = None  # type: ignore[assignment]


# --------------------------------------------------------------------------- #
# Bounded networking constants (seconds)
# --------------------------------------------------------------------------- #
CONNECT_TIMEOUT = 8.0
DRAIN_TIMEOUT = 3.0
KEEPALIVE_INTERVAL = 5.0
CLOSE_TIMEOUT = 1.5
READ_CHUNK = 8192

# Canonical ``FORCED_CLIENT_VERSION`` (canonical CS client:162,1368).  It is
# used for team builders and is the fallback for every region, not just IND.
CANONICAL_CLIENT_VERSION = "1.134.14"

# Raw solo start-matchmaking payloads, copied verbatim from normal CS Glory
# (canonical CS client:1690 BR, 1715-1750 CS).  The CS payload is sent as-is;
# the canonical CS builder does not patch region or version into it.
_BR_SOLO_HEX = (
    "0314000001e0a8c1becfcdd1a311df1b23e218f8b6ae1df958f76dfeb6bfd0399d153d1f9687174c189de3900d11f3eb8fd92cd831c482b06adec14632935703a0423b76051274d67f1381e5794cc6256079d1514ad9f9fa864733257d8e5910e9ba2f048dbe5008ba23d7e4db609ceb46ab823a50a15d0692d44c73d1f6c8e9ee33462952f2685ef8b32faea409a9b61ea091f3a36a727773dbb8316c01dfa6512dbe5b3a3ce6c8310783386c9c70c8fe143f6bc39854fdd1fffd157e52ef006a9e1e944b252a0072154aa34a45b7a5f080d7043eaf0ec6dd884b62b906781cdecca9d49f50f521c4a57dcefc4e5c274f242dcad6489dae6795c2173803fb1d343f64d47699164508e95709a43f018efca4eab791ff4010aab17d1926f7d5e11983249879940d90d5f257ad66dc0e193716addb278510de0afa48825d24ec20724382d731a2f2258ace8a4e614bfb620dc90ee9c3a87e5deaed1d44efdb561e320bc9faab91aea632d060f4ffa268067ab588edd6342c086059accb30d036b3cf766858f54b434d446935912e0e9c21b7e22ace9f17852366bd2390988f82545239e54baafcfd7bcd75d8a69a327019f8b608d80a49cbb6a65b31eec3fcab74afee3da4a9d59e367edd3f32d8eb0b8b516bcfbc1e104bd8c8bda5b76f8e5190ec1898d004dc"
)

_CS_SOLO_HEX = (
    "080112960b0a0101100f3a0a0a04494443311a0242443a0a0a04494443321a0242443a0a0a0449444333"
    "1a02424440014a0901090a0b1219202729580162a70a0a80013038464241333342343332324443323230"
    "323033323030313232323130303031303038453030303330303841303032344235383634394234313330"
    "324437423434363736323531343030303130343037653061306438343830653734386333663661613034"
    "39643430303030303066663038306130353031636163666131366410c6011ab9037e585c541303054d51"
    "000b5c545102560057050309525a0852070853030057550101545600000b051204014f7d5c4045491a05"
    "1d04191009034c01567c77025a6842627e7a63494477675b79770e7708647b007c7c081302447b5d6351"
    "74567c4f7f677f76565074744c5a7b515c5a5b515063450812535f5d4c1e63791d754541044c646a6640"
    "014346504b594564134b7849470b6c7e7d5b466a1e46090d11040249085950785761007e7e45067e410f"
    "5e0066567e427f520502734b000c130a494502601c5362621e6a0b71426f5a405343795a49197b1a5a48"
    "40790c13034c197349517642174051597f5c6f4342435e5a030008644a05435c790e1b084c606973791e"
    "40646217505d687b484c7f707a185269057943400005081302004d0700640a007370405d714943584261"
    "057a6655016c70797c6a7f7c0c16034f701a015563610475431b015e0558670553401a5a037413771b66"
    "000f160549564a7f50477b697304606c0541696876046346561e464a047f74750c1300054d4477051350"
    "59437e5579435e65674a434500074a7b0240597c4f700d12054e5a4746597b5e5f5b704250405c1e6474"
    "5041537b61451a08616a440522047b5f5d5d300c3a1a1101404b4202020201041511647b7163746e7c5b"
    "57725d5550534207312e3133322e38480650015ab105036262535136334c707a475133416456324b796f"
    "566c6646484e4861775a57523441737574496d41506233706a4666667465554a722b7a58592b466f2f43"
    "2f58304b526636765a7631747943545a6e77314f7a307a7a554532636561556f61552b41483563492b42"
    "4a6d4234556d654b54776f4c34656569657a5345536c79332b6a627163486b4f4156456a4b2b634c4776"
    "3141652b68773749586f4e785137344d55716f544b4450557a4971564e584c4635337641775636706f68"
    "4c47345738387a5132627739466773496a564a4b6a48397538796e55354f51305746632f434b764c2b6b"
    "31617a2b6977576e34397044386c4b775253453846714b6d6c5061395963474e456b646d55562f55446d"
    "643045334d74516c353230567a332b4c55754765344b5136653148336f69466f5647615058417a4a7547"
    "4c6b62734a48412b537676504d4144416842676a502b364f6f49362b31445a594664644371736a675467"
    "62436c5674555a466156726a3130617377584b793674436550373535396757444b65586c617074536949"
    "5a73636d3376667051467165436252316c552f686639495163313634594d373553695a6765346979516c"
    "36514933434571556e754a4b426e635855523739303635654951624674377773546b6f6737384552786e"
    "6f4c484756392b59336662656d50316e4a3650385252394f673532587746706f3759646265556a685466"
    "6c4c4c6a415a782b4a696375694a2f685234652f676c7674553533585849374a37346254377067776137"
    "7054766a66514b696530516a79654b466f72794b6255354f46386771616a333464435961626933545470"
    "4339435838326f36653462742f704a4a4458643855796a6757393075692b695a56434c70394477526173"
    "7a6e7a567858654f37346174644138714956477943524239467145575a77384b755a536339593da20105"
    "080310e802a201050804108703a201050805109c01a20105081d10cc01a2010408161076a20105080e10"
    "8b01a201020815"
)


# --------------------------------------------------------------------------- #
# Small, dependency-free protobuf helpers (old protobuf_decoder is not allowed)
# --------------------------------------------------------------------------- #
def _decode_varint(data: bytes, offset: int) -> tuple[Optional[int], int]:
    result = 0
    shift = 0
    while offset < len(data):
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, offset
        shift += 7
        if shift > 63:
            break
    return None, offset


def decode_protobuf_dict(data: bytes) -> dict[str, dict]:
    """Minimal stand-in for ``protobuf_decoder.Parser`` used by the old scripts.

    Returns a dict keyed by *string* field numbers with ``{"data": ...}``
    wrappers, which is the shape the old match/team extraction code expects.
    """
    out: dict[str, dict] = {}
    offset = 0
    total = len(data)
    while offset < total:
        header, offset = _decode_varint(data, offset)
        if header is None:
            break
        field = header >> 3
        wire = header & 0x07
        key = str(field)
        if wire == 0:
            value, offset = _decode_varint(data, offset)
            if value is None:
                break
            out[key] = {"wire_type": "varint", "data": value}
        elif wire == 2:
            length, offset = _decode_varint(data, offset)
            if length is None or length < 0 or offset + length > total:
                break
            chunk = data[offset:offset + length]
            offset += length
            text: Optional[str] = None
            try:
                candidate = chunk.decode("utf-8")
                if all(ch.isprintable() or ch in "\r\n\t" for ch in candidate):
                    text = candidate
            except UnicodeDecodeError:
                pass
            if text is not None:
                out[key] = {"wire_type": "string", "data": text}
            else:
                nested = decode_protobuf_dict(chunk)
                out[key] = {
                    "wire_type": "length_delimited",
                    "data": nested if nested else chunk.hex(),
                }
        elif wire == 1:
            if offset + 8 > total:
                break
            out[key] = {
                "wire_type": "fixed64",
                "data": int.from_bytes(data[offset:offset + 8], "little"),
            }
            offset += 8
        elif wire == 5:
            if offset + 4 > total:
                break
            out[key] = {
                "wire_type": "fixed32",
                "data": int.from_bytes(data[offset:offset + 4], "little"),
            }
            offset += 4
        else:
            # Groups are not used by the squad/match packets we parse.
            break
    return out


def _field(container: Any, key: Any) -> Any:
    if not isinstance(container, dict):
        return None
    value = container.get(key) if key in container else container.get(str(key))
    if isinstance(value, dict) and "data" in value:
        return value["data"]
    return value


def _decode_candidates(raw: bytes) -> list[dict]:
    """Try the payload offsets seen in the old readers (5 / 6 / 4 / 10)."""
    candidates: list[dict] = []
    for offset in (5, 6, 4, 2, 10, 0):
        if offset >= len(raw):
            continue
        try:
            decoded = decode_protobuf_dict(bytes(raw[offset:]))
        except Exception:
            continue
        if decoded:
            candidates.append(decoded)
    return candidates


def _as_bytes(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    text = str(value or "").strip()
    if not text:
        return b""
    try:
        return bytes.fromhex(text)
    except ValueError:
        return text.encode("utf-8")


def parse_match_packet(raw: bytes, region: str = "IND") -> Optional[dict]:
    """Extract the canonical ``0300`` match-found frame.

    Normal CS Glory ignores short ``0300`` frames (``10 < length < 30``) and
    only treats ``packet_length >= 300`` as match-found, decoding exactly
    ``hex_data[10:]`` (byte offset 5) with no offset guessing
    (app.py:2935-2961).  Anything else stays on the genuine-failure path.
    """
    if bytes(raw[:2]) != b"\x03\x00" or len(raw) < 300:
        return None
    try:
        parsed = decode_protobuf_dict(bytes(raw[5:]))
    except Exception:
        return None
    if not parsed:
        return None

    rf5 = _field(parsed, "5")
    if not isinstance(rf5, dict):
        return None
    server = _field(rf5, "2") or ""
    udp_key = _as_bytes(_field(rf5, "3"))
    token = _field(rf5, "4") or ""
    code = _field(rf5, "42") or _field(parsed, "42") or ""
    try:
        match_id = int(_field(rf5, "1") or 0)
    except (TypeError, ValueError):
        match_id = 0
    try:
        mode = int(_field(rf5, "7") or 1)
    except (TypeError, ValueError):
        mode = 1
    try:
        match_mode = int(_field(rf5, "8") or config.resolve_match_mode(mode))
    except (TypeError, ValueError):
        match_mode = config.resolve_match_mode(mode)

    ip = ""
    port = 0
    server_text = str(server or "").strip()
    if ":" in server_text:
        host, _, port_text = server_text.rpartition(":")
        ip = host.strip()
        try:
            port = int(port_text.strip())
        except ValueError:
            port = 0

    code_str = str(code or "").strip()
    mask = [int(ch) for ch in code_str if ch.isdigit()]
    info = {
        "ip": ip,
        "port": port,
        "token": str(token or "").strip(),
        "key": udp_key,
        "mask": mask,
        "match_id": match_id,
        "mode": mode,
        "match_mode": match_mode,
        "region": str(region or "IND").upper(),
        "code": code_str,
    }
    if not (info["token"] and info["key"] and info["code"]):
        return None
    return info


def _decode_team_candidates(raw: bytes) -> list[dict]:
    """Decode inbound ``0500`` frames exactly like normal CS Glory.

    The canonical squad handler strips the 5-byte frame and decodes
    ``raw[5:]`` (app.py:2885-2891) with no offset guessing or scoring -- the
    scoring in ``_process_social_packet`` is only for ``0600`` friend packets.
    Fallback offsets are tried only if that exact payload yields nothing.
    """
    for offset in (5, 6, 10, 8, 4, 0):
        if offset >= len(raw):
            continue
        try:
            decoded = decode_protobuf_dict(bytes(raw[offset:]))
        except Exception:
            continue
        if decoded:
            return [decoded]
    return []


def parse_team_packet(raw: bytes, own_account_id: Any = None) -> dict:
    """Parse a canonical inbound ``0500`` squad packet.

    Mirrors ``canonical CS client:2885-2919``: only ``0500`` frames count,
    team code comes from fields 11/5/1/3 (exactly 7 digits), ``group_id`` from
    field 8 (a 20-40 character string), and member ids from fields
    1/2/3/4/6/7/13/15/20 (6-15 digits, own id excluded).  Outgoing prefixes
    ``0515``/``0519`` are never treated as inbound squad echoes.
    """
    result: dict[str, Any] = {"team_code": None, "group_id": None, "uids": []}
    if len(raw) <= 10 or bytes(raw[:2]) != b"\x05\x00":
        return result
    decoded_list = _decode_team_candidates(raw)
    if not decoded_list:
        return result
    decoded = decoded_list[0]
    f5 = _field(decoded, "5")
    if not isinstance(f5, dict):
        f5 = decoded
    for candidate in (f5, decoded):
        if result["team_code"]:
            break
        for key in (11, 5, 1, 3):
            value = _field(candidate, key)
            if value is not None and str(value).isdigit() and len(str(value)) == 7:
                result["team_code"] = str(value)
                break
    group_id = _field(f5, "8") or _field(decoded, "8")
    if isinstance(group_id, str) and 20 <= len(group_id) <= 40:
        result["group_id"] = group_id
    own = str(own_account_id) if own_account_id is not None else ""
    seen: set[str] = set()
    for candidate in (f5, decoded):
        for key in (1, 2, 3, 4, 6, 7, 13, 15, 20):
            value = _field(candidate, key)
            text = str(value) if value is not None else ""
            if not text.isdigit() or not (6 <= len(text) <= 15):
                continue
            if text == own or text in seen:
                continue
            seen.add(text)
            result["uids"].append(text)
    return result


# --------------------------------------------------------------------------- #
# Local fallbacks for protocol helpers (used only if Agent 1's package is absent)
# --------------------------------------------------------------------------- #
def _encode_varint(value: int) -> bytes:
    out = bytearray()
    value &= 0xFFFFFFFFFFFFFFFF
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _fallback_create_proto(fields: dict) -> bytes:
    packet = bytearray()

    def add(field: Any, wire: int, payload: bytes) -> None:
        packet.extend(_encode_varint((int(field) << 3) | wire))
        packet.extend(payload)

    for field, value in fields.items():
        if isinstance(value, dict):
            add(field, 2, _encode_varint(len(_fallback_create_proto(value))) + _fallback_create_proto(value))
        elif isinstance(value, (list, tuple)):
            for item in value:
                if isinstance(item, dict):
                    encoded = _fallback_create_proto(item)
                    add(field, 2, _encode_varint(len(encoded)) + encoded)
                elif isinstance(item, bool):
                    add(field, 0, _encode_varint(1 if item else 0))
                elif isinstance(item, int):
                    add(field, 0, _encode_varint(item))
                else:
                    encoded = bytes(item) if isinstance(item, (bytes, bytearray)) else str(item).encode("utf-8")
                    add(field, 2, _encode_varint(len(encoded)) + encoded)
        elif isinstance(value, bool):
            add(field, 0, _encode_varint(1 if value else 0))
        elif isinstance(value, int):
            add(field, 0, _encode_varint(value))
        else:
            encoded = bytes(value) if isinstance(value, (bytes, bytearray)) else str(value).encode("utf-8")
            add(field, 2, _encode_varint(len(encoded)) + encoded)
    return bytes(packet)


def _create_proto(fields: dict) -> bytes:
    if _proto_crypto is not None and hasattr(_proto_crypto, "create_proto"):
        return bytes(_proto_crypto.create_proto(fields))
    return _fallback_create_proto(fields)


def _aes_encrypt(payload: bytes, key: bytes, iv: bytes) -> bytes:
    if len(key) != 16 or len(iv) != 16:
        raise ValueError("gateway key/iv must be 16 bytes")
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(payload, AES.block_size))


def _seal_packet(proto_hex: str, prefix: str, key: bytes, iv: bytes) -> bytes:
    """Build ``prefix + length + AES(proto)`` exactly like the old create_packet."""
    if _proto_crypto is not None and hasattr(_proto_crypto, "create_packet"):
        try:
            return bytes(_proto_crypto.create_packet(proto_hex, prefix, key, iv))
        except Exception:
            pass
    encrypted = _aes_encrypt(bytes.fromhex(proto_hex), key, iv).hex()
    length_hex = f"{len(encrypted) // 2:08x}"
    total_pad = max(0, 12 - len(prefix) - len(length_hex))
    return bytes.fromhex(prefix + ("0" * total_pad) + length_hex + encrypted)


def _normalise_region(region: Any) -> str:
    text = str(region or "").strip().upper()
    return text or "IND"


def _prefixes(region: str) -> dict[str, str]:
    """Prefixes used by the CS Glory gateway.

    Startup/keepalive and solo matchmaking are region-aware, exactly like the
    old clients.  The **team** protocol is not: CS Glory's ``create_team``,
    ``team_fresh``, ``invite_player_in_team``, ``accept_team_invite`` and
    ``start_match_team`` all seal with ``0515``, while ``ready_for_game`` uses
    ``0519``.  Using a region-derived squad prefix (e.g. ``0514`` for IND)
    makes the server accept the connection but never deliver invites, which is
    why peers came online and the team never formed.
    """
    r = _normalise_region(region)
    prefixes = {
        "online": "7215",
        "chat": "8115",
        "keepalive": "0215",
        "match": "0315",
        "squad": "0515",
        "ready": "0519",
    }
    if r in ("BD", "ID"):
        prefixes.update({"online": "7219", "chat": "8119", "keepalive": "0219", "match": "0319"})
    elif r == "IND":
        prefixes.update({"online": "7214", "chat": "8114", "keepalive": "0214", "match": "0314"})
    return prefixes


def _client_version(region: str, override: Any = None) -> str:
    """Canonical forced version, with an explicit ad override only.

    Normal CS Glory sets ``FORCED_CLIENT_VERSION = "1.134.14"`` for every
    region (app.py:162,1368,3223).  The region registry is deliberately NOT
    consulted here: its 1.132.12 fallback for non-IND accounts produces team
    packets the server rejects.
    """
    if override:
        return str(override)
    return CANONICAL_CLIENT_VERSION


def _region_bytes(region: str) -> bytes:
    """Encode a region label as UTF-8 bytes for protobuf string fields.

    The shared protobuf encoder may hex-decode plain strings that happen to be
    valid hex (e.g. ``"BD"`` -> ``b"\\xbd"``, which reads back as ``"bd"``).
    Passing explicit bytes keeps region labels intact on the wire in every
    region, including BD.
    """
    return str(region or "").encode("utf-8")


def _text_bytes(value: Any) -> bytes:
    """Encode a protobuf *string* field as ASCII/UTF-8 bytes, never as hex.

    Canonical ``create_proto`` (canonical CS client:686-688,712-713) always
    UTF-8-encodes strings.  Team packets carry several hex-looking strings
    (device blobs and ``group_id``); they must reach the wire as text even if
    the shared encoder hex-decodes string values.
    """
    return str(value if value is not None else "").encode("utf-8")


def _coerce_key(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)) and len(value) == 16:
        return bytes(value)
    if isinstance(value, str):
        try:
            raw = bytes.fromhex(value.strip())
            if len(raw) == 16:
                return raw
        except ValueError:
            pass
        raw = value.encode("utf-8")
        if len(raw) == 16:
            return raw
    return b""


def _iter_addresses(addrs: Any) -> Iterable[tuple[str, int]]:
    """Yield every usable ``host:port`` from a string, list or address dict."""
    if isinstance(addrs, (list, tuple)):
        candidates: Iterable[Any] = addrs
    elif isinstance(addrs, str):
        candidates = [part.strip() for part in addrs.split(",") if part.strip()]
    elif isinstance(addrs, dict):
        candidates = [addrs.get("ip") or addrs.get("host")]
    else:
        candidates = []
    for candidate in candidates:
        text = str(candidate or "").strip()
        if not text or ":" not in text:
            continue
        host, _, port_text = text.rpartition(":")
        try:
            yield host.strip(), int(port_text.strip())
        except ValueError:
            continue


def _pick_address(addrs: Any) -> tuple[str, int]:
    """Return the first usable address (kept for callers that need one)."""
    for pair in _iter_addresses(addrs):
        return pair
    raise ValueError(f"no usable functional address in {addrs!r}")


def _optimize_tcp_socket(sock: Any) -> None:
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 131072)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
    except Exception:
        pass


# --------------------------------------------------------------------------- #
# Gateway
# --------------------------------------------------------------------------- #
class GameGateway:
    """One account's functional-server TCP connection plus packet builders."""

    def __init__(
        self,
        ad: dict,
        log: Optional[Callable[..., None]] = None,
        region: Optional[str] = None,
        fallback_addrs: Any = None,
    ):
        self.ad: dict = dict(ad or {})
        self.fallback_addrs = fallback_addrs
        self.chosen_addr: Optional[str] = None
        self.log = log
        if region is not None:
            # An explicit region comes from squads.region and always wins over
            # a stale account label or a server/JWT hint carried on the ad.
            chosen = _normalise_region(region)
            observed = _normalise_region(self.ad.get("region"))
            if observed and observed != chosen:
                self._log(
                    f"[REGION] squad={self.ad.get('squad_id') or '-'} "
                    f"chosen={chosen} observed={observed} source=gateway corrected",
                    "warning",
                )
            hint = _normalise_region(self.ad.get("server_region_hint"))
            if hint and hint != chosen:
                self._log(
                    f"[REGION] squad={self.ad.get('squad_id') or '-'} "
                    f"chosen={chosen} server_hint={hint} ignored",
                    "warning",
                )
            self.ad["region"] = chosen
        self.region = _normalise_region(self.ad.get("region"))
        self._prefix = _prefixes(self.region)
        self.client_version = _client_version(self.region, self.ad.get("client_version"))
        self.key = _coerce_key(self.ad.get("aes_ak"))
        self.iv = _coerce_key(self.ad.get("iv_i"))
        if not self.key and _proto_crypto is not None:
            self.key = _coerce_key(getattr(_proto_crypto, "AES_KEY", b""))
        if not self.iv and _proto_crypto is not None:
            self.iv = _coerce_key(getattr(_proto_crypto, "AES_IV", b""))
        self.account_id = self._coerce_account_id(self.ad.get("account_id"))
        self.token = str(self.ad.get("token") or "")
        try:
            self.server_time = int(self.ad.get("server_time") or time.time())
        except (TypeError, ValueError):
            self.server_time = int(time.time())

        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None
        self.connected = False
        self.match_info: dict = {}

        # Reader-stop diagnostics.  Canonical CS Glory has NO expected socket
        # transition after READY/START: the same TCP gateway must stay open
        # until the ``0300`` match-found frame arrives.  Any EOF before that
        # frame is a genuine connection failure, so only the error text is
        # recorded here; no "graceful EOF" marker is exposed to the pipeline.
        self.reader_error: Optional[str] = None

        self._packet_callbacks: list[Callable[[bytes], Any]] = []
        self._match_callbacks: list[Callable[[dict], Any]] = []
        self._read_task: Optional[asyncio.Task] = None
        self._ka_task: Optional[asyncio.Task] = None
        self._connect_lock = asyncio.Lock()
        self._send_lock = asyncio.Lock()
        self._closed = False
        self._last_match_code: Optional[str] = None

    # ------------------------------------------------------------------ utils
    @staticmethod
    def _coerce_account_id(value: Any) -> int:
        try:
            return int(str(value).strip())
        except (TypeError, ValueError):
            return 0

    def is_connected(self) -> bool:
        return bool(self.connected and not self._closed)

    def _log(self, message: str, level: str = "info") -> None:
        if not callable(self.log):
            return
        try:
            self.log(message, level)
        except TypeError:
            try:
                self.log(message)
            except Exception:
                pass
        except Exception:
            pass

    # --------------------------------------------------------------- callback
    def on_packet(self, callback: Callable[[bytes], Any]) -> None:
        """Register a raw-packet callback (``callback(raw_bytes)``)."""
        if callable(callback) and callback not in self._packet_callbacks:
            self._packet_callbacks.append(callback)

    def remove_on_packet(self, callback: Callable[[bytes], Any]) -> None:
        try:
            self._packet_callbacks.remove(callback)
        except ValueError:
            pass

    def on_match_found(self, callback: Callable[[dict], Any]) -> None:
        """Register a callback invoked once per match-found notification."""
        if callable(callback) and callback not in self._match_callbacks:
            self._match_callbacks.append(callback)

    def remove_match_found_callback(self, callback: Callable[[dict], Any]) -> None:
        try:
            self._match_callbacks.remove(callback)
        except ValueError:
            pass

    # ------------------------------------------------------------ packet I/O
    async def _open_transport(self) -> tuple[Any, Any, str]:
        """Open a fresh functional TCP socket without starting background tasks.

        Every fresh gateway connection uses this exact startup path (resolve ->
        connect -> optimize -> OnLine -> keepalive).  The account's own
        functional address is tried first; same-region fallbacks from squad
        mates are tried only if it fails, and the first working address is
        remembered on ``self.ad`` / ``chosen_addr``.  No separate matchmaking
        socket exists in normal CS Glory: the match-found ``0300`` frame arrives
        on this same gateway reader, which must stay open until it is received.
        """
        pairs: list[tuple[str, int]] = []
        seen: set[tuple[str, int]] = set()
        candidates = list(_iter_addresses(self.ad.get("functional_addrs")))
        candidates += list(_iter_addresses(self.fallback_addrs))
        for pair in candidates:
            if pair in seen:
                continue
            seen.add(pair)
            pairs.append(pair)
        if not pairs:
            raise ValueError(
                f"no usable functional address in {self.ad.get('functional_addrs')!r}"
            )

        last_error: Optional[BaseException] = None
        for host, port in pairs:
            try:
                reader, writer, endpoint = await self._connect_endpoint(host, port)
            except Exception as exc:
                last_error = exc
                self._log(
                    f"[GW] endpoint {host}:{port} failed: "
                    f"{type(exc).__name__}: {exc}",
                    "warning",
                )
                continue
            chosen = f"{host}:{port}"
            self.ad["functional_addrs"] = chosen
            self.chosen_addr = chosen
            return reader, writer, endpoint
        if last_error is not None:
            raise last_error
        raise ConnectionError("no functional address available")

    async def _connect_endpoint(
        self, host: str, port: int
    ) -> tuple[Any, Any, str]:
        """Resolve and connect one endpoint, with an endpoint-specific error."""
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(host, port, type=socket.SOCK_STREAM),
                timeout=CONNECT_TIMEOUT,
            )
        except asyncio.TimeoutError as exc:
            raise TimeoutError(
                f"DNS timeout for {host}:{port} ({CONNECT_TIMEOUT}s)"
            ) from exc
        if not infos:
            raise ConnectionError(f"DNS failed for {host}:{port}")
        resolved_ip = infos[0][4][0]
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(resolved_ip, port), timeout=CONNECT_TIMEOUT
            )
        except asyncio.TimeoutError as exc:
            raise TimeoutError(
                f"TCP connect timeout for {resolved_ip}:{port} ({CONNECT_TIMEOUT}s)"
            ) from exc
        sock = writer.get_extra_info("socket")
        if sock is not None:
            _optimize_tcp_socket(sock)
        return reader, writer, f"{resolved_ip}:{port}"

    async def _install_transport(self, reader: Any, writer: Any) -> None:
        """Activate a fresh socket and replay OnLine + keepalive on it."""
        self.reader = reader
        self.writer = writer
        self.connected = True
        self.reader_error = None
        startup = self._startup_packet(typ="OnLine")
        if not await self.send(bytes.fromhex(startup)):
            raise ConnectionError("startup packet failed")
        await self.send(self._keepalive_bytes())

    async def connect(self) -> bool:
        """Open the TCP gateway, send the OnLine startup and start keepalive."""
        if self.connected or self._closed:
            return self.connected
        async with self._connect_lock:
            if self.connected or self._closed:
                return self.connected
            try:
                reader, writer, endpoint = await self._open_transport()
                await self._install_transport(reader, writer)
                self.match_info = {}
                self._last_match_code = None
                self.reader_error = None
                self._ka_task = asyncio.create_task(self._keepalive_loop())
                self._read_task = asyncio.create_task(self._reader_loop())
                self._log(
                    f"[GW] gateway connected account_id={self.account_id} region={self.region} "
                    f"{endpoint}",
                    "info",
                )
                return True
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._log(f"[GW] gateway connect failed: {type(exc).__name__}: {exc}", "error")
                await self.close()
                return False

    async def reconnect(self) -> bool:
        """Open a fresh socket after a peer dropped mid-handshake.

        :meth:`connect` deliberately short-circuits when ``connected`` or
        ``_closed`` is already set.  That is correct for startup but wrong for
        a squad member whose TCP session died while the CS Glory
        create/fresh/invite/accept handshake was in flight: the stale flag
        would make the coordinator believe the peer recovered while every
        team packet keep failing to send.  Reset the connection state, stop the
        old reader/keepalive tasks, and dial again so the handshake can resume.
        """
        for task in (self._ka_task, self._read_task):
            if task is not None and not task.done():
                task.cancel()
        for task in (self._ka_task, self._read_task):
            if task is None:
                continue
            try:
                await asyncio.wait_for(task, timeout=CLOSE_TIMEOUT)
            except (asyncio.CancelledError, asyncio.TimeoutError):
                pass
            except Exception:
                pass
        writer = self.writer
        self.writer = None
        self.reader = None
        self.connected = False
        self._closed = False
        if writer is not None:
            try:
                if not writer.is_closing():
                    writer.close()
            except Exception:
                pass
        return await self.connect()

    def _startup_packet(self, typ: str = "OnLine") -> str:
        """Ported from ``build_tcp_startup_packet`` (OnLine / ChaT)."""
        uid_hex = f"{self.account_id:016x}"
        ts_hex = f"{self.server_time:08x}"
        encrypted = _aes_encrypt(self.token.encode("utf-8"), self.key, self.iv).hex()
        enc_len = f"{len(encrypted) // 2:08x}"
        if typ.upper() == "ONLINE":
            return f"{self._prefix['online']}{uid_hex}{ts_hex}00000000{enc_len}{encrypted}"
        return f"{self._prefix['chat']}{uid_hex}{ts_hex}{enc_len}{encrypted}"

    def _keepalive_bytes(self) -> bytes:
        return bytes.fromhex(self._prefix["keepalive"])

    async def _keepalive_loop(self) -> None:
        try:
            while not self._closed and self.connected:
                await asyncio.sleep(KEEPALIVE_INTERVAL)
                if not self.connected or self.writer is None or self.writer.is_closing():
                    break
                await self.send(self._keepalive_bytes())
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._log(f"[GW] gateway keepalive stopped: {exc}", "warning")

    async def _reader_loop(self) -> None:
        try:
            while not self._closed and self.reader is not None:
                try:
                    data = await asyncio.wait_for(
                        self.reader.read(READ_CHUNK), timeout=config.TCP_READ_TIMEOUT
                    )
                except asyncio.TimeoutError:
                    continue
                if not data:
                    # Canonical normal CS Glory has NO expected post-START
                    # socket transition.  The same TCP gateway must stay open
                    # until the 0300 match-found frame arrives; EOF before that
                    # frame is a real connection failure (app.py:2880, 3014).
                    self.reader_error = (
                        "ConnectionError: gateway socket closed before match-found"
                    )
                    raise ConnectionError("gateway socket closed before match-found")
                self._dispatch(bytes(data))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.reader_error = f"{type(exc).__name__}: {exc}"
            self._log(
                f"[GW] gateway reader stopped: {type(exc).__name__}: {exc}", "warning"
            )
        finally:
            self.connected = False

    def _dispatch(self, raw: bytes) -> None:
        for callback in list(self._packet_callbacks):
            try:
                callback(raw)
            except Exception as exc:
                self._log(f"[GW] gateway packet callback error: {type(exc).__name__}: {exc}", "warning")
        self._maybe_match_found(raw)

    def _maybe_match_found(self, raw: bytes) -> None:
        info = parse_match_packet(raw, region=self.region)
        if info is None:
            return
        code = info.get("code") or ""
        if code and code == self._last_match_code:
            return
        self._last_match_code = code or None
        self.match_info = info
        self._log(
            f"[MATCH] match found ip={info['ip']} port={info['port']} mode={info['mode']} "
            f"code={info['code']}",
            "info",
        )
        for callback in list(self._match_callbacks):
            try:
                callback(dict(info))
            except Exception as exc:
                self._log(f"[GW] gateway match callback error: {type(exc).__name__}: {exc}", "warning")

    async def send(self, packet: bytes) -> bool:
        """Write one framed packet with a bounded drain."""
        if self._closed or not self.connected or self.writer is None or self.writer.is_closing():
            return False
        async with self._send_lock:
            try:
                self.writer.write(bytes(packet))
                await asyncio.wait_for(self.writer.drain(), timeout=DRAIN_TIMEOUT)
                return True
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._log(f"[GW] gateway send failed: {type(exc).__name__}: {exc}", "warning")
                return False

    async def close(self) -> None:
        """Cancel background tasks and close the socket; idempotent."""
        self._closed = True
        self.connected = False
        for task in (self._ka_task, self._read_task):
            if task is not None and not task.done():
                task.cancel()
        for task in (self._ka_task, self._read_task):
            if task is None:
                continue
            try:
                await asyncio.wait_for(task, timeout=CLOSE_TIMEOUT)
            except (asyncio.CancelledError, asyncio.TimeoutError):
                pass
            except Exception:
                pass
        self._ka_task = None
        self._read_task = None
        writer = self.writer
        self.writer = None
        self.reader = None
        if writer is not None:
            try:
                if not writer.is_closing():
                    writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=CLOSE_TIMEOUT)
            except (asyncio.CancelledError, asyncio.TimeoutError):
                pass
            except Exception:
                pass

    # -------------------------------------------------------- packet builders
    def _build(self, fields: dict, kind: str = "squad") -> bytes:
        prefix = self._prefix[kind] if kind in self._prefix else self._prefix["squad"]
        return _seal_packet(_create_proto(fields).hex(), prefix, self.key, self.iv)

    def create_team(self, mode_id: int, match_mode: Optional[int] = None) -> bytes:
        """Create a squad. ``mode_id``: 1 = BR, 15 = CS (never hardcoded).

        Protobuf field ``2.9`` is ``match_mode``: 1 = casual, 2 = BR Ranked,
        6 = CS Ranked.  It is derived from ``mode_id`` unless a mod client
        needs an explicit override.
        """
        ranked_mode = (
            int(match_mode) if match_mode is not None
            else config.resolve_match_mode(mode_id)
        )
        fields = {
            1: 1,
            2: {
                2: bytes.fromhex("01"),
                3: int(mode_id),
                4: 3,
                5: _text_bytes("en"),
                8: {1: _text_bytes("IDC3"), 2: 123, 3: _region_bytes(self.region)},
                9: ranked_mode,
                10: bytes.fromhex("01090a0b1219202729"),
                11: 2,
                13: 1,
                14: {
                    1: _text_bytes(
                        "08FBA33B4BABE2790205390333330000009700050092005F72697EB2134DCBB246762514"
                        "2201040e38e848dc0e748c3f6aa04d81000000ff1113090dcacfa16d"
                    ),
                    2: 478,
                    3: _text_bytes("7e585d55"),
                    4: _text_bytes("y[Z]"),
                    6: 12,
                    7: _text_bytes("15686677735a7506101c"),
                    8: _text_bytes(self.client_version),
                    9: 3,
                    10: 1,
                    11: _text_bytes("03626253513637754174"),
                },
                19: 329,
                21: bytes.fromhex("374f521955"),
                24: {1: 21},
                27: _text_bytes("a_6534489873065906362"),
            },
        }
        return self._build(fields, "squad")

    def team_fresh(self, account_id: int) -> bytes:
        return self._build({1: 72, 2: {1: int(account_id)}}, "squad")

    def invite(self, target_uid: int) -> bytes:
        fields = {1: 2, 2: {1: int(target_uid), 2: _region_bytes(self.region), 4: 1}}
        return self._build(fields, "squad")

    def accept_invite(self, inviter_uid: int, group_id: Any) -> bytes:
        fields = {
            1: 4,
            2: {
                1: int(inviter_uid),
                3: int(inviter_uid),
                4: bytes.fromhex("0107090a0b120f19202729"),
                8: 1,
                9: {
                    1: _text_bytes(
                        "08FBA33B0522052002041B0222220007000C00010004000547E265AE108077954676251"
                        "4110104076fa2e8770e748c3f6a68ed75000000ff08080500cacfa16d"
                    ),
                    2: 235,
                    3: {14: 80, 11: 86},
                    4: _text_bytes("{Y\\R"),
                    6: 13,
                    7: {2: 4},
                    8: _text_bytes(self.client_version),
                    9: 2,
                    10: 1,
                    11: _text_bytes("0362625351"),
                },
                # Canonical sends the group token as an ASCII string; hex-like
                # group ids must never be decoded into raw bytes here.
                10: _text_bytes(group_id),
                11: {1: _text_bytes("IDC3"), 2: 107, 3: _region_bytes(self.region)},
                13: _text_bytes("en"),
                16: _text_bytes("374f5219"),
                20: {1: 21},
                23: _text_bytes("a_6534489873065906362"),
                24: _text_bytes("https://dl-sg-production.freefiremobile.com/"),
                27: {1: 2, 2: 4},
            },
        }
        return self._build(fields, "squad")

    def ready(self, uid: int) -> bytes:
        # CS Glory's ready_for_game() is the one team packet sealed as 0519.
        return self._build({1: 15, 2: {1: int(uid), 2: 1}}, "ready")

    def start_match(self, account_id: int) -> bytes:
        fields = {
            1: 9,
            2: {1: int(account_id), 7: {1: _text_bytes("IDC3"), 2: 410, 3: _region_bytes(self.region)}},
        }
        # Canonical CS Glory keeps the same TCP gateway open after START until
        # the 0300 match-found frame arrives.  Building this packet therefore
        # does NOT mark any "expected EOF" state; an EOF remains a real failure.
        return self._build(fields, "squad")

    def start_matchmaking(self, mode: Any) -> bytes:
        """Solo matchmaking packet for ``BR``/``1`` or ``CS``/``15``.

        Normal CS Glory uses ``0314``/``0319``/``0315`` (region-aware) and
        encrypts the captured BR/CS payload verbatim.  The CS payload is NOT
        rewritten with region/version: that is what the canonical client
        sends, and the ``100f`` mode-15 field already selects CS.
        """
        text = str(mode if mode is not None else "BR").strip().upper()
        # Mode ids are canonical: 1 = BR, 15 = CS.  Callers pass either the
        # label or the numeric id; both must select the same payload.
        if text == "15" or text.startswith("CS"):
            raw_hex = _CS_SOLO_HEX
        else:
            raw_hex = self._patch_br_version(_BR_SOLO_HEX)
        encrypted = _aes_encrypt(bytes.fromhex(raw_hex), self.key, self.iv).hex()
        length_hex = f"{len(encrypted) // 2:08x}"
        return bytes.fromhex(self._prefix["match"] + length_hex + encrypted)

    def _patch_br_version(self, raw_hex: str) -> str:
        """Patch region + client version via the copied pb2 module when available."""
        for module, names in (
            (_ThunderFF_pb2, ("StartMatch", "StartUDPMatch")),
            (_StartMatch_pb2, ("StartUDPMatch", "StartMatch")),
        ):
            if module is None:
                continue
            for name in names:
                factory = getattr(module, name, None)
                if factory is None:
                    continue
                try:
                    proto = factory()
                    proto.ParseFromString(bytes.fromhex(raw_hex))
                    if hasattr(proto, "main"):
                        if hasattr(proto.main, "region_list") and len(proto.main.region_list) > 0:
                            proto.main.region_list[0].region = self.region
                            if len(proto.main.region_list) > 1:
                                proto.main.region_list[1].region = self.region
                        if hasattr(proto.main, "client_version"):
                            proto.main.client_version.remote_version = self.client_version
                    return proto.SerializeToString().hex()
                except Exception:
                    continue
        return raw_hex

