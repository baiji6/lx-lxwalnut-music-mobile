"""Portable WNS QQ-TEA/JCE codec, adapted from the local JOOX 10.0.2 codec.

The cryptographic/framing baseline was independently compared with native JOOX
instructions. Karaoke-specific envelope and authentication need separate checks.
No account, application ID, transport or device state is supplied by this module.
"""

import secrets
import struct
from dataclasses import dataclass

MASK = 0xFFFFFFFF
DELTA = 0x9E3779B9


def super_fast_hash(data):
    """FUN_001f2754: little-endian SuperFastHash with signed byte tails."""
    if not data:
        return 0
    value = len(data) & MASK
    offset = 0
    while offset + 4 <= len(data):
        first, second = struct.unpack_from('<HH', data, offset)
        value = (value + first) & MASK
        value = ((value << 16) ^ (second << 11) ^ value) & MASK
        value = (value + (value >> 11)) & MASK
        offset += 4
    remain = len(data) - offset
    if remain == 3:
        value = (value + struct.unpack_from('<H', data, offset)[0]) & MASK
        signed = data[offset + 2] - (256 if data[offset + 2] >= 128 else 0)
        value = (value ^ (value << 16) ^ (signed << 18)) & MASK
        value = (value + (value >> 11)) & MASK
    elif remain == 2:
        value = (value + struct.unpack_from('<H', data, offset)[0]) & MASK
        value = (value ^ (value << 11)) & MASK
        value = (value + (value >> 17)) & MASK
    elif remain == 1:
        signed = data[offset] - (256 if data[offset] >= 128 else 0)
        value = (value + signed) & MASK
        value = (value ^ (value << 10)) & MASK
        value = (value + (value >> 1)) & MASK
    value = (value ^ (value << 3)) & MASK
    value = (value + (value >> 5)) & MASK
    value = (value ^ (value << 2)) & MASK
    value = (value + (value >> 15)) & MASK
    return (value ^ (value << 10)) & MASK


def session_hash(token_buff, qua, base_device_info):
    """Hash full Token.Buff + Qua + base DeviceInfo before socket-info suffixes."""
    if not qua or not base_device_info:
        return 0
    return super_fast_hash(token_buff + qua.encode('utf-8') + base_device_info.encode('utf-8'))


def load_p256_public_key(der):
    """Read SPKI P-256 keys, including OpenSSL's explicit-parameter encoding."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    def children(data):
        values = []
        offset = 0
        while offset < len(data):
            if offset + 2 > len(data):
                raise ValueError('truncated DER')
            tag, length = data[offset:offset + 2]
            offset += 2
            if length & 128:
                size = length & 127
                if not 1 <= size <= 4 or offset + size > len(data):
                    raise ValueError('invalid DER length')
                length = int.from_bytes(data[offset:offset + size], 'big')
                offset += size
            if offset + length > len(data):
                raise ValueError('truncated DER content')
            values.append((tag, data[offset:offset + length]))
            offset += length
        return values

    root = children(der)
    if len(root) != 1 or root[0][0] != 0x30:
        raise ValueError('invalid SPKI sequence')
    spki = children(root[0][1])
    if len(spki) != 2 or spki[0][0] != 0x30 or spki[1][0] != 3:
        raise ValueError('invalid SPKI fields')
    algorithm = children(spki[0][1])
    if len(algorithm) != 2 or algorithm[0] != (6, bytes.fromhex('2a8648ce3d0201')):
        raise ValueError('not an EC public key')
    if algorithm[1][0] == 6:
        if algorithm[1][1] != bytes.fromhex('2a8648ce3d030107'):
            raise ValueError('not P-256')
    elif algorithm[1][0] == 0x30:
        params = children(algorithm[1][1])
        if len(params) not in (5, 6) or [p[0] for p in params[:5]] != [2, 0x30, 0x30, 4, 2]:
            raise ValueError('invalid explicit EC parameters')
        field = children(params[1][1])
        curve = children(params[2][1])
        prime = int('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff', 16)
        order = int('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551', 16)
        coefficient_b = int('5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b', 16)
        generator = ec.derive_private_key(1, ec.SECP256R1()).public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        if (int.from_bytes(params[0][1], 'big') != 1
                or len(field) != 2 or field[0] != (6, bytes.fromhex('2a8648ce3d0101'))
                or field[1][0] != 2 or int.from_bytes(field[1][1], 'big') != prime
                or len(curve) not in (2, 3) or curve[0][0] != 4 or curve[1][0] != 4
                or int.from_bytes(curve[0][1], 'big') != prime - 3
                or int.from_bytes(curve[1][1], 'big') != coefficient_b
                or params[3][1] != generator
                or int.from_bytes(params[4][1], 'big') != order
                or (len(params) == 6 and params[5] != (2, b'\1'))):
            raise ValueError('explicit parameters do not match P-256')
    else:
        raise ValueError('unsupported EC parameters')
    point = spki[1][1]
    if not point or point[0] != 0:
        raise ValueError('invalid SPKI bit string')
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point[1:])


def decode_jce(data, *, max_bytes=1048576, max_depth=32):
    """Decode bounded JCE fields, preserving byte vectors and nested structures."""
    if not isinstance(data, bytes) or len(data) > max_bytes:
        raise ValueError('invalid JCE input or size limit')
    offset = 0

    def take(size):
        nonlocal offset
        if size < 0 or offset + size > len(data):
            raise ValueError('truncated JCE value')
        value = data[offset:offset + size]
        offset += size
        return value

    def field(depth=0, allow_end=False):
        if depth > max_depth:
            raise ValueError('JCE nesting limit')
        head = take(1)[0]
        kind, tag = head & 15, head >> 4
        if tag == 15:
            tag = take(1)[0]
        if kind == 11 and (not allow_end or tag != 0):
            raise ValueError('unexpected JCE struct end')
        if kind <= 5:
            fmt = ['>b', '>h', '>i', '>q', '>f', '>d'][kind]
            value = struct.unpack(fmt, take(struct.calcsize(fmt)))[0]
        elif kind in (6, 7):
            length = take(1)[0] if kind == 6 else struct.unpack('>I', take(4))[0]
            value = take(length).decode('utf-8')
        elif kind in (8, 9):
            count_tag, count, count_kind = field(depth + 1)
            if count_tag != 0 or count_kind not in (0, 1, 2, 3, 12) or not 0 <= count <= len(data) - offset:
                raise ValueError('invalid JCE container size')
            if kind == 8:
                value = {}
                for _ in range(count):
                    key = field(depth + 1)[1]
                    try:
                        if key in value:
                            raise ValueError('duplicate JCE map key')
                        value[key] = field(depth + 1)[1]
                    except TypeError as exc:
                        raise ValueError('unhashable JCE map key') from exc
            else:
                value = [field(depth + 1)[1] for _ in range(count)]
        elif kind == 10:
            value = {}
            while True:
                child_tag, child, child_kind = field(depth + 1, allow_end=True)
                if child_kind == 11:
                    break
                if child_tag in value:
                    raise ValueError('duplicate JCE struct tag')
                value[child_tag] = child
        elif kind in (11, 12):
            value = 0
        elif kind == 13:
            if take(1) != b'\0':
                raise ValueError('invalid JCE simple-list element type')
            length_tag, length, length_kind = field(depth + 1)
            if length_tag != 0 or length_kind not in (0, 1, 2, 3, 12) or length < 0:
                raise ValueError('invalid JCE byte-vector length')
            value = take(length)
        else:
            raise ValueError('unsupported JCE type')
        return tag, value, kind

    result = {}
    while offset < len(data):
        tag, value, kind = field()
        if kind == 11:
            raise ValueError('unexpected JCE struct end')
        if tag in result:
            raise ValueError('duplicate JCE tag')
        result[tag] = value
    return result


def _jce_head(tag, kind):
    if not 0 <= tag <= 255:
        raise ValueError('invalid JCE tag')
    return bytes([(tag << 4) | kind]) if tag < 15 else bytes([0xF0 | kind, tag])


def _jce_int(value, tag=0):
    if value == 0:
        return _jce_head(tag, 12)
    for kind, fmt, bits in [(0, '>b', 8), (1, '>h', 16), (2, '>i', 32), (3, '>q', 64)]:
        if -(1 << (bits - 1)) <= value < (1 << (bits - 1)):
            return _jce_head(tag, kind) + struct.pack(fmt, value)
    raise ValueError('JCE integer out of range')


def _jce_bytes(value, tag):
    return _jce_head(tag, 13) + b'\0' + _jce_int(len(value)) + value


def _jce_string(value, tag):
    raw = value.encode('utf-8')
    return (_jce_head(tag, 6) + bytes([len(raw)]) if len(raw) < 256
            else _jce_head(tag, 7) + struct.pack('>I', len(raw))) + raw


def build_login_no_uin(public_der, nouin_id=''):
    """WnsCmdLoginNoUinReq body, before the enclosing WNS request structure."""
    return _jce_bytes(public_der, 0) + _jce_string(nouin_id, 1)


def build_token_info(token_type, token=b'', extras=None):
    """Native QmfTokenInfo: type, byte token, map<int, bytes>."""
    extras = extras or {}
    entries = b''.join(_jce_int(key, 0) + _jce_bytes(value, 1)
                       for key, value in sorted(extras.items()))
    return (_jce_int(token_type, 0) + _jce_bytes(token, 1)
            + _jce_head(2, 8) + _jce_int(len(extras), 0) + entries)


def build_upstream(*, appid, seq=0, uin=0, qua='', service_cmd='',
                   device_info='', busi_buff=b'', extra=b'', flag=0,
                   session_id=0, uid='', anonymous_id='', traceid='', udid=0,
                   structs=None):
    """Native QmfUpstream layout. Nested overrides are raw JCE struct contents.

    Defaults match zero-initialized native structs, including native-only tag 16.
    This does not select valid login/session values or construct WUP BusiBuff.
    """
    if not 0 <= flag <= MASK or not 0 <= session_id <= MASK:
        raise ValueError('native flag/sessionID are unsigned 32-bit fields')
    nested = {
        6: _jce_int(0) + _jce_bytes(b'', 1) + _jce_head(2, 8) + _jce_int(0),
        7: bytes.fromhex('0c1c2c3d000c'),
        12: bytes.fromhex('0c1c2c'),
        13: bytes.fromhex('0c1c2c3c'),
        16: _jce_int(0) + b''.join(_jce_string('', t) for t in (1, 2, 3)),
    }
    if structs:
        if structs.keys() - nested.keys():
            raise ValueError('unknown nested upstream tag')
        nested.update(structs)
    fields = {
        0: _jce_int(seq, 0), 1: _jce_int(appid, 1), 2: _jce_int(uin, 2),
        3: _jce_string(qua, 3), 4: _jce_string(service_cmd, 4),
        5: _jce_string(device_info, 5), 8: _jce_bytes(busi_buff, 8),
        9: _jce_bytes(extra, 9), 10: _jce_int(flag, 10),
        11: _jce_int(session_id, 11), 14: _jce_string(uid, 14),
        15: _jce_string(anonymous_id, 15), 17: _jce_string(traceid, 17),
        18: _jce_int(udid, 18),
    }
    fields.update({tag: _jce_head(tag, 10) + value + _jce_head(0, 11)
                   for tag, value in nested.items()})
    return b''.join(fields[tag] for tag in sorted(fields))


def _block(data, key, decrypt=False):
    if len(data) != 8 or len(key) != 16:
        raise ValueError('TEA requires an 8-byte block and 16-byte key')
    a, b = struct.unpack('>2I', data)
    k0, k1, k2, k3 = struct.unpack('>4I', key)
    total = (DELTA * 16) & MASK if decrypt else 0
    for _ in range(16):
        if decrypt:
            b = (b - (((a << 4) + k2) ^ (a + total) ^ ((a >> 5) + k3))) & MASK
            a = (a - (((b << 4) + k0) ^ (b + total) ^ ((b >> 5) + k1))) & MASK
            total = (total - DELTA) & MASK
        else:
            total = (total + DELTA) & MASK
            a = (a + (((b << 4) + k0) ^ (b + total) ^ ((b >> 5) + k1))) & MASK
            b = (b + (((a << 4) + k2) ^ (a + total) ^ ((a >> 5) + k3))) & MASK
    return struct.pack('>2I', a, b)


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def encrypt(data, key, randbytes=secrets.token_bytes):
    """QQ-TEA2: random header/padding, two salt bytes, seven zero bytes."""
    padding = (-(len(data) + 10)) & 7
    random = randbytes(padding + 3)
    plain = bytes([(random[0] & 0xF8) | padding]) + random[1:] + data + bytes(7)
    previous_cipher = previous_mixed = bytes(8)
    output = bytearray()
    for offset in range(0, len(plain), 8):
        mixed = _xor(plain[offset:offset + 8], previous_cipher)
        cipher = _xor(_block(mixed, key), previous_mixed)
        output.extend(cipher)
        previous_cipher, previous_mixed = cipher, mixed
    return bytes(output)


def decrypt(data, key):
    if len(data) < 16 or len(data) % 8:
        raise ValueError('invalid QQ-TEA ciphertext length')
    previous_cipher = previous_mixed = bytes(8)
    output = bytearray()
    for offset in range(0, len(data), 8):
        cipher = data[offset:offset + 8]
        mixed = _block(_xor(cipher, previous_mixed), key, True)
        output.extend(_xor(mixed, previous_cipher))
        previous_cipher, previous_mixed = cipher, mixed
    start = (output[0] & 7) + 3
    if start + 7 > len(output) or output[-7:] != bytes(7):
        raise ValueError('invalid QQ-TEA padding or key')
    return bytes(output[start:-7])


def pack_packet(payload, *, appid, version=3, encrypt_type=0, flags=0x1000,
                uin=0, extra=b'', sequence=0,
                key=None, original_length=None):
    """Frame a prepared payload; compression must already agree with flags."""
    if version not in (1, 2, 3) or encrypt_type not in (0, 1, 2):
        raise ValueError('unsupported packet version or encryption type')
    if (not 0 <= appid <= MASK or not 0 <= uin < 2**64
            or not 0 <= flags <= MASK or not 0 <= sequence <= MASK):
        raise ValueError('packet integer out of range')
    if len(extra) > 65535 or (encrypt_type == 0 and extra):
        raise ValueError('invalid packet extension')
    original_length = len(payload) if original_length is None else original_length
    if not 0 <= original_length <= MASK:
        raise ValueError('original length out of range')
    body = payload
    if encrypt_type:
        if key is None:
            if encrypt_type == 1:
                raise ValueError('B2 mode requires a session key')
            key = bytes(16)
        body = encrypt(payload, key)
    extension = extra
    if version >= 2:
        extension += struct.pack('>I', original_length)
    if version >= 3:
        extension += struct.pack('>I', sequence)
    header = struct.pack('>4sIBBIIQH', b'wns\0', 28 + len(extension) + len(body),
                         version, encrypt_type, flags | 0x1000, appid, uin, len(extra))
    return header + extension + body


def unpack_packet(data, *, key=None, max_bytes=1048576):
    """Parse one complete frame; ZSTD is deliberately left to the caller."""
    if len(data) < 28 or len(data) > max_bytes:
        raise ValueError('truncated WNS header')
    magic, size, version, mode, flags, appid, uin, extra_len = struct.unpack_from('>4sIBBIIQH', data)
    if magic != b'wns\0' or size != len(data) or version not in (1, 2, 3):
        raise ValueError('invalid WNS header')
    if mode not in (0, 1, 2) or (mode == 0 and extra_len):
        raise ValueError('invalid WNS encryption mode or extension')
    offset = 28 + extra_len
    end_header = offset + (4 if version >= 2 else 0) + (4 if version >= 3 else 0)
    if end_header > len(data):
        raise ValueError('truncated WNS extension')
    original_length = struct.unpack_from('>I', data, offset)[0] if version >= 2 else None
    sequence = struct.unpack_from('>I', data, offset + 4)[0] if version >= 3 else None
    body = data[end_header:]
    if mode:
        if mode == 2 and key is None:
            key = bytes(16)
        if mode not in (1, 2) or key is None:
            raise ValueError('unsupported encryption mode or missing key')
        body = decrypt(body, key)
    return dict(version=version, encrypt_type=mode, flags=flags, appid=appid,
                uin=uin, extra=data[28:28 + extra_len],
                original_length=original_length, sequence=sequence,
                payload=body)


@dataclass(frozen=True)
class JceStruct:
    """Explicit structure; ordinary dict values encode as JCE maps."""
    fields: dict


def encode_jce(fields, *, max_bytes=1048576, max_depth=32):
    """Encode a tag->value mapping, with bounded nesting and output size.

    Values support int/bool, str, bytes, list/tuple, dict maps and JceStruct.
    None is deliberately unsupported: omit optional fields at the DTO layer.
    """
    def bounded(data):
        if len(data) > max_bytes:
            raise ValueError('JCE output size limit')
        return data

    def structure(mapping, depth):
        if not isinstance(mapping, dict) or any(type(t) is not int for t in mapping):
            raise ValueError('JCE fields require integer tags')
        return bounded(b''.join(value(mapping[t], t, depth) for t in sorted(mapping)))

    def value(item, tag, depth):
        if depth > max_depth:
            raise ValueError('JCE nesting limit')
        if isinstance(item, bool):
            return _jce_int(int(item), tag)
        if isinstance(item, int):
            return _jce_int(item, tag)
        if isinstance(item, str):
            return bounded(_jce_string(item, tag))
        if isinstance(item, bytes):
            return bounded(_jce_bytes(item, tag))
        if isinstance(item, JceStruct):
            return bounded(_jce_head(tag, 10) + structure(item.fields, depth + 1) + _jce_head(0, 11))
        if isinstance(item, (list, tuple)):
            if len(item) > max_bytes:
                raise ValueError('JCE container size limit')
            return bounded(_jce_head(tag, 9) + _jce_int(len(item)) + b''.join(value(v, 0, depth + 1) for v in item))
        if isinstance(item, dict):
            if len(item) > max_bytes:
                raise ValueError('JCE container size limit')
            return bounded(_jce_head(tag, 8) + _jce_int(len(item)) + b''.join(
                value(k, 0, depth + 1) + value(v, 1, depth + 1) for k, v in item.items()))
        raise ValueError('unsupported JCE value')

    return structure(fields, 0)


def build_wup_request(payload, *, name, type_name='', version=2,
                      request_packet=False, servant='', function='', request_id=0,
                      length_prefix=False, wrap_struct=True, packet_struct=False,
                      timeout=0, context=None, status=None, extra_entries=None):
    """Configurable WUP candidate, not a verified Karaoke wire contract.

    v2 uses map<string,map<string,bytes>>, v3 map<string,bytes>. The encoded
    value normally contains a tag-0 struct, as UniAttribute.put(JceStruct) does.
    RequestPacket and its optional 4-byte total length are separate choices.
    extra_entries supplies already-serialized sibling values. For v2 each entry
    is {type_name: encoded_value}; for v3 each is encoded_value bytes.
    For example hostuid is {'string': encode_jce({0: ''})}, not a struct.
    Select parameters from a capture; no business routing is inferred here.
    """
    if version not in (2, 3) or not isinstance(name, str) or not name:
        raise ValueError('invalid WUP version or parameter name')
    if not isinstance(payload, bytes):
        raise ValueError('WUP payload must be bytes')
    if version == 2 and not type_name:
        raise ValueError('WUP v2 requires a type name')
    value = _jce_head(0, 10) + payload + _jce_head(0, 11) if wrap_struct else payload
    parameters = {name: {type_name: value}} if version == 2 else {name: value}
    for entry, encoded_value in (extra_entries or {}).items():
        if not isinstance(entry, str) or not entry or entry in parameters:
            raise ValueError('invalid or duplicate WUP entry name')
        if version == 2:
            if (not isinstance(encoded_value, dict) or not encoded_value
                    or any(not isinstance(k, str) or not k or not isinstance(v, bytes)
                           for k, v in encoded_value.items())):
                raise ValueError('WUP v2 entry requires type-to-bytes map')
        elif not isinstance(encoded_value, bytes):
            raise ValueError('WUP v3 entry requires bytes')
        parameters[entry] = encoded_value
    encoded = encode_jce({0: parameters})
    if request_packet:
        fields = {1: version, 2: 0, 3: 0, 4: request_id, 5: servant,
                  6: function, 7: encoded, 8: timeout,
                  9: context or {}, 10: status or {}}
        encoded = encode_jce({0: JceStruct(fields)} if packet_struct else fields)
    if length_prefix:
        encoded = struct.pack('>I', len(encoded) + 4) + encoded
    return encoded


def unwrap_wup(payload, *, name=None, type_name=None, request_packet=False,
               length_prefix=False, packet_struct=False, unwrap_struct=True):
    """Select one WUP parameter and return its original DTO bytes.

    Selection must be explicit when more than one name/type is present.
    No heuristic unwrapping of arbitrary business data is performed.
    """
    if length_prefix:
        if len(payload) < 4 or struct.unpack_from('>I', payload)[0] != len(payload):
            raise ValueError('WUP length prefix mismatch')
        payload = payload[4:]
    if request_packet:
        packet = decode_jce(payload)
        if packet_struct:
            packet = packet.get(0)
        if not isinstance(packet, dict) or not isinstance(packet.get(7), bytes):
            raise ValueError('invalid WUP RequestPacket')
        payload = packet[7]
    parameters = decode_jce(payload).get(0)
    def select(mapping, key):
        if not isinstance(mapping, dict) or not mapping:
            raise ValueError('invalid WUP parameter map')
        if key is None:
            if len(mapping) != 1:
                raise ValueError('ambiguous WUP parameter map')
            return next(iter(mapping.values()))
        if key not in mapping:
            raise ValueError('WUP parameter not found')
        return mapping[key]
    value = select(parameters, name)
    if isinstance(value, dict):
        value = select(value, type_name)
    if not isinstance(value, bytes):
        raise ValueError('invalid WUP parameter bytes')
    if unwrap_struct:
        decoded = decode_jce(value)
        if not value.startswith(b'\x0a') or not value.endswith(b'\x0b') or set(decoded) != {0} or not isinstance(decoded[0], dict):
            raise ValueError('expected WUP DTO struct')
        return value[1:-1]
    return value
