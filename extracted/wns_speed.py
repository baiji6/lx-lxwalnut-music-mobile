import secrets
import struct
from dataclasses import dataclass
MASK = 4294967295
DELTA = 2654435769

def super_fast_hash(data):
    if not data:
        return 0
    value = len(data) & MASK
    offset = 0
    while offset + 4 <= len(data):
        first, second = struct.unpack_from('<HH', data, offset)
        value = value + first & MASK
        value = (value << 16 ^ second << 11 ^ value) & MASK
        value = value + (value >> 11) & MASK
        offset += 4
    remain = len(data) - offset
    if remain == 3:
        value = value + struct.unpack_from('<H', data, offset)[0] & MASK
        signed = data[offset + 2] - (256 if data[offset + 2] >= 128 else 0)
        value = (value ^ value << 16 ^ signed << 18) & MASK
        value = value + (value >> 11) & MASK
    elif remain == 2:
        value = value + struct.unpack_from('<H', data, offset)[0] & MASK
        value = (value ^ value << 11) & MASK
        value = value + (value >> 17) & MASK
    elif remain == 1:
        signed = data[offset] - (256 if data[offset] >= 128 else 0)
        value = value + signed & MASK
        value = (value ^ value << 10) & MASK
        value = value + (value >> 1) & MASK
    value = (value ^ value << 3) & MASK
    value = value + (value >> 5) & MASK
    value = (value ^ value << 2) & MASK
    value = value + (value >> 15) & MASK
    return (value ^ value << 10) & MASK

def session_hash(token_buff, qua, base_device_info):
    if not qua or not base_device_info:
        return 0
    return super_fast_hash(token_buff + qua.encode('utf-8') + base_device_info.encode('utf-8'))

def load_p256_public_key(der):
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
    if len(root) != 1 or root[0][0] != 48:
        raise ValueError('invalid SPKI sequence')
    spki = children(root[0][1])
    if len(spki) != 2 or spki[0][0] != 48 or spki[1][0] != 3:
        raise ValueError('invalid SPKI fields')
    algorithm = children(spki[0][1])
    if len(algorithm) != 2 or algorithm[0] != (6, bytes.fromhex('2a8648ce3d0201')):
        raise ValueError('not an EC public key')
    if algorithm[1][0] == 6:
        if algorithm[1][1] != bytes.fromhex('2a8648ce3d030107'):
            raise ValueError('not P-256')
    elif algorithm[1][0] == 48:
        params = children(algorithm[1][1])
        if len(params) not in (5, 6) or [p[0] for p in params[:5]] != [2, 48, 48, 4, 2]:
            raise ValueError('invalid explicit EC parameters')
        field = children(params[1][1])
        curve = children(params[2][1])
        prime = int('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff', 16)
        order = int('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551', 16)
        coefficient_b = int('5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b', 16)
        generator = ec.derive_private_key(1, ec.SECP256R1()).public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        if int.from_bytes(params[0][1], 'big') != 1 or len(field) != 2 or field[0] != (6, bytes.fromhex('2a8648ce3d0101')) or (field[1][0] != 2) or (int.from_bytes(field[1][1], 'big') != prime) or (len(curve) not in (2, 3)) or (curve[0][0] != 4) or (curve[1][0] != 4) or (int.from_bytes(curve[0][1], 'big') != prime - 3) or (int.from_bytes(curve[1][1], 'big') != coefficient_b) or (params[3][1] != generator) or (int.from_bytes(params[4][1], 'big') != order) or (len(params) == 6 and params[5] != (2, b'\x01')):
            raise ValueError('explicit parameters do not match P-256')
    else:
        raise ValueError('unsupported EC parameters')
    point = spki[1][1]
    if not point or point[0] != 0:
        raise ValueError('invalid SPKI bit string')
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point[1:])

def decode_jce(data, *, max_bytes=1048576, max_depth=32):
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
        kind, tag = (head & 15, head >> 4)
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
            if count_tag != 0 or count_kind not in (0, 1, 2, 3, 12) or (not 0 <= count <= len(data) - offset):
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
            if take(1) != b'\x00':
                raise ValueError('invalid JCE simple-list element type')
            length_tag, length, length_kind = field(depth + 1)
            if length_tag != 0 or length_kind not in (0, 1, 2, 3, 12) or length < 0:
                raise ValueError('invalid JCE byte-vector length')
            value = take(length)
        else:
            raise ValueError('unsupported JCE type')
        return (tag, value, kind)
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
    return bytes([tag << 4 | kind]) if tag < 15 else bytes([240 | kind, tag])

def _jce_int(value, tag=0):
    if value == 0:
        return _jce_head(tag, 12)
    for kind, fmt, bits in [(0, '>b', 8), (1, '>h', 16), (2, '>i', 32), (3, '>q', 64)]:
        if -(1 << bits - 1) <= value < 1 << bits - 1:
            return _jce_head(tag, kind) + struct.pack(fmt, value)
    raise ValueError('JCE integer out of range')

def _jce_bytes(value, tag):
    return _jce_head(tag, 13) + b'\x00' + _jce_int(len(value)) + value

def _jce_string(value, tag):
    raw = value.encode('utf-8')
    return (_jce_head(tag, 6) + bytes([len(raw)]) if len(raw) < 256 else _jce_head(tag, 7) + struct.pack('>I', len(raw))) + raw

def build_login_no_uin(public_der, nouin_id=''):
    return _jce_bytes(public_der, 0) + _jce_string(nouin_id, 1)

def build_token_info(token_type, token=b'', extras=None):
    extras = extras or {}
    entries = b''.join((_jce_int(key, 0) + _jce_bytes(value, 1) for key, value in sorted(extras.items())))
    return _jce_int(token_type, 0) + _jce_bytes(token, 1) + _jce_head(2, 8) + _jce_int(len(extras), 0) + entries

def build_upstream(*, appid, seq=0, uin=0, qua='', service_cmd='', device_info='', busi_buff=b'', extra=b'', flag=0, session_id=0, uid='', anonymous_id='', traceid='', udid=0, structs=None):
    if not 0 <= flag <= MASK or not 0 <= session_id <= MASK:
        raise ValueError('native flag/sessionID are unsigned 32-bit fields')
    nested = {6: _jce_int(0) + _jce_bytes(b'', 1) + _jce_head(2, 8) + _jce_int(0), 7: bytes.fromhex('0c1c2c3d000c'), 12: bytes.fromhex('0c1c2c'), 13: bytes.fromhex('0c1c2c3c'), 16: _jce_int(0) + b''.join((_jce_string('', t) for t in (1, 2, 3)))}
    if structs:
        if structs.keys() - nested.keys():
            raise ValueError('unknown nested upstream tag')
        nested.update(structs)
    fields = {0: _jce_int(seq, 0), 1: _jce_int(appid, 1), 2: _jce_int(uin, 2), 3: _jce_string(qua, 3), 4: _jce_string(service_cmd, 4), 5: _jce_string(device_info, 5), 8: _jce_bytes(busi_buff, 8), 9: _jce_bytes(extra, 9), 10: _jce_int(flag, 10), 11: _jce_int(session_id, 11), 14: _jce_string(uid, 14), 15: _jce_string(anonymous_id, 15), 17: _jce_string(traceid, 17), 18: _jce_int(udid, 18)}
    fields.update({tag: _jce_head(tag, 10) + value + _jce_head(0, 11) for tag, value in nested.items()})
    return b''.join((fields[tag] for tag in sorted(fields)))

def _block(data, key, decrypt=False):
    if len(data) != 8 or len(key) != 16:
        raise ValueError('TEA requires an 8-byte block and 16-byte key')
    a, b = struct.unpack('>2I', data)
    k0, k1, k2, k3 = struct.unpack('>4I', key)
    total = DELTA * 16 & MASK if decrypt else 0
    for _ in range(16):
        if decrypt:
            b = b - ((a << 4) + k2 ^ a + total ^ (a >> 5) + k3) & MASK
            a = a - ((b << 4) + k0 ^ b + total ^ (b >> 5) + k1) & MASK
            total = total - DELTA & MASK
        else:
            total = total + DELTA & MASK
            a = a + ((b << 4) + k0 ^ b + total ^ (b >> 5) + k1) & MASK
            b = b + ((a << 4) + k2 ^ a + total ^ (a >> 5) + k3) & MASK
    return struct.pack('>2I', a, b)

def _xor(a, b):
    return bytes((x ^ y for x, y in zip(a, b, strict=True)))

def encrypt(data, key, randbytes=secrets.token_bytes):
    padding = -(len(data) + 10) & 7
    random = randbytes(padding + 3)
    plain = bytes([random[0] & 248 | padding]) + random[1:] + data + bytes(7)
    previous_cipher = previous_mixed = bytes(8)
    output = bytearray()
    for offset in range(0, len(plain), 8):
        mixed = _xor(plain[offset:offset + 8], previous_cipher)
        cipher = _xor(_block(mixed, key), previous_mixed)
        output.extend(cipher)
        previous_cipher, previous_mixed = (cipher, mixed)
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
        previous_cipher, previous_mixed = (cipher, mixed)
    start = (output[0] & 7) + 3
    if start + 7 > len(output) or output[-7:] != bytes(7):
        raise ValueError('invalid QQ-TEA padding or key')
    return bytes(output[start:-7])

def pack_packet(payload, *, appid, version=3, encrypt_type=0, flags=4096, uin=0, extra=b'', sequence=0, key=None, original_length=None):
    if version not in (1, 2, 3) or encrypt_type not in (0, 1, 2):
        raise ValueError('unsupported packet version or encryption type')
    if not 0 <= appid <= MASK or not 0 <= uin < 2 ** 64 or (not 0 <= flags <= MASK) or (not 0 <= sequence <= MASK):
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
    header = struct.pack('>4sIBBIIQH', b'wns\x00', 28 + len(extension) + len(body), version, encrypt_type, flags | 4096, appid, uin, len(extra))
    return header + extension + body

def unpack_packet(data, *, key=None, max_bytes=1048576):
    if len(data) < 28 or len(data) > max_bytes:
        raise ValueError('truncated WNS header')
    magic, size, version, mode, flags, appid, uin, extra_len = struct.unpack_from('>4sIBBIIQH', data)
    if magic != b'wns\x00' or size != len(data) or version not in (1, 2, 3):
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
    return dict(version=version, encrypt_type=mode, flags=flags, appid=appid, uin=uin, extra=data[28:28 + extra_len], original_length=original_length, sequence=sequence, payload=body)

@dataclass(frozen=True)
class JceStruct:
    fields: dict

def encode_jce(fields, *, max_bytes=1048576, max_depth=32):

    def bounded(data):
        if len(data) > max_bytes:
            raise ValueError('JCE output size limit')
        return data

    def structure(mapping, depth):
        if not isinstance(mapping, dict) or any((type(t) is not int for t in mapping)):
            raise ValueError('JCE fields require integer tags')
        return bounded(b''.join((value(mapping[t], t, depth) for t in sorted(mapping))))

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
            return bounded(_jce_head(tag, 9) + _jce_int(len(item)) + b''.join((value(v, 0, depth + 1) for v in item)))
        if isinstance(item, dict):
            if len(item) > max_bytes:
                raise ValueError('JCE container size limit')
            return bounded(_jce_head(tag, 8) + _jce_int(len(item)) + b''.join((value(k, 0, depth + 1) + value(v, 1, depth + 1) for k, v in item.items())))
        raise ValueError('unsupported JCE value')
    return structure(fields, 0)

def build_wup_request(payload, *, name, type_name='', version=2, request_packet=False, servant='', function='', request_id=0, length_prefix=False, wrap_struct=True, packet_struct=False, timeout=0, context=None, status=None, extra_entries=None):
    if version not in (2, 3) or not isinstance(name, str) or (not name):
        raise ValueError('invalid WUP version or parameter name')
    if not isinstance(payload, bytes):
        raise ValueError('WUP payload must be bytes')
    if version == 2 and (not type_name):
        raise ValueError('WUP v2 requires a type name')
    value = _jce_head(0, 10) + payload + _jce_head(0, 11) if wrap_struct else payload
    parameters = {name: {type_name: value}} if version == 2 else {name: value}
    for entry, encoded_value in (extra_entries or {}).items():
        if not isinstance(entry, str) or not entry or entry in parameters:
            raise ValueError('invalid or duplicate WUP entry name')
        if version == 2:
            if not isinstance(encoded_value, dict) or not encoded_value or any((not isinstance(k, str) or not k or (not isinstance(v, bytes)) for k, v in encoded_value.items())):
                raise ValueError('WUP v2 entry requires type-to-bytes map')
        elif not isinstance(encoded_value, bytes):
            raise ValueError('WUP v3 entry requires bytes')
        parameters[entry] = encoded_value
    encoded = encode_jce({0: parameters})
    if request_packet:
        fields = {1: version, 2: 0, 3: 0, 4: request_id, 5: servant, 6: function, 7: encoded, 8: timeout, 9: context or {}, 10: status or {}}
        encoded = encode_jce({0: JceStruct(fields)} if packet_struct else fields)
    if length_prefix:
        encoded = struct.pack('>I', len(encoded) + 4) + encoded
    return encoded

def unwrap_wup(payload, *, name=None, type_name=None, request_packet=False, length_prefix=False, packet_struct=False, unwrap_struct=True):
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
        if not value.startswith(b'\n') or not value.endswith(b'\x0b') or set(decoded) != {0} or (not isinstance(decoded[0], dict)):
            raise ValueError('expected WUP DTO struct')
        return value[1:-1]
    return value

def _validate(value, java_type, field):
    if java_type in ('int', 'long', 'short', 'byte', 'boolean'):
        if not isinstance(value, int):
            raise ValueError(f'{field} must be an integer')
        bits = {'int': 32, 'long': 64, 'short': 16, 'byte': 8, 'boolean': 1}[java_type]
        if java_type == 'boolean':
            if value not in (0, 1):
                raise ValueError(f'{field} must be boolean')
        elif not -(1 << bits - 1) <= value < 1 << bits - 1:
            raise ValueError(f'{field} outside Java {java_type} range')
    elif java_type == 'java.lang.String' and (not isinstance(value, str)):
        raise ValueError(f'{field} must be text')
    elif java_type == 'byte[]' and (not isinstance(value, bytes)):
        raise ValueError(f'{field} must be bytes')
    elif java_type == 'java.util.ArrayList' and (not isinstance(value, (list, tuple))):
        raise ValueError(f'{field} must be a list')
    elif java_type == 'java.util.Map' and (not isinstance(value, dict)):
        raise ValueError(f'{field} must be a map')

def _build(schema, defaults, overrides):
    unknown = overrides.keys() - schema.keys()
    if unknown:
        raise ValueError(f'unknown DTO fields: {sorted(unknown)}')
    fields = {}
    for name, (tag, kind) in schema.items():
        value = overrides.get(name, defaults.get(name))
        if value is not None:
            _validate(value, kind, name)
            if kind not in ('int', 'long', 'short', 'byte', 'boolean', 'java.lang.String', 'byte[]', 'java.util.ArrayList', 'java.util.Map') and (not isinstance(value, JceStruct)):
                raise ValueError(f'{name} requires JceStruct')
            fields[tag] = value
    return encode_jce(fields)

def _decode(payload, schema, required=()):
    fields = decode_jce(payload)
    missing = set(required) - fields.keys()
    if missing:
        raise ValueError(f'missing required DTO tags: {sorted(missing)}')
    result = {}
    for name, (tag, kind) in schema.items():
        if tag not in fields:
            continue
        value = fields[tag]
        _validate(value, kind, name)
        result[name] = bool(value) if kind == 'boolean' else value
    known_tags = {tag for tag, _ in schema.values()}
    result['_unknown_fields'] = {tag: value for tag, value in fields.items() if tag not in known_tags}
    return result

def build_ksonginfo_request(ksong_mid, **fields):
    if not isinstance(ksong_mid, str) or not ksong_mid:
        raise ValueError('KSong MID must be nonempty text')
    return _build(KSONGINFO_REQ_SCHEMA, KSONGINFO_REQ_DEFAULTS, dict(fields, strKSongMid=ksong_mid))

def build_geturl_request(ksong_mid, open_udid='', **fields):
    if not isinstance(ksong_mid, str) or not ksong_mid:
        raise ValueError('KSong MID must be nonempty text')
    return _build(GETURL_REQ_SCHEMA, GETURL_REQ_DEFAULTS, dict(fields, ksong_mid=ksong_mid, udid=open_udid))

def decode_ksonginfo_response(payload):
    return _decode(payload, KSONGINFO_RSP_SCHEMA)

def decode_geturl_response(payload):
    return _decode(payload, GETURL_RSP_SCHEMA)
KSONGINFO_REQ_SCHEMA = {'strKSongMid': (0, 'java.lang.String'), 'mapContent': (1, 'java.util.Map'), 'iHitedSong': (2, 'int'), 'iNeedChallenge': (3, 'int'), 'strUgcId': (4, 'java.lang.String'), 'bNeedRecNum': (5, 'boolean'), 'uActivityId': (6, 'long'), 'mask': (7, 'int'), 'iNeedPracticeWords': (8, 'int'), 'iNeedBpm': (9, 'int'), 'strCopyUgcId': (10, 'java.lang.String'), 'bHeartChorus': (11, 'boolean'), 'bNeedSongSegment': (12, 'boolean'), 'bNoNeedLyric': (13, 'boolean'), 'source': (14, 'int'), 'iIsQrcLrc': (15, 'int'), 'bKingSong': (16, 'boolean'), 'iVersion': (17, 'int'), 'eScene': (18, 'int'), 'stNeuralAudioCodecAbility': (19, 'proto_neural_audio_codec.NeuralAudioCodecAbility'), 'uContestActivityId': (20, 'long')}
KSONGINFO_REQ_DEFAULTS = {'strKSongMid': '', 'mapContent': None, 'iHitedSong': 0, 'iNeedChallenge': 0, 'strUgcId': '', 'bNeedRecNum': False, 'uActivityId': 0, 'mask': 0, 'iNeedPracticeWords': 0, 'iNeedBpm': 0, 'strCopyUgcId': '', 'bHeartChorus': False, 'bNeedSongSegment': True, 'bNoNeedLyric': False, 'source': 0, 'iIsQrcLrc': 0, 'bKingSong': False, 'iVersion': 0, 'eScene': 0, 'stNeuralAudioCodecAbility': None, 'uContestActivityId': 0}
KSONGINFO_RSP_SCHEMA = {'mapContent': (0, 'java.util.Map'), 'strFileMid': (1, 'java.lang.String'), 'iAdjust': (2, 'int'), 'strKSongMid': (3, 'java.lang.String'), 'iStatus': (4, 'int'), 'iHasCp': (5, 'int'), 'iHasSegment': (6, 'boolean'), 'iSegmentStartMs': (7, 'int'), 'iSegmentEndMs': (8, 'int'), 'lSongMask': (9, 'long'), 'stHcContentPassBack': (10, 'byte[]'), 'strAccompanyFileMid': (11, 'java.lang.String'), 'strSongFileMid': (12, 'java.lang.String'), 'uKSongId': (13, 'long'), 'video_url': (14, 'java.lang.String'), 'video_pic_url': (15, 'java.lang.String'), 'video_scheme_ios': (16, 'java.lang.String'), 'video_scheme_andr': (17, 'java.lang.String'), 'song_url': (18, 'java.lang.String'), 'song_scheme_ios': (19, 'java.lang.String'), 'song_scheme_andr': (20, 'java.lang.String'), 'iChorusVersion': (21, 'int'), 'video_name': (22, 'java.lang.String'), 'strAccompanyFileMd5': (23, 'java.lang.String'), 'strSongFileMd5': (24, 'java.lang.String'), 'iMidiType': (25, 'int'), 'iGetChallenge': (26, 'int'), 'stChallengeInfo': (27, 'proto_ksonginfo.ChallengeInfo'), 'strHqAccompanyFileMid': (28, 'java.lang.String'), 'strHqSongFileMid': (29, 'java.lang.String'), 'strHqAccompanyFileMd5': (30, 'java.lang.String'), 'strHqSongFileMd5': (31, 'java.lang.String'), 'iFileTotalSize': (32, 'int'), 'iHqFileTotalSize': (33, 'int'), 'strMvVid': (34, 'java.lang.String'), 'i480MvSize': (35, 'int'), 'i720MvSize': (36, 'int'), 'i1080MvSize': (37, 'int'), 'iMvType': (38, 'int'), 'iMvHasLyric': (39, 'int'), 'strSingerBigPicIdx': (40, 'java.lang.String'), 'strSingerMid': (41, 'java.lang.String'), 'strKSongName': (42, 'java.lang.String'), 'strAlbumSaleUrl': (43, 'java.lang.String'), 'iRecNum': (44, 'int'), 'mapExt': (45, 'java.util.Map'), 'kuwo_url': (46, 'java.lang.String'), 'kuwo_scheme_ios': (47, 'java.lang.String'), 'kuwo_scheme_and': (48, 'java.lang.String'), 'iDuration': (49, 'int'), 'strSingerName': (50, 'java.lang.String'), 'strReciteOriMid': (51, 'java.lang.String'), 'uSingingAdResId': (52, 'long'), 'uSingingAdActivityId': (53, 'long'), 'strImgMid': (54, 'java.lang.String'), 'strSingerImgMid': (55, 'java.lang.String'), 'iWordCnt': (56, 'int'), 'strMvCoverVid': (57, 'java.lang.String'), 'i480MvCoverSize': (58, 'int'), 'i720MvCoverSize': (59, 'int'), 'i1080MvCoverSize': (60, 'int'), 'iVipStatus': (61, 'int'), 'stRelationInfo': (62, 'proto_ksonginfo.RelationHalfUgcInfo'), 'i480NoAudioMvSize': (63, 'int'), 'i720NoAudioMvSize': (64, 'int'), 'i1080NoAudioMvSize': (65, 'int'), 'i480FhlsSize': (66, 'int'), 'i720FhlsSize': (67, 'int'), 'i1080FhlsSize': (68, 'int'), 'i480NoAudioFhlsSize': (69, 'int'), 'i720NoAudioFhlsSize': (70, 'int'), 'i1080NoAudioFhlsSize': (71, 'int'), 'iTvStatus': (72, 'int'), 'iTvHasCp': (73, 'int'), 'iTvNeedVip': (74, 'int'), 'iTvLimit': (75, 'int'), 'vctPracticeWords': (76, 'java.util.ArrayList'), 'strBpm': (77, 'java.lang.String'), 'stCopyUgcVideoTuneInfo': (78, 'byte[]'), 'stSegmentInfo': (79, 'proto_ksonginfo.SegmentInfoV2'), 'stMultiVersionInfo': (80, 'proto_ksonginfo.MultiVersionInfo'), 'vctHarmony': (81, 'java.util.ArrayList'), 'iVersion': (82, 'int'), 'iType': (83, 'int'), 'abseg': (84, 'proto_ksonginfo.UgcABSegmentInfo'), 'strAlbumMid': (85, 'java.lang.String'), 'strWebHcContentPassBack': (86, 'java.lang.String'), 'ugcRelaygameInfo': (87, 'proto_ksonginfo.UgcRelaygameSeginfo'), 'strMvImageMid': (88, 'java.lang.String'), 'strLargeMvMid': (89, 'java.lang.String'), 'stBgTemplateSet': (93, 'proto_ksonginfo.BgTemplateSet'), 'mapKeyByte': (94, 'java.util.Map'), 'stScorerInfo': (95, 'proto_ksonginfo.ScorerInfo'), 'strKsongPureName': (96, 'java.lang.String'), 'iIsShowRecHcUgc': (97, 'int'), 'iForbiddenShare': (98, 'int'), 'strDifficultyLevelDesc': (99, 'java.lang.String'), 'unDifficultyLevel': (100, 'long'), 'iOriginalId': (101, 'long'), 'stHcScorerInfo': (102, 'proto_ksonginfo.HcScorerInfo'), 'strAvatarEntry': (103, 'java.lang.String'), 'str128kSongFileMd5': (104, 'java.lang.String'), 'iMvHasCaptions': (105, 'int'), 'iSingerType': (106, 'int'), 'iMutiSinger': (107, 'int'), 'vecSeg': (108, 'java.util.ArrayList'), 'stSuperSoundInfo': (109, 'proto_ksonginfo.SuperSoundInfo'), 'strOriginSongMid': (110, 'java.lang.String'), 'stSuperSoundInfoNew': (111, 'proto_ksonginfo.SuperSoundInfoNew'), 'stTrophyScore': (112, 'proto_ksonginfo.TrophyScore'), 'stImmersiveSoundEffectInfo': (114, 'proto_ksonginfo.ImmersiveSoundEffectInfo'), 'lExtraResourceMask': (115, 'long'), 'stNeuralAudioCodecSong': (116, 'proto_neural_audio_codec.NeuralAudioCodecSong'), 'iMvHeight': (117, 'int'), 'iMvWidth': (118, 'int'), 'standardSeg': (119, 'proto_ksonginfo.Segment'), 'uContestNoVipLimit': (120, 'long'), 'iLanguage': (121, 'int'), 'stCalorieInfo': (122, 'proto_ksonginfo.CalorieInfo'), 'vecFullSeg': (123, 'java.util.ArrayList')}
GETURL_REQ_SCHEMA = {'ksong_mid': (0, 'java.lang.String'), 'udid': (1, 'java.lang.String'), 'accompany_filemid': (2, 'java.lang.String'), 'song_filemid': (3, 'java.lang.String'), 'quality': (4, 'int'), 'mv_vid': (5, 'java.lang.String'), 'mv_quality': (6, 'int'), 'iOperator': (7, 'int'), 'iNetType': (8, 'int'), 'iCardType': (9, 'long'), 'mv_file_type': (10, 'int'), 'strEncodeUgcId': (11, 'java.lang.String'), 'vctUgcIdData': (12, 'byte[]'), 'strHQConsumeId': (13, 'java.lang.String'), 'eSourcel': (14, 'int'), 'strAuthToken': (15, 'java.lang.String'), 'mvLowQuality': (16, 'int'), 'uCodecMask': (17, 'long'), 'uNeuralCodecMask': (18, 'long'), 'uTVBackMVID': (20, 'long')}
GETURL_REQ_DEFAULTS = {'ksong_mid': '', 'udid': '', 'accompany_filemid': '', 'song_filemid': '', 'quality': 0, 'mv_vid': '', 'mv_quality': 0, 'iOperator': 0, 'iNetType': 0, 'iCardType': 0, 'mv_file_type': 0, 'strEncodeUgcId': '', 'vctUgcIdData': None, 'strHQConsumeId': '', 'eSourcel': 0, 'strAuthToken': '', 'mvLowQuality': 0, 'uCodecMask': 0, 'uNeuralCodecMask': 0, 'uTVBackMVID': 0}
GETURL_RSP_SCHEMA = {'accompany_url': (0, 'java.lang.String'), 'song_url': (1, 'java.lang.String'), 'ksong_upload_key': (2, 'byte[]'), 'mv_url': (3, 'java.lang.String'), 'iDownloadPolicy': (4, 'int'), 'bIsEncrypted': (5, 'boolean'), 'iTimeoutMs': (6, 'int'), 'vBadCdnList': (7, 'java.util.ArrayList'), 'mvLowbitUrl': (8, 'java.lang.String'), 'vMediaFmtInfo': (9, 'java.util.ArrayList')}
import argparse
import base64
import json
import socket
import struct
import time
import uuid
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, build_opener, ProxyHandler
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
APPID = 1000176
QUA = 'V1_AND_KG_11.4.38_278_73387_X'
MAX_FRAME = 4 * 1024 * 1024

def json_binary(value):
    if isinstance(value, bytes):
        return {'encoding': 'base64', 'data': base64.b64encode(value).decode('ascii')}
    raise TypeError(f'unsupported JSON value: {type(value).__name__}')

class WnsBusinessError(RuntimeError):

    def __init__(self, command, wns_code, business_code):
        self.command, self.wns_code, self.business_code = (command, wns_code, business_code)
        super().__init__(f'{command}: WNS={wns_code}, business={business_code}')

class WnsSpeedClient:

    def __init__(self, host='wns.kg.qq.com', port=443, *, appid=APPID, timeout=12, guid=None, trace=False):
        if not 0 < appid < 2 ** 32 or not 0 < timeout <= 120:
            raise ValueError('invalid AppId or timeout')
        self.host, self.port, self.appid, self.timeout = (host, port, appid, timeout)
        self.guid = guid or uuid.uuid4().hex.upper()
        self._socket = None
        self._sequence = 0
        self._gtkey = self._b2 = None
        self.trace = [] if trace else None
        self.statuses = []

    def __enter__(self):
        if self._socket is not None:
            raise RuntimeError('connection already open')
        self._socket = socket.create_connection((self.host, self.port), self.timeout)
        self._socket.settimeout(self.timeout)
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        if self._socket is not None:
            self._socket.close()
            self._socket = None
        self._gtkey = self._b2 = None

    def _receive_exact(self, size):
        result = bytearray()
        while len(result) < size:
            part = self._socket.recv(size - len(result))
            if not part:
                raise EOFError('server closed in the middle of a WNS frame')
            result.extend(part)
        return bytes(result)

    def _exchange(self, packet, sequence, command):
        if self._socket is None:
            raise RuntimeError('open the client using a with statement')
        started = time.monotonic()
        self._socket.sendall(packet)
        header = self._receive_exact(8)
        length = struct.unpack_from('>I', header, 4)[0]
        if header[:4] != b'wns\x00' or not 28 <= length <= MAX_FRAME:
            raise ValueError('invalid WNS response size or magic')
        raw = header + self._receive_exact(length - 8)
        frame = unpack_packet(raw, key=self._gtkey if raw[9] == 1 else None, max_bytes=MAX_FRAME)
        if frame['appid'] != self.appid or frame['uin'] != 0:
            raise ValueError('response AppId/Uin does not match the anonymous request')
        if frame['sequence'] is not None and frame['sequence'] != sequence:
            raise ValueError('WNS header sequence mismatch')
        if frame['flags'] & 1:
            raise NotImplementedError('compressed WNS frame requires its negotiated compression codec')
        response = decode_jce(frame['payload'], max_bytes=MAX_FRAME)
        if response.get(0) != sequence:
            raise ValueError('QmfDownstream sequence mismatch')
        wns_code, biz_code = (response.get(2), response.get(3))
        self.statuses.append(dict(command=command, sequence=sequence, wns_code=wns_code, business_code=biz_code, response_bytes=len(raw), flags=frame['flags'], encryption=frame['encrypt_type'], elapsed_ms=round((time.monotonic() - started) * 1000, 2)))
        if self.trace is not None:
            self.trace.append(dict(command=command, sequence=sequence, request_base64=base64.b64encode(packet).decode(), response_base64=base64.b64encode(raw).decode()))
        if wns_code != 0 or biz_code != 0:
            raise WnsBusinessError(command, wns_code, biz_code)
        if response.get(4) != command:
            raise ValueError('QmfDownstream service command mismatch')
        return (frame, response)

    def bootstrap(self):
        self._gtkey = self._b2 = None
        private = ec.generate_private_key(ec.SECP256R1())
        public = private.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        self._sequence += 1
        seq = self._sequence
        command = 'wns.loginnouin'
        upstream = build_upstream(appid=self.appid, seq=seq, service_cmd=command, busi_buff=build_login_no_uin(public))
        packet = pack_packet(upstream, appid=self.appid, sequence=seq)
        frame, response = self._exchange(packet, seq, command)
        try:
            metadata = decode_jce(response[6])[0][command]['QMF_SERVICE.WnsCmdLoginNoUinRsp']
            server_der = decode_jce(metadata)[0][0]
            if not isinstance(server_der, bytes):
                raise TypeError('server public key is not a byte vector')
        except (KeyError, TypeError, IndexError) as error:
            raise ValueError('invalid anonymous bootstrap metadata') from error
        shared = private.exchange(ec.ECDH(), load_p256_public_key(server_der))
        session = decode_jce(decrypt(response[5], shared[:16]))
        if not isinstance(session.get(0), bytes) or len(session[0]) != 16:
            raise ValueError('invalid GTKEY_B2')
        if not isinstance(session.get(1), bytes) or not session[1]:
            raise ValueError('missing B2')
        self._gtkey, self._b2 = (session[0], session[1])
        return dict(appid=self.appid, version=frame['version'], gtkey_length=16, b2_length=len(self._b2), client_public_der_length=len(public), server_public_der_length=len(server_der))

    def call(self, command, request_type, payload, response_type, decoder):
        if not self._gtkey:
            raise RuntimeError('call bootstrap() before business requests')
        if not command or command.startswith('kg.'):
            raise ValueError('provide an unprefixed business command')
        service = 'kg.' + command
        body = build_wup_request(payload, name=command, type_name=request_type, extra_entries={'hostuid': {'string': encode_jce({0: ''})}})
        self._sequence += 1
        seq = self._sequence
        upstream = build_upstream(appid=self.appid, seq=seq, uin=0, qua=QUA, service_cmd=service, busi_buff=body)
        packet = pack_packet(upstream, appid=self.appid, uin=0, sequence=seq, encrypt_type=1, key=self._gtkey, extra=self._b2)
        _, response = self._exchange(packet, seq, service)
        dto = unwrap_wup(response[5], name=command, type_name=response_type)
        return decoder(dto)

    def express(self):
        payload = build_express_request(self.guid, ['shp.qpic.cn', 'shp.qlogo.cn', 'imgcache.qq.com'], iNetType=2)
        return self.call('express.get', 'proto_express.GetExpressReq', payload, 'proto_express.GetExpressRsp', decode_express_response)

    def song_info(self, mid):
        return self.call('ksonginfo.get', 'proto_ksonginfo.GetKSongInfoReq', build_ksonginfo_request(mid, bNoNeedLyric=True), 'proto_ksonginfo.GetKSongInfoRsp', decode_ksonginfo_response)

    def song_urls(self, mid, *, song_info=None, quality=0):
        if quality not in (0, 2):
            raise ValueError('automatic resource selection supports quality 0 or 2; other modes require explicit resource identifiers')
        info = song_info if song_info is not None else self.song_info(mid)
        prefix = 'strHq' if quality == 2 else 'str'
        accompany = info.get(prefix + 'AccompanyFileMid', '')
        song = info.get(prefix + 'SongFileMid', '')
        if quality == 2 and (not (accompany or song)):
            raise ValueError('song has no advertised HQ resource; refusing ordinary-quality fallback')
        payload = build_geturl_request(mid, self.guid, accompany_filemid=accompany, song_filemid=song, quality=quality, iNetType=2)
        return self.call('ksonginfo.geturl', 'proto_ksonginfo.KSongGetUrlReq', payload, 'proto_ksonginfo.KSongGetUrlRsp', decode_geturl_response)

    def speed_url(self, express):
        servers = express.get('vctServer', [])
        if not servers or not express.get('strTestFileWifi') or (not express.get('vkey')):
            raise ValueError('express response lacks speed-test resource')
        return 'http://' + servers[0] + express['strTestFileWifi'] + '?' + urlencode(dict(vkey=express['vkey'], guid=self.guid, fromtag=express['iFromTag']))

def verify_range(url, timeout=12):
    parsed = urlsplit(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        raise ValueError('invalid media URL')
    opener = build_opener(ProxyHandler({}))
    request = Request(url, headers={'Range': 'bytes=0-63', 'User-Agent': 'unifydownload/912c4fa', 'Accept-Encoding': 'identity'})
    with opener.open(request, timeout=timeout) as response:
        body = response.read(64)
        result = dict(path=parsed.path, http_status=response.status, content_range=response.headers.get('Content-Range'), content_length=response.headers.get('Content-Length'), content_type=response.headers.get('Content-Type'), received_bytes=len(body))
    if result['http_status'] != 206 or not result['content_range'] or (not result['content_range'].startswith('bytes 0-63/')) or (len(body) != 64):
        raise ValueError(f'CDN Range verification failed: {result}')
    return result

def build_express_request(open_udid, domains=None, iNetType=2, iOperator=0, iCardType=0, strClientIpv6=None):
    if not isinstance(open_udid, str) or not open_udid:
        raise ValueError('GUID must be nonempty text')
    fields = {0: open_udid, 2: iNetType, 3: iOperator, 4: iCardType}
    if domains is not None:
        fields[1] = domains
    if strClientIpv6 is not None:
        fields[5] = strClientIpv6
    return encode_jce(fields)

def decode_express_response(payload):
    fields = decode_jce(payload)
    names = ['vkey', 'vctServer', 'iFromTag', 'strServerCheck', 'strTestFile2G3G', 'strTestFileWifi', 'strNotePrefix', 'strNoteSuffix', 'strKSongPrefix', 'strKSongSuffix', 'mapServer', 'sFtnSpeedTestFile', 'vctBZInterval', 'bGlobalDispatchEnable', 'iBZDiffPercent', 'bIgnoreExpress', 'mapForbidCDNList']
    if not all((tag in fields for tag in (0, 1, 2))):
        raise ValueError('incomplete express response')
    if not isinstance(fields[0], str) or not isinstance(fields[1], list) or (not all((isinstance(item, str) for item in fields[1]))) or (not isinstance(fields[2], int)):
        raise ValueError('invalid express response fields')
    return {names[tag]: value for tag, value in fields.items() if 0 <= tag < len(names)}

def get_speed_test(*, host='wns.kg.qq.com', port=443, guid=None, timeout=12, verify=True):
    with WnsSpeedClient(host, port, guid=guid, timeout=timeout) as client:
        client.bootstrap()
        express = client.express()
        result = {'guid': client.guid, 'url': client.speed_url(express), 'express': express}
        if verify:
            result['verification'] = verify_range(result['url'], timeout)
        result['transport'] = client.statuses
        return result

def main():
    import sys
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
    parser = argparse.ArgumentParser(description='WNS speed-test and Karaoke URL client')
    parser.add_argument('action', nargs='?', default='express', choices=('express', 'info', 'urls', 'verify'))
    parser.add_argument('--songmid', default='003E3Zoo1NCc99')
    parser.add_argument('--quality', type=int, default=0, choices=(0, 2))
    parser.add_argument('--host', default='wns.kg.qq.com')
    parser.add_argument('--port', type=int, default=443)
    parser.add_argument('--guid')
    parser.add_argument('--timeout', type=float, default=12)
    parser.add_argument('--no-verify', action='store_true')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    try:
        if args.action == 'express':
            result = get_speed_test(host=args.host, port=args.port, guid=args.guid, timeout=args.timeout, verify=not args.no_verify)
        else:
            with WnsSpeedClient(args.host, args.port, guid=args.guid, timeout=args.timeout) as client:
                client.bootstrap()
                result = {'guid': client.guid, 'song_info': client.song_info(args.songmid)}
                if args.action in ('urls', 'verify'):
                    result['urls'] = client.song_urls(args.songmid, song_info=result['song_info'], quality=args.quality)
                if args.action == 'verify':
                    express = client.express()
                    result.update(express=express, url=client.speed_url(express))
                    if not args.no_verify:
                        result['verification'] = {'speed': verify_range(result['url'], args.timeout)}
                        for key in ('accompany_url', 'song_url'):
                            if not result['urls'].get(key):
                                raise ValueError('missing ' + key)
                            result['verification'][key] = verify_range(result['urls'][key], args.timeout)
                result['transport'] = client.statuses
        output = json.dumps(result, ensure_ascii=False, indent=2, default=json_binary)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(output + '\n', encoding='utf-8')
        print(output)
    except (ValueError, OSError, EOFError, RuntimeError, NotImplementedError) as error:
        parser.exit(1, str(error) + '\n')
if __name__ == '__main__':
    main()
