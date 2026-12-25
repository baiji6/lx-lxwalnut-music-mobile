"""Offline transport/DTO checks; no device, account or network required."""
import struct
import unittest

import codec
import business


class CryptoTests(unittest.TestCase):
    def test_named_p256_der_and_raw_shared_secret(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        first = ec.derive_private_key(1, ec.SECP256R1())
        second = ec.derive_private_key(2, ec.SECP256R1())
        der = second.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        shared = first.exchange(ec.ECDH(), codec.load_p256_public_key(der))
        self.assertEqual(shared.hex(), '7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978')
        wrong = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        for invalid in [b'', der[:-1], wrong]:
            with self.assertRaises(ValueError):
                codec.load_p256_public_key(invalid)

    def test_reference_vectors(self):
        # Frozen from the native-validated JOOX reference, not roundtrip-only.
        self.assertEqual(codec._block(bytes(8), bytes(16)).hex(), 'a889f798182d8083')
        encrypted = codec.encrypt(b'Karaoke WNS fixture', bytes(range(16)), randbytes=lambda n: bytes(range(n)))
        self.assertEqual(encrypted.hex(), '867a95acf47e5ca799fb21a61122b6e63c38f750de8d523699fd75b14aac131b')
        self.assertEqual(codec.decrypt(encrypted, bytes(range(16))), b'Karaoke WNS fixture')
        self.assertEqual(codec.super_fast_hash(bytes.fromhex('80ff0180fe')), 0x7f79f4f4)

    def test_padding_boundaries(self):
        for length in list(range(25)) + [127, 128, 255, 256, 1024]:
            plain = bytes(i % 256 for i in range(length))
            self.assertEqual(codec.decrypt(codec.encrypt(plain, bytes(16)), bytes(16)), plain)

    def test_invalid_crypto(self):
        for data in [b'', bytes(8), bytes(17), bytes(16)]:
            with self.assertRaises(ValueError):
                codec.decrypt(data, bytes(16))
        with self.assertRaises(ValueError):
            codec.encrypt(b'test', b'short')


class JceTests(unittest.TestCase):
    def test_known_field_bytes(self):
        self.assertEqual(codec.encode_jce({0: 0, 1: 'A', 16: b'\xff'}).hex(), '0c160141fd10000001ff')

    def test_types_and_boundaries(self):
        values = {0: -(2**63), 1: 2**63-1, 2: '字' * 100, 3: b'\x00\xff',
                  4: [1, 'a'], 5: {'name': {7: b'b'}}, 6: codec.JceStruct({0: True, 255: -128})}
        decoded = codec.decode_jce(codec.encode_jce(values))
        self.assertEqual(decoded[0], values[0])
        self.assertEqual(decoded[2], values[2])
        self.assertEqual(decoded[5], values[5])
        self.assertEqual(decoded[6], {0: 1, 255: -128})
        for n in [127, 128, 255, 256]:
            self.assertEqual(codec.decode_jce(codec.encode_jce({0: 'x'*n}))[0], 'x'*n)

    def test_malformed_jce(self):
        malformed = ['0b', '06', '0700000002ff', '0d010c', '0d0000ff',
                     '0900ff', '0900010b', '080001090c0c', '0c0c', '0a0c0c0b', '0a0c']
        for raw in malformed:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                codec.decode_jce(bytes.fromhex(raw))
        with self.assertRaises(ValueError):
            codec.decode_jce(b'\x0c', max_bytes=0)
        with self.assertRaises(ValueError):
            codec.encode_jce({0: 'long'}, max_bytes=2)
        with self.assertRaises(ValueError):
            codec.encode_jce({0: [1]}, max_depth=0)
        with self.assertRaises(ValueError):
            codec.decode_jce(codec.encode_jce({0: [[1]]}), max_depth=0)

    def test_wup_variants(self):
        dto = codec.encode_jce({0: 'song', 18: 17})
        for version in [2, 3]:
            for packet in [False, True]:
                for prefix in [False, True]:
                    for packet_struct in [False, True]:
                        envelope = codec.build_wup_request(dto, name='req', type_name='proto.Test', version=version,
                            request_packet=packet, length_prefix=prefix, packet_struct=packet_struct)
                        self.assertEqual(codec.unwrap_wup(envelope, name='req', type_name='proto.Test',
                            request_packet=packet, length_prefix=prefix, packet_struct=packet_struct), dto)
        with self.assertRaises(ValueError):
            codec.build_wup_request(dto, name='req')
        with self.assertRaises(ValueError):
            codec.unwrap_wup(codec.encode_jce({0: {'a': b'', 'b': b''}}))
        with self.assertRaises(ValueError):
            codec.unwrap_wup(b'\x00\x00\x00\x05', length_prefix=True)

    def test_captured_express_wup_shape(self):
        # Runtime nativeSendBizData: hostuid is a sibling, encoded as a string.
        dto = business.build_express_request('synthetic-device', ['example.com'])
        packet = codec.build_wup_request(dto, name='express.get',
            type_name='proto_express.GetExpressReq',
            extra_entries={'hostuid': {'string': codec.encode_jce({0: ''})}})
        entries = codec.decode_jce(packet)[0]
        self.assertEqual(set(entries), {'express.get', 'hostuid'})
        self.assertEqual(entries['hostuid'], {'string': b'\x06\x00'})
        self.assertEqual(entries['express.get']['proto_express.GetExpressReq'], b'\x0a' + dto + b'\x0b')
        self.assertEqual(codec.unwrap_wup(packet, name='express.get'), dto)
        self.assertEqual(codec.unwrap_wup(packet, name='hostuid', unwrap_struct=False), b'\x06\x00')
        for entries in [{'express.get': {'string': b''}}, {'hostuid': b'bad'}]:
            with self.assertRaises(ValueError):
                codec.build_wup_request(dto, name='express.get', type_name='proto.Type', extra_entries=entries)


class FrameTests(unittest.TestCase):
    def test_versions_and_modes(self):
        for version in [1, 2, 3]:
            for mode in [0, 1, 2]:
                key = bytes(range(16)) if mode == 1 else None
                extra = b'B2' if mode == 1 else b''
                packet = codec.pack_packet(b'payload', appid=42, version=version,
                    encrypt_type=mode, key=key, extra=extra, sequence=7, uin=123)
                frame = codec.unpack_packet(packet, key=key)
                self.assertEqual(frame['payload'], b'payload')
                self.assertEqual(frame['appid'], 42)
                self.assertEqual(frame['extra'], extra)
                self.assertEqual(frame['sequence'], 7 if version == 3 else None)
                self.assertEqual(packet[14:18], struct.pack('>I', 42))

    def test_malformed_frames(self):
        packet = codec.pack_packet(b'a', appid=42)
        for bad in [packet[:10], b'bad!' + packet[4:], packet[:-1],
                    packet[:9] + b'\x03' + packet[10:], packet[:26] + b'\xff\xff' + packet[28:]]:
            with self.subTest(bad=bad.hex()), self.assertRaises(ValueError):
                codec.unpack_packet(bad)
        with self.assertRaises(ValueError):
            codec.pack_packet(b'a', appid=42, encrypt_type=1)
        with self.assertRaises(ValueError):
            codec.pack_packet(b'a', appid=-1)

    def test_unsigned_native_fields(self):
        decoded = codec.decode_jce(codec.build_upstream(appid=42, flag=2**32-1, session_id=2**31))
        self.assertEqual(decoded[10], 2**32-1)
        self.assertEqual(decoded[11], 2**31)
        self.assertEqual(decoded[16], {0: 0, 1: '', 2: '', 3: ''})


class BusinessTests(unittest.TestCase):
    def test_express(self):
        raw = business.build_express_request('test-device', ['example.com'], iNetType=1, iCardType=2)
        self.assertEqual(codec.decode_jce(raw), {0:'test-device', 1:['example.com'], 2:1, 3:0, 4:2})
        response = business.decode_express_response(codec.encode_jce({0:'synthetic-vkey', 1:['https://example.com/'], 2:8}))
        self.assertEqual(response['iFromTag'], 8)
        with self.assertRaises(ValueError):
            business.decode_express_response(codec.encode_jce({0: 'v'}))

    def test_ksonginfo_fields(self):
        decoded = codec.decode_jce(business.build_ksonginfo_request('003E3Zoo1NCc99', bNoNeedLyric=True, uContestActivityId=2**40))
        self.assertEqual(decoded[0], '003E3Zoo1NCc99')
        self.assertEqual(decoded[12], 1)  # Java default true.
        self.assertEqual(decoded[13], 1)
        self.assertEqual(decoded[20], 2**40)
        response = business.decode_ksonginfo_response(codec.encode_jce({11:'accomp',12:'song',28:'hqaccomp',29:'hqsong',123:[],200:'future'}))
        self.assertEqual(response['strAccompanyFileMid'], 'accomp')
        self.assertEqual(response['strHqSongFileMid'], 'hqsong')
        self.assertEqual(response['_unknown_fields'], {200:'future'})

    def test_geturl_fields(self):
        decoded = codec.decode_jce(business.build_geturl_request('song-mid', 'device', accompany_filemid='a', song_filemid='s', quality=2, uNeuralCodecMask=2**40, uTVBackMVID=99))
        self.assertEqual({k:decoded[k] for k in (0,1,2,3,4,18,20)}, {0:'song-mid',1:'device',2:'a',3:'s',4:2,18:2**40,20:99})
        self.assertNotIn(19, decoded)  # DTO has no tag 19.
        response = business.decode_geturl_response(codec.encode_jce({0:'https://example.com/a',1:'https://example.com/s',5:1,9:[codec.JceStruct({0:7})]}))
        self.assertTrue(response['bIsEncrypted'])
        self.assertEqual(response['vMediaFmtInfo'], [{0:7}])

    def test_validation(self):
        for callback in [lambda:business.build_express_request(''),
                         lambda:business.build_express_request('id', domains='bad'),
                         lambda:business.build_geturl_request('s', typo=1),
                         lambda:business.build_geturl_request('s', quality=2**31),
                         lambda:business.build_ksonginfo_request('s', bNoNeedLyric=3),
                         lambda:business.decode_geturl_response(codec.encode_jce({1:123}))]:
            with self.assertRaises(ValueError):
                callback()


if __name__ == '__main__':
    unittest.main()
