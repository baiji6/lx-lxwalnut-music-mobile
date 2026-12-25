"""Offline peer tests: actual ECDH, TEA and framing over fragmented fake TCP."""
import struct
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import codec
import client


class PeerSocket:
    def __init__(self, mutate=None):
        self.pending = bytearray()
        self.closed = False
        self.requests = []
        self.mutate = mutate
        self.gtkey = bytes(range(16))
        self.b2 = b'synthetic-b2-ticket'

    def settimeout(self, timeout):
        self.timeout = timeout

    def close(self):
        self.closed = True

    def recv(self, size):
        data = bytes(self.pending[:min(size, 5)])
        del self.pending[:len(data)]
        return data

    def sendall(self, raw):
        frame = codec.unpack_packet(raw, key=self.gtkey if raw[9] == 1 else None)
        upstream = codec.decode_jce(frame['payload'])
        self.requests.append((frame, upstream))
        seq, command = upstream[0], upstream[4]
        fields = {0:seq, 2:0, 3:0, 4:command}
        options = dict(appid=client.APPID, sequence=seq, original_length=181)
        if command == 'wns.loginnouin':
            public = codec.decode_jce(upstream[8])[0]
            private = ec.derive_private_key(2, ec.SECP256R1())
            der = private.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
            shared = private.exchange(ec.ECDH(), codec.load_p256_public_key(public))
            fields[5] = codec.encrypt(codec.encode_jce({0:self.gtkey, 1:self.b2}), shared[:16])
            fields[6] = codec.encode_jce({0:{command:{'QMF_SERVICE.WnsCmdLoginNoUinRsp':
                codec.encode_jce({0:codec.JceStruct({0:der})})}}})
        else:
            dto = codec.encode_jce({0:'synthetic-vkey', 1:['example.com'], 2:8})
            fields[5] = codec.build_wup_request(dto, name='express.get', type_name='proto_express.GetExpressRsp')
            options.update(encrypt_type=1, key=self.gtkey)
        if self.mutate:
            self.mutate(fields, options)
        self.pending.extend(codec.pack_packet(codec.encode_jce(fields), **options))


class ClientTransportTests(unittest.TestCase):
    def test_fresh_ecdh_and_b2_business_over_fragmented_socket(self):
        peer = PeerSocket()
        with patch.object(client.socket, 'create_connection', return_value=peer):
            with client.KaraokeWnsClient(guid='SYNTHETIC') as connection:
                bootstrap = connection.bootstrap()
                result = connection.express()
                self.assertEqual(bootstrap['gtkey_length'], 16)
                self.assertEqual(result['iFromTag'], 8)
                self.assertEqual(connection._gtkey, peer.gtkey)
                self.assertEqual(len(connection.statuses), 2)
                frame, upstream = peer.requests[1]
                self.assertEqual(frame['encrypt_type'], 1)
                self.assertEqual(frame['extra'], peer.b2)
                self.assertEqual((frame['appid'], frame['uin']), (client.APPID, 0))
                self.assertEqual(upstream[4], 'kg.express.get')
                entries = codec.decode_jce(upstream[8])[0]
                self.assertEqual(entries['hostuid'], {'string': b'\x06\x00'})
                self.assertIn('proto_express.GetExpressReq', entries['express.get'])
                self.assertIsNone(connection.trace)
            self.assertTrue(peer.closed)
            self.assertIsNone(connection._gtkey)
            self.assertIsNone(connection._b2)

    def test_reply_identity_and_sequence_rejected(self):
        mutations = [lambda fields, options: options.update(appid=1),
                     lambda fields, options: options.update(uin=1),
                     lambda fields, options: options.update(sequence=99),
                     lambda fields, options: fields.update({0:99}),
                     lambda fields, options: fields.update({4:'wrong.command'})]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                peer = PeerSocket(mutate)
                with patch.object(client.socket, 'create_connection', return_value=peer):
                    with client.KaraokeWnsClient() as connection:
                        with self.assertRaises(ValueError):
                            connection.bootstrap()
                        self.assertIsNone(connection._gtkey)

    def test_service_error_exposes_only_codes(self):
        peer = PeerSocket(lambda fields, options: fields.update({2:1951, 3:-1007}))
        with patch.object(client.socket, 'create_connection', return_value=peer):
            with client.KaraokeWnsClient() as connection:
                with self.assertRaises(client.WnsBusinessError) as caught:
                    connection.bootstrap()
                self.assertEqual(caught.exception.wns_code, 1951)
                self.assertEqual(caught.exception.business_code, -1007)
                self.assertEqual(connection.statuses[0]['wns_code'], 1951)

    def test_compression_explicitly_unsupported(self):
        peer = PeerSocket(lambda fields, options: options.update(flags=0x1001))
        with patch.object(client.socket, 'create_connection', return_value=peer):
            with client.KaraokeWnsClient() as connection:
                with self.assertRaises(NotImplementedError):
                    connection.bootstrap()

    def test_incomplete_and_oversized_frames(self):
        for incoming in [b'', b'wns\0\x00', b'wns\0'+struct.pack('>I', 28),
                         b'wns\0'+struct.pack('>I', client.MAX_FRAME+1)]:
            with self.subTest(incoming=incoming):
                peer = PeerSocket()
                peer.sendall = lambda raw: None
                peer.pending.extend(incoming)
                with patch.object(client.socket, 'create_connection', return_value=peer):
                    with client.KaraokeWnsClient() as connection:
                        with self.assertRaises((EOFError, ValueError)):
                            connection.bootstrap()

    def test_business_requires_bootstrap(self):
        with self.assertRaises(RuntimeError):
            client.KaraokeWnsClient().express()

    def test_quality_uses_corresponding_resource_ids(self):
        connection = client.KaraokeWnsClient(guid='SYNTHETIC')
        info = dict(strAccompanyFileMid='ordinary-a', strSongFileMid='ordinary-s',
                    strHqAccompanyFileMid='HQ-a', strHqSongFileMid='HQ-s')
        for quality, expected in ((0, ('ordinary-a', 'ordinary-s')), (2, ('HQ-a', 'HQ-s'))):
            with self.subTest(quality=quality):
                with patch.object(connection, 'call', return_value={}) as call:
                    connection.song_urls('synthetic-mid', song_info=info, quality=quality)
                    fields = codec.decode_jce(call.call_args.args[2])
                    self.assertEqual((fields[2], fields[3]), expected)
                    self.assertEqual(fields[4], quality)

    def test_missing_hq_does_not_silently_use_ordinary_resources(self):
        connection = client.KaraokeWnsClient()
        with patch.object(connection, 'call') as call:
            with self.assertRaisesRegex(ValueError, 'no advertised HQ'):
                connection.song_urls('synthetic-mid', song_info={'strAccompanyFileMid': 'ordinary'}, quality=2)
            call.assert_not_called()

    def test_unsupported_automatic_quality_does_not_make_a_request(self):
        connection = client.KaraokeWnsClient()
        with patch.object(connection, 'song_info') as get_info:
            for quality in (1, 3, 4, -1):
                with self.subTest(quality=quality):
                    with self.assertRaisesRegex(ValueError, 'explicit resource identifiers'):
                        connection.song_urls('synthetic-mid', quality=quality)
            get_info.assert_not_called()

    def test_failed_repeat_bootstrap_clears_previous_session(self):
        peer = PeerSocket()
        with patch.object(client.socket, 'create_connection', return_value=peer):
            with client.KaraokeWnsClient() as connection:
                connection.bootstrap()
                self.assertEqual(connection._gtkey, peer.gtkey)
                self.assertEqual(connection._b2, peer.b2)
                peer.mutate = lambda fields, options: fields.update({2:1951, 3:-1007})
                with self.assertRaises(client.WnsBusinessError):
                    connection.bootstrap()
                self.assertIsNone(connection._gtkey)
                self.assertIsNone(connection._b2)
                with self.assertRaises(RuntimeError):
                    connection.express()

    def test_malformed_bootstrap_metadata_is_protocol_error(self):
        malformed_metadata = [b'', codec.encode_jce({0: 'wrong-map-type'}),
                              codec.encode_jce({0: {'wns.loginnouin': {}}}),
                              codec.encode_jce({0: {'wns.loginnouin':
                                  {'QMF_SERVICE.WnsCmdLoginNoUinRsp': b'\x0c'}}})]
        for metadata in malformed_metadata:
            with self.subTest(metadata=metadata.hex()):
                peer = PeerSocket(lambda fields, options: fields.update({6: metadata}))
                with patch.object(client.socket, 'create_connection', return_value=peer):
                    with client.KaraokeWnsClient() as connection:
                        with self.assertRaises(ValueError):
                            connection.bootstrap()
                        self.assertIsNone(connection._gtkey)
                        self.assertIsNone(connection._b2)


if __name__ == '__main__':
    unittest.main()
