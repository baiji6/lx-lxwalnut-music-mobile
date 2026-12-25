"""Independent Karaoke WNS v3 client; anonymous transport needs no phone or Cookie."""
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

try:
    from . import codec, business
except ImportError:
    import codec
    import business

APPID = 1000176
QUA = 'V1_AND_KG_11.4.38_278_73387_X'
MAX_FRAME = 4 * 1024 * 1024


def json_binary(value):
    if isinstance(value, bytes):
        return {'encoding': 'base64', 'data': base64.b64encode(value).decode('ascii')}
    raise TypeError(f'unsupported JSON value: {type(value).__name__}')


class WnsBusinessError(RuntimeError):
    def __init__(self, command, wns_code, business_code):
        self.command, self.wns_code, self.business_code = command, wns_code, business_code
        super().__init__(f'{command}: WNS={wns_code}, business={business_code}')


class KaraokeWnsClient:
    """Fresh connection, ECDH/B2 bootstrap, WUP wrapping and business decoding.

    A B2 session authenticates this connection, not a QQ/WeChat account. No
    existing phone session or cached packet is used by this anonymous client.
    """
    def __init__(self, host='wns.kg.qq.com', port=443, *, appid=APPID,
                 timeout=12, guid=None, trace=False):
        if not 0 < appid < 2**32 or not 0 < timeout <= 120:
            raise ValueError('invalid AppId or timeout')
        self.host, self.port, self.appid, self.timeout = host, port, appid, timeout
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
        if header[:4] != b'wns\0' or not 28 <= length <= MAX_FRAME:
            raise ValueError('invalid WNS response size or magic')
        raw = header + self._receive_exact(length - 8)
        frame = codec.unpack_packet(raw, key=self._gtkey if raw[9] == 1 else None,
                                    max_bytes=MAX_FRAME)
        if frame['appid'] != self.appid or frame['uin'] != 0:
            raise ValueError('response AppId/Uin does not match the anonymous request')
        if frame['sequence'] is not None and frame['sequence'] != sequence:
            raise ValueError('WNS header sequence mismatch')
        if frame['flags'] & 1:
            raise NotImplementedError('compressed WNS frame requires its negotiated compression codec')
        # The v2+ auxiliary length is not the total downstream JCE length:
        # a valid clear login reply declares 181 while its payload is 633 bytes.
        # Framing is validated against the authoritative total-length field.
        response = codec.decode_jce(frame['payload'], max_bytes=MAX_FRAME)
        if response.get(0) != sequence:
            raise ValueError('QmfDownstream sequence mismatch')
        wns_code, biz_code = response.get(2), response.get(3)
        self.statuses.append(dict(command=command, sequence=sequence,
                                  wns_code=wns_code, business_code=biz_code,
                                  response_bytes=len(raw), flags=frame['flags'],
                                  encryption=frame['encrypt_type'],
                                  elapsed_ms=round((time.monotonic()-started)*1000, 2)))
        if self.trace is not None:
            self.trace.append(dict(command=command, sequence=sequence,
                                   request_base64=base64.b64encode(packet).decode(),
                                   response_base64=base64.b64encode(raw).decode()))
        if wns_code != 0 or biz_code != 0:
            raise WnsBusinessError(command, wns_code, biz_code)
        if response.get(4) != command:
            raise ValueError('QmfDownstream service command mismatch')
        return frame, response

    def bootstrap(self):
        """Generate a new P-256 private key; obtain fresh GTKEY_B2 and B2."""
        self._gtkey = self._b2 = None
        private = ec.generate_private_key(ec.SECP256R1())
        public = private.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        self._sequence += 1
        seq = self._sequence
        command = 'wns.loginnouin'
        upstream = codec.build_upstream(appid=self.appid, seq=seq,
            service_cmd=command, busi_buff=codec.build_login_no_uin(public))
        packet = codec.pack_packet(upstream, appid=self.appid, sequence=seq)
        frame, response = self._exchange(packet, seq, command)
        try:
            metadata = codec.decode_jce(response[6])[0][command]['QMF_SERVICE.WnsCmdLoginNoUinRsp']
            server_der = codec.decode_jce(metadata)[0][0]
            if not isinstance(server_der, bytes):
                raise TypeError('server public key is not a byte vector')
        except (KeyError, TypeError, IndexError) as error:
            raise ValueError('invalid anonymous bootstrap metadata') from error
        shared = private.exchange(ec.ECDH(), codec.load_p256_public_key(server_der))
        session = codec.decode_jce(codec.decrypt(response[5], shared[:16]))
        if not isinstance(session.get(0), bytes) or len(session[0]) != 16:
            raise ValueError('invalid GTKEY_B2')
        if not isinstance(session.get(1), bytes) or not session[1]:
            raise ValueError('missing B2')
        self._gtkey, self._b2 = session[0], session[1]
        return dict(appid=self.appid, version=frame['version'],
                    gtkey_length=16, b2_length=len(self._b2),
                    client_public_der_length=len(public), server_public_der_length=len(server_der))

    def call(self, command, request_type, payload, response_type, decoder):
        if not self._gtkey:
            raise RuntimeError('call bootstrap() before business requests')
        if not command or command.startswith('kg.'):
            raise ValueError('provide an unprefixed business command')
        service = 'kg.' + command
        body = codec.build_wup_request(payload, name=command, type_name=request_type,
            extra_entries={'hostuid': {'string': codec.encode_jce({0: ''})}})
        self._sequence += 1
        seq = self._sequence
        upstream = codec.build_upstream(appid=self.appid, seq=seq, uin=0,
            qua=QUA, service_cmd=service, busi_buff=body)
        packet = codec.pack_packet(upstream, appid=self.appid, uin=0, sequence=seq,
            encrypt_type=1, key=self._gtkey, extra=self._b2)
        _, response = self._exchange(packet, seq, service)
        dto = codec.unwrap_wup(response[5], name=command, type_name=response_type)
        return decoder(dto)

    def express(self):
        payload = business.build_express_request(self.guid,
            ['shp.qpic.cn', 'shp.qlogo.cn', 'imgcache.qq.com'], iNetType=2)
        return self.call('express.get', 'proto_express.GetExpressReq', payload,
                         'proto_express.GetExpressRsp', business.decode_express_response)

    def song_info(self, mid):
        return self.call('ksonginfo.get', 'proto_ksonginfo.GetKSongInfoReq',
            business.build_ksonginfo_request(mid, bNoNeedLyric=True),
            'proto_ksonginfo.GetKSongInfoRsp', business.decode_ksonginfo_response)

    def song_urls(self, mid, *, song_info=None, quality=0):
        if quality not in (0, 2):
            raise ValueError('automatic resource selection supports quality 0 or 2; '
                             'other modes require explicit resource identifiers')
        info = song_info if song_info is not None else self.song_info(mid)
        prefix = 'strHq' if quality == 2 else 'str'
        accompany = info.get(prefix + 'AccompanyFileMid', '')
        song = info.get(prefix + 'SongFileMid', '')
        if quality == 2 and not (accompany or song):
            raise ValueError('song has no advertised HQ resource; refusing ordinary-quality fallback')
        payload = business.build_geturl_request(mid, self.guid,
            accompany_filemid=accompany, song_filemid=song, quality=quality, iNetType=2)
        return self.call('ksonginfo.geturl', 'proto_ksonginfo.KSongGetUrlReq', payload,
            'proto_ksonginfo.KSongGetUrlRsp', business.decode_geturl_response)

    def speed_url(self, express):
        servers = express.get('vctServer', [])
        if not servers or not express.get('strTestFileWifi') or not express.get('vkey'):
            raise ValueError('express response lacks speed-test resource')
        return 'http://' + servers[0] + express['strTestFileWifi'] + '?' + urlencode(
            dict(vkey=express['vkey'], guid=self.guid, fromtag=express['iFromTag']))


def verify_range(url, timeout=12):
    """Request a bounded CDN byte range without cookies or a phone proxy."""
    parsed = urlsplit(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        raise ValueError('invalid media URL')
    opener = build_opener(ProxyHandler({}))
    request = Request(url, headers={'Range': 'bytes=0-63', 'User-Agent': 'unifydownload/912c4fa',
                                    'Accept-Encoding': 'identity'})
    with opener.open(request, timeout=timeout) as response:
        body = response.read(64)
        result = dict(path=parsed.path, http_status=response.status,
            content_range=response.headers.get('Content-Range'),
            content_length=response.headers.get('Content-Length'),
            content_type=response.headers.get('Content-Type'), received_bytes=len(body))
    if result['http_status'] != 206 or not result['content_range'] or not result['content_range'].startswith('bytes 0-63/') or len(body) != 64:
        raise ValueError(f'CDN Range verification failed: {result}')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['bootstrap', 'express', 'info', 'urls', 'verify'])
    parser.add_argument('--songmid', default='003E3Zoo1NCc99')
    parser.add_argument('--host', default='wns.kg.qq.com')
    parser.add_argument('--port', default=443, type=int)
    parser.add_argument('--guid')
    parser.add_argument('--quality', default=0, type=int, choices=(0, 2),
                        help='0: ordinary resources; 2: advertised HQ resources (server authorization applies)')
    parser.add_argument('--timeout', default=12, type=float)
    parser.add_argument('--output', type=Path, help='save complete result, including signed URLs')
    parser.add_argument('--trace', type=Path, help='save raw packet transcript; contains session data')
    args = parser.parse_args()
    report = {'authentication': 'fresh anonymous ECDH/B2; uin=0; no phone or Cookie'}
    with KaraokeWnsClient(args.host, args.port, timeout=args.timeout, guid=args.guid,
                          trace=args.trace is not None) as client:
        report['bootstrap'] = client.bootstrap()
        if args.action in ('express', 'verify'):
            report['express'] = client.express()
            report['speed_url'] = client.speed_url(report['express'])
        if args.action in ('info', 'urls', 'verify'):
            info = client.song_info(args.songmid)
            report['song_info'] = info
        if args.action in ('urls', 'verify'):
            report['urls'] = client.song_urls(args.songmid, song_info=info, quality=args.quality)
        if args.action == 'verify':
            report['media_verification'] = {'speed': verify_range(report['speed_url'], args.timeout)}
            for field in ('accompany_url', 'song_url'):
                value = report['urls'].get(field)
                if not value:
                    raise ValueError(f'geturl response lacks {field}')
                report['media_verification'][field] = verify_range(value, args.timeout)
        report['transport'] = client.statuses
        report['guid'] = client.guid
        if args.trace:
            args.trace.parent.mkdir(parents=True, exist_ok=True)
            args.trace.write_text(json.dumps(client.trace, indent=2), encoding='utf8')
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2,
                                         default=json_binary), encoding='utf8')
    summary = {'appid': APPID, 'authentication': report['authentication'],
               'transport': report['transport']}
    if 'song_info' in report:
        summary['song'] = {k: report['song_info'].get(k) for k in ('strKSongMid', 'strKSongName', 'strSingerName')}
    if 'media_verification' in report:
        summary['media_verification'] = report['media_verification']
    if args.output:
        summary['result_file'] = str(args.output)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
