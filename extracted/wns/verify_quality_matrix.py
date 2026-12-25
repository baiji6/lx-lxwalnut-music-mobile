"""Bounded live verification of advertised Karaoke resource variants.

Saves signed URLs only to the explicitly selected private result file.
Does not infer audio bitrate or losslessness from a server quality label.
"""
import argparse
import json
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit

try:
    from . import business, codec
    from .client import KaraokeWnsClient, QUA, WnsBusinessError, json_binary, verify_range
except ImportError:
    import business, codec
    from client import KaraokeWnsClient, QUA, WnsBusinessError, json_binary, verify_range


def search(client, keyword):
    # SearchAllSongReq fields confirmed against the target APK's writeTo.
    fields = {0: keyword, 1: 1, 2: 5, 3: '', 4: 0, 5: 0, 6: 1,
              7: 110, 8: 0, 9: QUA, 10: 0, 11: 0, 12: '', 13: '',
              14: 0, 15: '', 16: 0, 17: 0, 18: '', 19: 0, 21: 0,
              22: '', 23: 0, 27: 0}
    reply = client.call('search.allsong', 'search.SearchAllSongReq',
                        codec.encode_jce(fields), 'search.SearchAllSongRsp', codec.decode_jce)
    if reply.get(0) != 0:
        raise ValueError(f'search business result={reply.get(0)}')
    # SearchAllSongRsp.v_GroupSong tag4 -> GroupSongList.v_Song tag1.
    songs = [song for group in reply.get(4, []) for song in group.get(1, [])]
    return reply, [dict(mid=s[3], name=s[1], singer=s[2], copyright=s.get(13),
                        area_copyright=s.get(14)) for s in songs]


def variants(info):
    yield dict(label='normal', quality=0, accompany=info.get('strAccompanyFileMid', ''),
               song=info.get('strSongFileMid', ''))
    a, s = info.get('strHqAccompanyFileMid', ''), info.get('strHqSongFileMid', '')
    if a or s:
        yield dict(label='hq', quality=2, accompany=a, song=s)
    legacy = info.get('stSuperSoundInfo', {})
    modern = info.get('stSuperSoundInfoNew', {}).get(0, [])
    advertised = ([legacy] if legacy.get(0) else []) + modern
    seen = set()
    for item in advertised:
        a, s = item.get(0, ''), item.get(3, '')
        identity = (a, s)
        if not a or identity in seen:
            continue
        seen.add(identity)
        yield dict(label='advertised', quality=3, accompany=a, song=s,
                   description=item.get(2), resource_type=item.get(4),
                   min_vip=item.get(5), advertised_size=item.get(1))


def attempt(client, mid, variant):
    result = dict(variant)
    payload = business.build_geturl_request(mid, client.guid,
        accompany_filemid=variant['accompany'], song_filemid=variant['song'],
        quality=variant['quality'], iNetType=2)
    before = len(client.statuses)
    try:
        reply = client.call('ksonginfo.geturl', 'proto_ksonginfo.KSongGetUrlReq', payload,
                            'proto_ksonginfo.KSongGetUrlRsp', business.decode_geturl_response)
        result['response'] = reply
        result['media'] = {}
        for field in ('accompany_url', 'song_url'):
            url = reply.get(field)
            if not url:
                result['media'][field] = dict(error='empty URL')
                continue
            try:
                result['media'][field] = verify_range(url, timeout=8)
            except HTTPError as error:
                result['media'][field] = dict(path=urlsplit(url).path, http_status=error.code)
            except Exception as error:
                result['media'][field] = dict(path=urlsplit(url).path, error=type(error).__name__)
    except WnsBusinessError as error:
        result['error'] = dict(type=type(error).__name__, wns_code=error.wns_code,
                               business_code=error.business_code)
    result['transport'] = client.statuses[before:]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = dict(authentication='fresh anonymous B2, uin=0, no Cookie', searches=[], songs=[])

    def save():
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2,
                                         default=json_binary), encoding='utf-8')

    with KaraokeWnsClient() as client:
        report['bootstrap'] = client.bootstrap()
        candidates = [dict(mid='003E3Zoo1NCc99', name='成都', singer='赵雷')]
        for keyword in ('周杰伦', '邓丽君', '陈奕迅', 'Taylor Swift', '两只老虎'):
            raw, songs = search(client, keyword)
            report['searches'].append(dict(keyword=keyword, candidates=songs, response=raw))
            if songs:
                candidates.append(songs[0])
            save()
        for candidate in candidates:
            mid = candidate['mid']
            row = dict(candidate=candidate, variants=[])
            report['songs'].append(row)
            try:
                info = client.song_info(mid)
                row['info'] = info
                for variant in variants(info):
                    result = attempt(client, mid, variant)
                    row['variants'].append(result)
                    summary = dict(song=info.get('strKSongName'), label=variant['label'],
                                   quality=variant['quality'], description=variant.get('description'),
                                   error=result.get('error'), media=result.get('media'))
                    print(json.dumps(summary, ensure_ascii=False), flush=True)
                    save()
                if mid == '003E3Zoo1NCc99':
                    for q in (1, 2, 3, 4):
                        variant = dict(label='ordinary-mid-control', quality=q,
                            accompany=info.get('strAccompanyFileMid', ''),
                            song=info.get('strSongFileMid', ''))
                        row['variants'].append(attempt(client, mid, variant))
                        save()
            except Exception as error:
                row['error'] = dict(type=type(error).__name__, message=str(error))
                save()
        # Invalid identifier control: no guessed valid song IDs are used.
        try:
            report['invalid_mid'] = client.song_info('invalid-quality-test-mid')
        except WnsBusinessError as error:
            report['invalid_mid_error'] = dict(wns=error.wns_code, business=error.business_code)
        report['transport'] = client.statuses
        save()


if __name__ == '__main__':
    main()
