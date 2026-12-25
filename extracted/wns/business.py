"""Karaoke business DTOs from the archived 11.4.38.278 Java schemas.

Builders emit bare JCE fields. WUP/transport wrapping must be selected separately
from wire evidence; these schemas alone do not establish a working service call.
Response dictionaries can contain credentials or signed URLs; do not log them.
"""
try:
    from .codec import encode_jce, decode_jce, JceStruct
except ImportError:
    from codec import encode_jce, decode_jce, JceStruct


def _validate(value, java_type, field):
    if java_type in ('int', 'long', 'short', 'byte', 'boolean'):
        if not isinstance(value, int):
            raise ValueError(f'{field} must be an integer')
        bits = {'int': 32, 'long': 64, 'short': 16, 'byte': 8, 'boolean': 1}[java_type]
        if java_type == 'boolean':
            if value not in (0, 1):
                raise ValueError(f'{field} must be boolean')
        elif not -(1 << (bits - 1)) <= value < (1 << (bits - 1)):
            raise ValueError(f'{field} outside Java {java_type} range')
    elif java_type == 'java.lang.String' and not isinstance(value, str):
        raise ValueError(f'{field} must be text')
    elif java_type == 'byte[]' and not isinstance(value, bytes):
        raise ValueError(f'{field} must be bytes')
    elif java_type == 'java.util.ArrayList' and not isinstance(value, (list, tuple)):
        raise ValueError(f'{field} must be a list')
    elif java_type == 'java.util.Map' and not isinstance(value, dict):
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
            if kind not in ('int', 'long', 'short', 'byte', 'boolean', 'java.lang.String', 'byte[]', 'java.util.ArrayList', 'java.util.Map') and not isinstance(value, JceStruct):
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
    # Preserve future fields without guessing their business meaning.
    known_tags = {tag for tag, _ in schema.values()}
    result['_unknown_fields'] = {tag: value for tag, value in fields.items() if tag not in known_tags}
    return result


def build_express_request(open_udid, domains=None, **fields):
    """Bare GetExpressReq, requiring the device's own OpenUDID text."""
    if not isinstance(open_udid, str) or not open_udid:
        raise ValueError('OpenUDID must be nonempty text')
    if domains is not None and (not isinstance(domains, (list, tuple)) or any(not isinstance(v, str) for v in domains)):
        raise ValueError('domains must be a list of text')
    values = dict(strOpenUDID=open_udid, vctDomain=domains)
    values.update(fields)
    return _build(EXPRESS_REQ_SCHEMA, {'iNetType': 0, 'iOperator': 0, 'iCardType': 0}, values)


def build_ksonginfo_request(ksong_mid, **fields):
    """Bare GetKSongInfoReq; optional names match the Java DTO exactly."""
    if not isinstance(ksong_mid, str) or not ksong_mid:
        raise ValueError('KSong MID must be nonempty text')
    return _build(KSONGINFO_REQ_SCHEMA, KSONGINFO_REQ_DEFAULTS, dict(fields, strKSongMid=ksong_mid))


def build_geturl_request(ksong_mid, open_udid='', **fields):
    """Bare KSongGetUrlReq, with explicit resource mids/quality in **fields."""
    if not isinstance(ksong_mid, str) or not ksong_mid:
        raise ValueError('KSong MID must be nonempty text')
    return _build(GETURL_REQ_SCHEMA, GETURL_REQ_DEFAULTS, dict(fields, ksong_mid=ksong_mid, udid=open_udid))


def decode_express_response(payload):
    return _decode(payload, EXPRESS_RSP_SCHEMA, required=(0, 1, 2))


def decode_ksonginfo_response(payload):
    return _decode(payload, KSONGINFO_RSP_SCHEMA)


def decode_geturl_response(payload):
    return _decode(payload, GETURL_RSP_SCHEMA)

EXPRESS_REQ_SCHEMA = {'strOpenUDID': (0, 'java.lang.String'),
 'vctDomain': (1, 'java.util.ArrayList'),
 'iNetType': (2, 'int'),
 'iOperator': (3, 'int'),
 'iCardType': (4, 'int'),
 'strClientIpv6': (5, 'java.lang.String')}

EXPRESS_REQ_DEFAULTS = {}

EXPRESS_RSP_SCHEMA = {'vkey': (0, 'java.lang.String'),
 'vctServer': (1, 'java.util.ArrayList'),
 'iFromTag': (2, 'int'),
 'strServerCheck': (3, 'java.lang.String'),
 'strTestFile2G3G': (4, 'java.lang.String'),
 'strTestFileWifi': (5, 'java.lang.String'),
 'strNotePrefix': (6, 'java.lang.String'),
 'strNoteSuffix': (7, 'java.lang.String'),
 'strKSongPrefix': (8, 'java.lang.String'),
 'strKSongSuffix': (9, 'java.lang.String'),
 'mapServer': (10, 'java.util.Map'),
 'sFtnSpeedTestFile': (11, 'proto_express.FtnSpeedTestFile'),
 'vctBZInterval': (12, 'java.util.ArrayList'),
 'bGlobalDispatchEnable': (13, 'short'),
 'iBZDiffPercent': (14, 'int'),
 'bIgnoreExpress': (15, 'short'),
 'mapForbidCDNList': (16, 'java.util.Map')}

KSONGINFO_REQ_SCHEMA = {'strKSongMid': (0, 'java.lang.String'),
 'mapContent': (1, 'java.util.Map'),
 'iHitedSong': (2, 'int'),
 'iNeedChallenge': (3, 'int'),
 'strUgcId': (4, 'java.lang.String'),
 'bNeedRecNum': (5, 'boolean'),
 'uActivityId': (6, 'long'),
 'mask': (7, 'int'),
 'iNeedPracticeWords': (8, 'int'),
 'iNeedBpm': (9, 'int'),
 'strCopyUgcId': (10, 'java.lang.String'),
 'bHeartChorus': (11, 'boolean'),
 'bNeedSongSegment': (12, 'boolean'),
 'bNoNeedLyric': (13, 'boolean'),
 'source': (14, 'int'),
 'iIsQrcLrc': (15, 'int'),
 'bKingSong': (16, 'boolean'),
 'iVersion': (17, 'int'),
 'eScene': (18, 'int'),
 'stNeuralAudioCodecAbility': (19, 'proto_neural_audio_codec.NeuralAudioCodecAbility'),
 'uContestActivityId': (20, 'long')}

KSONGINFO_REQ_DEFAULTS = {'strKSongMid': '',
 'mapContent': None,
 'iHitedSong': 0,
 'iNeedChallenge': 0,
 'strUgcId': '',
 'bNeedRecNum': False,
 'uActivityId': 0,
 'mask': 0,
 'iNeedPracticeWords': 0,
 'iNeedBpm': 0,
 'strCopyUgcId': '',
 'bHeartChorus': False,
 'bNeedSongSegment': True,
 'bNoNeedLyric': False,
 'source': 0,
 'iIsQrcLrc': 0,
 'bKingSong': False,
 'iVersion': 0,
 'eScene': 0,
 'stNeuralAudioCodecAbility': None,
 'uContestActivityId': 0}

KSONGINFO_RSP_SCHEMA = {'mapContent': (0, 'java.util.Map'),
 'strFileMid': (1, 'java.lang.String'),
 'iAdjust': (2, 'int'),
 'strKSongMid': (3, 'java.lang.String'),
 'iStatus': (4, 'int'),
 'iHasCp': (5, 'int'),
 'iHasSegment': (6, 'boolean'),
 'iSegmentStartMs': (7, 'int'),
 'iSegmentEndMs': (8, 'int'),
 'lSongMask': (9, 'long'),
 'stHcContentPassBack': (10, 'byte[]'),
 'strAccompanyFileMid': (11, 'java.lang.String'),
 'strSongFileMid': (12, 'java.lang.String'),
 'uKSongId': (13, 'long'),
 'video_url': (14, 'java.lang.String'),
 'video_pic_url': (15, 'java.lang.String'),
 'video_scheme_ios': (16, 'java.lang.String'),
 'video_scheme_andr': (17, 'java.lang.String'),
 'song_url': (18, 'java.lang.String'),
 'song_scheme_ios': (19, 'java.lang.String'),
 'song_scheme_andr': (20, 'java.lang.String'),
 'iChorusVersion': (21, 'int'),
 'video_name': (22, 'java.lang.String'),
 'strAccompanyFileMd5': (23, 'java.lang.String'),
 'strSongFileMd5': (24, 'java.lang.String'),
 'iMidiType': (25, 'int'),
 'iGetChallenge': (26, 'int'),
 'stChallengeInfo': (27, 'proto_ksonginfo.ChallengeInfo'),
 'strHqAccompanyFileMid': (28, 'java.lang.String'),
 'strHqSongFileMid': (29, 'java.lang.String'),
 'strHqAccompanyFileMd5': (30, 'java.lang.String'),
 'strHqSongFileMd5': (31, 'java.lang.String'),
 'iFileTotalSize': (32, 'int'),
 'iHqFileTotalSize': (33, 'int'),
 'strMvVid': (34, 'java.lang.String'),
 'i480MvSize': (35, 'int'),
 'i720MvSize': (36, 'int'),
 'i1080MvSize': (37, 'int'),
 'iMvType': (38, 'int'),
 'iMvHasLyric': (39, 'int'),
 'strSingerBigPicIdx': (40, 'java.lang.String'),
 'strSingerMid': (41, 'java.lang.String'),
 'strKSongName': (42, 'java.lang.String'),
 'strAlbumSaleUrl': (43, 'java.lang.String'),
 'iRecNum': (44, 'int'),
 'mapExt': (45, 'java.util.Map'),
 'kuwo_url': (46, 'java.lang.String'),
 'kuwo_scheme_ios': (47, 'java.lang.String'),
 'kuwo_scheme_and': (48, 'java.lang.String'),
 'iDuration': (49, 'int'),
 'strSingerName': (50, 'java.lang.String'),
 'strReciteOriMid': (51, 'java.lang.String'),
 'uSingingAdResId': (52, 'long'),
 'uSingingAdActivityId': (53, 'long'),
 'strImgMid': (54, 'java.lang.String'),
 'strSingerImgMid': (55, 'java.lang.String'),
 'iWordCnt': (56, 'int'),
 'strMvCoverVid': (57, 'java.lang.String'),
 'i480MvCoverSize': (58, 'int'),
 'i720MvCoverSize': (59, 'int'),
 'i1080MvCoverSize': (60, 'int'),
 'iVipStatus': (61, 'int'),
 'stRelationInfo': (62, 'proto_ksonginfo.RelationHalfUgcInfo'),
 'i480NoAudioMvSize': (63, 'int'),
 'i720NoAudioMvSize': (64, 'int'),
 'i1080NoAudioMvSize': (65, 'int'),
 'i480FhlsSize': (66, 'int'),
 'i720FhlsSize': (67, 'int'),
 'i1080FhlsSize': (68, 'int'),
 'i480NoAudioFhlsSize': (69, 'int'),
 'i720NoAudioFhlsSize': (70, 'int'),
 'i1080NoAudioFhlsSize': (71, 'int'),
 'iTvStatus': (72, 'int'),
 'iTvHasCp': (73, 'int'),
 'iTvNeedVip': (74, 'int'),
 'iTvLimit': (75, 'int'),
 'vctPracticeWords': (76, 'java.util.ArrayList'),
 'strBpm': (77, 'java.lang.String'),
 'stCopyUgcVideoTuneInfo': (78, 'byte[]'),
 'stSegmentInfo': (79, 'proto_ksonginfo.SegmentInfoV2'),
 'stMultiVersionInfo': (80, 'proto_ksonginfo.MultiVersionInfo'),
 'vctHarmony': (81, 'java.util.ArrayList'),
 'iVersion': (82, 'int'),
 'iType': (83, 'int'),
 'abseg': (84, 'proto_ksonginfo.UgcABSegmentInfo'),
 'strAlbumMid': (85, 'java.lang.String'),
 'strWebHcContentPassBack': (86, 'java.lang.String'),
 'ugcRelaygameInfo': (87, 'proto_ksonginfo.UgcRelaygameSeginfo'),
 'strMvImageMid': (88, 'java.lang.String'),
 'strLargeMvMid': (89, 'java.lang.String'),
 'stBgTemplateSet': (93, 'proto_ksonginfo.BgTemplateSet'),
 'mapKeyByte': (94, 'java.util.Map'),
 'stScorerInfo': (95, 'proto_ksonginfo.ScorerInfo'),
 'strKsongPureName': (96, 'java.lang.String'),
 'iIsShowRecHcUgc': (97, 'int'),
 'iForbiddenShare': (98, 'int'),
 'strDifficultyLevelDesc': (99, 'java.lang.String'),
 'unDifficultyLevel': (100, 'long'),
 'iOriginalId': (101, 'long'),
 'stHcScorerInfo': (102, 'proto_ksonginfo.HcScorerInfo'),
 'strAvatarEntry': (103, 'java.lang.String'),
 'str128kSongFileMd5': (104, 'java.lang.String'),
 'iMvHasCaptions': (105, 'int'),
 'iSingerType': (106, 'int'),
 'iMutiSinger': (107, 'int'),
 'vecSeg': (108, 'java.util.ArrayList'),
 'stSuperSoundInfo': (109, 'proto_ksonginfo.SuperSoundInfo'),
 'strOriginSongMid': (110, 'java.lang.String'),
 'stSuperSoundInfoNew': (111, 'proto_ksonginfo.SuperSoundInfoNew'),
 'stTrophyScore': (112, 'proto_ksonginfo.TrophyScore'),
 'stImmersiveSoundEffectInfo': (114, 'proto_ksonginfo.ImmersiveSoundEffectInfo'),
 'lExtraResourceMask': (115, 'long'),
 'stNeuralAudioCodecSong': (116, 'proto_neural_audio_codec.NeuralAudioCodecSong'),
 'iMvHeight': (117, 'int'),
 'iMvWidth': (118, 'int'),
 'standardSeg': (119, 'proto_ksonginfo.Segment'),
 'uContestNoVipLimit': (120, 'long'),
 'iLanguage': (121, 'int'),
 'stCalorieInfo': (122, 'proto_ksonginfo.CalorieInfo'),
 'vecFullSeg': (123, 'java.util.ArrayList')}

GETURL_REQ_SCHEMA = {'ksong_mid': (0, 'java.lang.String'),
 'udid': (1, 'java.lang.String'),
 'accompany_filemid': (2, 'java.lang.String'),
 'song_filemid': (3, 'java.lang.String'),
 'quality': (4, 'int'),
 'mv_vid': (5, 'java.lang.String'),
 'mv_quality': (6, 'int'),
 'iOperator': (7, 'int'),
 'iNetType': (8, 'int'),
 'iCardType': (9, 'long'),
 'mv_file_type': (10, 'int'),
 'strEncodeUgcId': (11, 'java.lang.String'),
 'vctUgcIdData': (12, 'byte[]'),
 'strHQConsumeId': (13, 'java.lang.String'),
 'eSourcel': (14, 'int'),
 'strAuthToken': (15, 'java.lang.String'),
 'mvLowQuality': (16, 'int'),
 'uCodecMask': (17, 'long'),
 'uNeuralCodecMask': (18, 'long'),
 'uTVBackMVID': (20, 'long')}

GETURL_REQ_DEFAULTS = {'ksong_mid': '',
 'udid': '',
 'accompany_filemid': '',
 'song_filemid': '',
 'quality': 0,
 'mv_vid': '',
 'mv_quality': 0,
 'iOperator': 0,
 'iNetType': 0,
 'iCardType': 0,
 'mv_file_type': 0,
 'strEncodeUgcId': '',
 'vctUgcIdData': None,
 'strHQConsumeId': '',
 'eSourcel': 0,
 'strAuthToken': '',
 'mvLowQuality': 0,
 'uCodecMask': 0,
 'uNeuralCodecMask': 0,
 'uTVBackMVID': 0}

GETURL_RSP_SCHEMA = {'accompany_url': (0, 'java.lang.String'),
 'song_url': (1, 'java.lang.String'),
 'ksong_upload_key': (2, 'byte[]'),
 'mv_url': (3, 'java.lang.String'),
 'iDownloadPolicy': (4, 'int'),
 'bIsEncrypted': (5, 'boolean'),
 'iTimeoutMs': (6, 'int'),
 'vBadCdnList': (7, 'java.util.ArrayList'),
 'mvLowbitUrl': (8, 'java.lang.String'),
 'vMediaFmtInfo': (9, 'java.util.ArrayList')}

