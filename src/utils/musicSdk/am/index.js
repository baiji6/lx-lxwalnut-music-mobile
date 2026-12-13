import { httpFetch } from '../../request'
import { formatPlayTime } from '../../index'
import { simplify } from '@/utils/simplify-chinese-main'
import { resolveUserApiAdapter } from '@/core/userApi'
import { getLinglanApiKey, getLinglanAmPlayUrl, LINGLAN_AM_QUALITYS } from '@/core/linglanApi'
import { searchLog } from '@/utils/log'

const log = searchLog

/**
 * Apple Music（am）。
 *
 * 搜索/封面/歌词是内置的（amp-api / 第三方歌词），不需要插件。
 * 取流优先走内置的聆澜 API（用户自行配置 API Key）；未配置或失败时
 * 回退到支持 am 的 user_api 插件。
 */
const EMPTY_LYRIC = { lyric: '', tlyric: '', rlyric: '', lxlyric: '' }
const DEFAULT_QUALITYS = [...LINGLAN_AM_QUALITYS]
const DEFAULT_LIMIT = 30

const WEB_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36'
// 搜索默认走中国区；拿不到结果时再退美国区
const STOREFRONTS = ['cn', 'us']
const LANGUAGE = 'zh-Hans'

let developerToken = ''
let developerTokenExp = 0
let tokenPromise = null

const base64UrlDecode = (value) => {
  const normalized = String(value).replace(/-/g, '+').replace(/_/g, '/')
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4)
  return Buffer.from(padded, 'base64').toString('utf8')
}

const parseJwt = (token) => {
  const parts = String(token || '').split('.')
  if (parts.length !== 3) return null
  try {
    return {
      token,
      header: JSON.parse(base64UrlDecode(parts[0])),
      payload: JSON.parse(base64UrlDecode(parts[1])),
    }
  } catch {
    return null
  }
}

const isWebPlayToken = (jwt) => {
  if (!jwt?.payload) return false
  const now = Math.floor(Date.now() / 1000)
  return (
    jwt.payload.iss === 'AMPWebPlay' && typeof jwt.payload.exp === 'number' && jwt.payload.exp > now
  )
}

const fetchText = async (url, headers) => {
  const { body, statusCode } = await httpFetch(url, {
    headers,
    timeout: 20000,
  }).promise
  if (statusCode !== 200) throw new Error(`Apple 请求失败(${statusCode})`)
  return typeof body === 'string' ? body : JSON.stringify(body)
}

/**
 * Web 端 developer token 藏在 storefront 的 browse 页 index js 里（iss=AMPWebPlay）。
 * amp-api 的搜索只需要这个 token，不需要用户登录。
 */
const getDeveloperToken = async (storefront) => {
  if (developerToken && developerTokenExp > Date.now() + 60000) return developerToken
  if (tokenPromise) return tokenPromise

  tokenPromise = (async () => {
    const html = await fetchText(`https://music.apple.com/${storefront}/browse`, {
      'User-Agent': WEB_UA,
      Accept: 'text/html,application/javascript,*/*',
    })
    const matched = /<script\b[^>]*\bsrc=["'](\/assets\/index[^"'\s?#]+\.js)["']/i.exec(html)
    if (!matched) throw new Error('Apple browse 页未找到 index js')
    const js = await fetchText(`https://music.apple.com${matched[1]}`, {
      'User-Agent': WEB_UA,
      Accept: 'text/html,application/javascript,*/*',
    })
    const tokens = js.match(/eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g) ?? []
    let best = null
    for (const token of tokens) {
      const jwt = parseJwt(token)
      if (!isWebPlayToken(jwt)) continue
      if (!best || jwt.payload.exp > best.payload.exp) best = jwt
    }
    if (!best) throw new Error('Apple developer token 未找到')
    developerToken = best.token
    developerTokenExp = best.payload.exp * 1000
    log.info(`am_token_ok storefront=${storefront} exp=${best.payload.exp}`)
    return developerToken
  })().finally(() => {
    tokenPromise = null
  })
  return tokenPromise
}

const appleGet = async (url, storefront) => {
  const token = await getDeveloperToken(storefront)
  const body = await fetchText(url, {
    Authorization: `Bearer ${token}`,
    Origin: 'https://music.apple.com',
    Referer: 'https://music.apple.com/',
    'User-Agent': WEB_UA,
    Accept: 'application/json, text/plain, */*',
  })
  return JSON.parse(body)
}

const artworkUrl = (artwork, size = 1000) => {
  if (!artwork?.url) return ''
  return String(artwork.url)
    .replace('{w}', String(size))
    .replace('{h}', String(size))
    .replace('{f}', 'jpg')
}

const mapAppleSong = (song) => {
  const attrs = song?.attributes ?? {}
  const duration = Number(attrs.durationInMillis)
  return {
    id: String(song.id ?? ''),
    songmid: String(song.id ?? ''),
    name: String(attrs.name ?? ''),
    singer: String(attrs.artistName ?? ''),
    albumName: String(attrs.albumName ?? ''),
    duration: Number.isFinite(duration) ? duration : 0,
    img: artworkUrl(attrs.artwork),
    qualitys: DEFAULT_QUALITYS,
  }
}

const mapItunesSong = (row) => ({
  songmid: String(row.trackId ?? ''),
  id: String(row.trackId ?? ''),
  name: simplify(String(row.trackName ?? '')),
  singer: simplify(String(row.artistName ?? '')),
  albumName: simplify(String(row.collectionName ?? '')),
  duration: Number(row.trackTimeMillis) || 0,
  img: String(row.artworkUrl100 ?? '').replace('100x100bb', '1000x1000bb'),
  qualitys: DEFAULT_QUALITYS,
})

/** iTunes Search 兜底：无需 token，amp-api 401/超时也能出结果 */
const searchItunes = async (keyword, page, limit) => {
  const fetchLimit = Math.min(200, Math.max(limit * page, limit))
  let lastError = null
  for (const [country, lang] of [
    ['tw', 'zh_cn'],
    ['us', 'en_us'],
  ]) {
    try {
      const url =
        `https://itunes.apple.com/search?term=${encodeURIComponent(keyword)}` +
        `&entity=song&media=music&limit=${fetchLimit}` +
        `&country=${country}&lang=${lang}`
      const body = await fetchText(url, { Accept: 'application/json', 'User-Agent': WEB_UA })
      const root = JSON.parse(body)
      const rows = Array.isArray(root?.results) ? root.results : []
      const list = rows
        .slice((page - 1) * limit, page * limit)
        .map(mapItunesSong)
        .filter((item) => item.songmid && item.name)
      if (list.length) return list
    } catch (err) {
      lastError = err
      log.warn(`am_itunes_fail country=${country} reason=${err?.message || 'unknown'}`)
    }
  }
  if (lastError) throw lastError
  return []
}

const searchApple = async (keyword, page, limit) => {
  // 先用 iTunes Search：无 token、快、稳定，作为主搜索
  try {
    const itunesList = await searchItunes(keyword, page, limit)
    if (itunesList.length) return itunesList
  } catch (err) {
    log.warn(`am_itunes_primary_fail reason=${err?.message || 'unknown'}`)
  }

  const offset = Math.max(0, (page - 1) * limit)
  let lastError = null
  for (const storefront of STOREFRONTS) {
    try {
      const url =
        `https://amp-api.music.apple.com/v1/catalog/${storefront}/search` +
        `?term=${encodeURIComponent(keyword)}` +
        `&types=songs&limit=${encodeURIComponent(limit)}` +
        `&offset=${encodeURIComponent(offset)}` +
        `&l=${encodeURIComponent(LANGUAGE)}&platform=web`
      const root = await appleGet(url, storefront)
      const data = root?.results?.songs?.data ?? []
      const resources = root?.resources?.songs ?? {}
      const list = data
        .map((item) => resources[String(item.id)] ?? item)
        .map(mapAppleSong)
        .filter((item) => item.songmid && item.name)
      if (list.length) return list
    } catch (err) {
      lastError = err
      log.warn(`am_search_fail storefront=${storefront} reason=${err?.message || 'unknown'}`)
    }
  }
  if (lastError) throw lastError
  return []
}

const getQualitys = () => {
  if (getLinglanApiKey()) return [...LINGLAN_AM_QUALITYS]
  const list = global.lx?.qualityList?.am
  return Array.isArray(list) && list.length ? list : DEFAULT_QUALITYS
}

const pickQualitys = (item) => {
  if (item?.types?.length) return item.types.map((type) => type?.type ?? type)
  if (item?.qualitys?.length) return item.qualitys.map((type) => type?.type ?? type)
  return getQualitys()
}

const normalizeItem = (item) => {
  if (!item || typeof item !== 'object') return null
  const songmid = String(
    item.songmid ?? item.id ?? item.songId ?? item.adamId ?? item?.meta?.songId ?? ''
  ).trim()
  if (!songmid) return null
  const name = String(item.name ?? item.title ?? '').trim()
  if (!name) return null

  const qualitys = pickQualitys(item)
  const types = qualitys.map((type) => ({
    type,
    size: item?.types?.find?.((t) => t?.type === type)?.size ?? null,
  }))
  const _types = Object.fromEntries(types.map(({ type, size }) => [type, { size }]))
  const img = String(item.img ?? item.picUrl ?? item.cover ?? item?.meta?.picUrl ?? '')

  return {
    ...item,
    id: String(item.id ?? songmid),
    songmid,
    name,
    singer: String(
      item.singer ?? item.artist ?? item.artists?.map?.((a) => a?.name)?.join('、') ?? ''
    ),
    albumName: String(item.albumName ?? item.album ?? ''),
    source: 'am',
    interval:
      typeof item.interval === 'string'
        ? item.interval
        : formatPlayTime(Number(item.duration ?? item.interval ?? 0) / 1000 || 0),
    img,
    lrc: item.lrc ?? null,
    types,
    _types,
    typeUrl: item.typeUrl ?? {},
    meta: {
      ...(item.meta ?? {}),
      songId: songmid,
      picUrl: img,
      qualitys: types,
      _qualitys: _types,
    },
  }
}

const normalizeList = (data) => {
  const rawList = Array.isArray(data)
    ? data
    : Array.isArray(data?.list)
      ? data.list
      : Array.isArray(data?.songs)
        ? data.songs
        : Array.isArray(data?.data?.list)
          ? data.data.list
          : []
  const seen = new Set()
  const list = []
  for (const raw of rawList) {
    const item = normalizeItem(raw)
    if (!item || seen.has(item.songmid)) continue
    seen.add(item.songmid)
    list.push(item)
  }
  return list
}

const getAdapter = () => resolveUserApiAdapter('am').adapter

const requireAdapter = (action) => {
  const adapter = getAdapter()
  if (!adapter) throw new Error('AM 取流需要安装并启用支持 am 的插件')
  if (!adapter[action]) throw new Error(`AM 插件不支持 ${action}`)
  return adapter
}

const formatMs = (ms) => {
  const value = Math.max(0, Math.round(Number(ms) || 0))
  const m = String(Math.floor(value / 60000)).padStart(2, '0')
  const s = String(Math.floor((value % 60000) / 1000)).padStart(2, '0')
  const f = String(value % 1000).padStart(3, '0')
  return `${m}:${s}.${f}`
}

/** 第三方歌词（lyrics.paxsenix.org）：返回 LRC + 逐字 */
const getThirdPartyLyric = async (songmid) => {
  const url = `https://lyrics.paxsenix.org/apple-music/lyrics?id=${encodeURIComponent(songmid)}&ttml=false`
  const body = await fetchText(url, {
    Accept: 'application/json',
    'User-Agent': WEB_UA,
  })
  const root = JSON.parse(body)

  if (typeof root?.lrc === 'string' && root.lrc.trim()) {
    return { ...EMPTY_LYRIC, lyric: root.lrc.trim() }
  }

  const content = Array.isArray(root?.content) ? root.content : []
  const lyricLines = []
  const wordLines = []
  for (const line of content) {
    const start = Number(line?.timestamp) || 0
    const end = Number(line?.endtime) || start
    const textArray = Array.isArray(line?.text) ? line.text : []
    const words = textArray
      .map((word) => ({
        start: Number(word?.timestamp) || start,
        end: Number(word?.endtime) || end,
        text: String(word?.text ?? ''),
      }))
      .filter((word) => word.text)
    if (words.length) {
      const text = words
        .map((w) => w.text)
        .join('')
        .trim()
      if (!text) continue
      lyricLines.push(`[${formatMs(start)}]${text}`)
      wordLines.push(
        `[${formatMs(start)}]${words
          .map(
            (word) =>
              `<${Math.max(0, word.start - start)},${Math.max(1, word.end - word.start)}>${word.text}`
          )
          .join('')}`
      )
    } else {
      const text = String(line?.plain ?? '').trim()
      if (text) lyricLines.push(`[${formatMs(start)}]${text}`)
    }
  }
  return {
    lyric: lyricLines.join('\n'),
    tlyric: '',
    rlyric: '',
    lxlyric: wordLines.length ? `[lx:force-word]\n${wordLines.join('\n')}` : '',
  }
}

const am = {
  musicSearch: {
    limit: DEFAULT_LIMIT,
    total: 0,
    page: 0,
    allPage: 1,

    async search(keyword, page = 1, limit = DEFAULT_LIMIT) {
      const adapter = getAdapter()
      let list = []
      if (adapter?.search) {
        try {
          const result = await adapter.search({ keyword, page, limit }).promise
          list = normalizeList(result)
        } catch (err) {
          log.warn(
            `am_plugin_search_fail reason=${err?.message || 'unknown'} action=fallback_builtin`
          )
        }
      }
      if (!list.length) {
        // 插件没有 search 或插件失败时，走内置 Apple 搜索（amp-api → iTunes 兜底）
        list = normalizeList(await searchApple(keyword, page, limit))
      }
      this.page = page
      this.total = list.length
      this.allPage = 1
      log.info(`search_done source=am keyword="${keyword}" count=${list.length}`)
      return {
        list,
        allPage: 1,
        limit,
        total: list.length,
        source: 'am',
        page,
      }
    },
  },

  getMusicUrl(songInfo, type) {
    // 配置了聆澜 API Key 时，AM 取流直接走内置接口，不再依赖 am 插件。
    if (getLinglanApiKey()) {
      return {
        canceleFn() {},
        promise: getLinglanAmPlayUrl(songInfo, type)
          .then((result) => ({
            type: result.type,
            url: result.url,
            isQualityFallback: false,
            amMeta: result.amMeta,
          }))
          .catch((err) => {
            const adapter = getAdapter()
            if (!adapter?.getMusicUrl) throw err
            log.warn(`am_linglan_fail reason=${err?.message || 'unknown'} action=fallback_plugin`)
            return adapter.getMusicUrl(songInfo, type).promise
          }),
      }
    }
    const adapter = requireAdapter('getMusicUrl')
    return adapter.getMusicUrl(songInfo, type)
  },

  getLyric(songInfo) {
    const adapter = getAdapter()
    if (adapter?.getLyric) {
      const request = adapter.getLyric(songInfo)
      request.promise = Promise.resolve(request.promise).then((data) => {
        if (typeof data === 'string') return { ...EMPTY_LYRIC, lyric: data }
        if (data && typeof data === 'object') {
          return {
            lyric: typeof data.lyric === 'string' ? data.lyric : '',
            tlyric: typeof data.tlyric === 'string' ? data.tlyric : '',
            rlyric: typeof data.rlyric === 'string' ? data.rlyric : '',
            lxlyric: typeof data.lxlyric === 'string' ? data.lxlyric : '',
          }
        }
        return { ...EMPTY_LYRIC }
      })
      return request
    }

    const songmid = String(songInfo?.songmid ?? songInfo?.id ?? '').trim()
    return {
      promise: songmid
        ? getThirdPartyLyric(songmid).catch((err) => {
            log.warn(`am_lyric_fail id=${songmid} reason=${err?.message || 'unknown'}`)
            return { ...EMPTY_LYRIC }
          })
        : Promise.resolve({ ...EMPTY_LYRIC }),
    }
  },

  getPic(songInfo) {
    const existing = songInfo?.img ?? songInfo?.meta?.picUrl
    const adapter = getAdapter()
    if (adapter?.getPic) return adapter.getPic(songInfo)
    return { promise: Promise.resolve(existing ?? '') }
  },

  getMusicDetailPageUrl(songInfo) {
    const songmid = String(songInfo?.songmid ?? songInfo?.id ?? '').trim()
    return songmid ? `https://music.apple.com/song/${encodeURIComponent(songmid)}` : ''
  },
}

export default am
