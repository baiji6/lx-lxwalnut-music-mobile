import { formatPlayTime } from '../../index'
import { resolveUserApiAdapter } from '@/core/userApi'
import { searchLog } from '@/utils/log'

const log = searchLog

/**
 * Apple Music（am）插件代理源。
 *
 * am 没有内置取流/搜索实现，所有能力都由 user_api 插件提供：
 *   - search   : 关键词搜索（amp-api / 服务端搜索）
 *   - musicUrl : 返回可播地址；如果是加密 HLS，同时返回 keyEndpoint/codec 等 amMeta
 *   - lyric    : 歌词
 *   - pic      : 封面
 *
 * 内置解密模块（FairPlay/Temari）只消费 musicUrl 返回的 amMeta，不在这里做网络请求。
 */
const EMPTY_LYRIC = { lyric: '', tlyric: '', rlyric: '', lxlyric: '' }

const DEFAULT_QUALITYS = ['128k', '320k', 'flac', 'hires']

const getAdapter = () => resolveUserApiAdapter('am').adapter

const requireAdapter = (action) => {
  const adapter = getAdapter()
  if (!adapter) throw new Error('AM 音源需要安装并启用支持 am 的插件')
  if (!adapter[action]) throw new Error(`AM 插件不支持 ${action}`)
  return adapter
}

const getQualitys = () => {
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

const normalizeSearchResult = (data, page, limit) => {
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
  return {
    list,
    allPage: Number(data?.allPage) || 1,
    limit: Number(data?.limit) || limit,
    total: Number(data?.total) || list.length,
    source: 'am',
    page: Number(page) || 1,
  }
}

const am = {
  musicSearch: {
    limit: 30,
    total: 0,
    page: 0,
    allPage: 1,

    async search(keyword, page = 1, limit = 30) {
      const adapter = requireAdapter('search')
      const result = await adapter.search({ keyword, page, limit }).promise
      const normalized = normalizeSearchResult(result, page, limit)
      this.page = page
      this.total = normalized.total
      this.allPage = normalized.allPage
      log.info(`search_done source=am keyword="${keyword}" count=${normalized.list.length}`)
      return normalized
    },
  },

  getMusicUrl(songInfo, type) {
    const adapter = requireAdapter('getMusicUrl')
    return adapter.getMusicUrl(songInfo, type)
  },

  getLyric(songInfo) {
    const adapter = getAdapter()
    if (!adapter?.getLyric) {
      return { promise: Promise.resolve({ ...EMPTY_LYRIC }) }
    }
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
  },

  getPic(songInfo) {
    const adapter = getAdapter()
    if (!adapter?.getPic) return { promise: Promise.resolve('') }
    return adapter.getPic(songInfo)
  },

  getMusicDetailPageUrl() {
    return ''
  },
}

export default am
