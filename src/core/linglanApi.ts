import RNFetchBlob from 'rn-fetch-blob'
import { httpFetch } from '@/utils/request'
import settingState from '@/store/setting/state'
import { log } from '@/utils/log'
import { decryptAmFmp4 } from '@/utils/nativeModules/amDecrypt'
import type { UserApiAmMeta } from './userApi'

/**
 * 聆澜音源（新澜音乐服务）。
 *
 * 仅内置「AM 取流」这一条链路：用户自行购买并在设置页填写 CERU_KEY，
 * App 不内置、不上传任何密钥。接口与聆澜 LX 插件保持一致：
 *   GET  {API_BASE}/music/url?source=am&songId=...&quality=...
 *   POST {API_BASE}/music/key  {source:"am", musicId, uri}
 * Header: X-API-Key
 *
 * Apple Music 返回的是 FairPlay(SAMPLE-AES) 加密的 HLS fMP4：
 * 这里按 master/media m3u8 选出档位 -> 下载整段 fMP4 -> 取两把解密模板
 * （首段预取模板 + 歌曲模板）-> 原生 Rust 解密并重封装为可拖动的 m4a。
 */
export const LINGLAN_API_BASE = 'https://source.shiqianjiang.cn/api'

// Apple Music 全部可用档位一次性展示，实际能否取流以密钥权限为准。
export const LINGLAN_AM_QUALITYS: LX.Quality[] = ['128k', '320k', 'flac', 'hires', 'atmos']

const WEB_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36'

interface LinglanMusicUrlBody {
  code?: number | string
  message?: string
  url?: string
  keyEndpoint?: string
  codec?: string
  kind?: string
  adamId?: string
}

export interface LinglanMusicUrlResult {
  url: string
  type: LX.Quality
  amMeta: UserApiAmMeta
}

interface HlsVariant {
  attrs: Record<string, string>
  uri: string
  codec: string
}

interface AmMediaPlaylist {
  mapUri: string
  mediaUri: string
  prefetchKey: string
  songKey: string
}

export const getLinglanApiKey = (): string =>
  String(settingState.setting['common.linglanApiKey'] ?? '').trim()

export const isLinglanEnabled = (): boolean => getLinglanApiKey().length > 0

const linglanHeaders = (apiKey: string) => ({
  'Content-Type': 'application/json',
  'X-API-Key': apiKey,
  'User-Agent': 'lx-music-mobile/linglan',
})

export const getLinglanMusicUrl = async (
  songInfo: LX.Music.MusicInfo,
  quality: LX.Quality
): Promise<LinglanMusicUrlResult> => {
  const apiKey = getLinglanApiKey()
  if (!apiKey) throw new Error('未配置聆澜 API Key')

  const songId = String(
    (songInfo as any)?.songmid ?? (songInfo as any)?.id ?? (songInfo as any)?.meta?.songId ?? ''
  ).trim()
  if (!songId) throw new Error('歌曲 ID 不存在')

  const { body, statusCode } = await httpFetch(`${LINGLAN_API_BASE}/music/url`, {
    params: { source: 'am', songId, quality },
    headers: linglanHeaders(apiKey),
    timeout: 20000,
  }).promise

  const data = (body ?? {}) as LinglanMusicUrlBody
  const code = Number(data.code)
  if (statusCode !== 200 || !body || Number.isNaN(code)) {
    throw new Error(`聆澜 API 响应异常 (${statusCode})`)
  }
  if (code !== 0 && code !== 200) {
    switch (code) {
      case 403:
        throw new Error('聆澜 API Key 权限不足或已失效')
      case 429:
        throw new Error('请求过速，请稍后再试')
      default:
        throw new Error(data.message || `聆澜 API 错误: ${code}`)
    }
  }
  if (typeof data.url !== 'string' || !/^https?:\/\//.test(data.url)) {
    throw new Error('聆澜 API 未返回有效播放地址')
  }

  return {
    url: data.url,
    type: quality,
    amMeta: {
      keyEndpoint: data.keyEndpoint,
      codec: data.codec,
      kind: data.kind,
      adamId: data.adamId,
    },
  }
}

// ---------------------------------------------------------------------------
// HLS / 解密模板
// ---------------------------------------------------------------------------

const parseAttributeList = (text: string): Record<string, string> => {
  const attrs: Record<string, string> = {}
  let i = 0
  while (i < text.length) {
    const eq = text.indexOf('=', i)
    if (eq < 0) break
    const key = text.slice(i, eq).trim()
    let j = eq + 1
    let value = ''
    if (text[j] === '"') {
      const end = text.indexOf('"', j + 1)
      if (end < 0) break
      value = text.slice(j + 1, end)
      const next = text.indexOf(',', end)
      i = next < 0 ? text.length : next + 1
    } else {
      const end = text.indexOf(',', j)
      value = text.slice(j, end < 0 ? text.length : end)
      i = end < 0 ? text.length : end + 1
    }
    if (key) attrs[key] = value
  }
  return attrs
}

const resolveUrl = (base: string, relative: string): string => {
  const rel = String(relative || '').trim()
  if (!rel) return base
  if (/^https?:\/\//i.test(rel)) return rel
  if (rel.startsWith('//')) return `${base.slice(0, base.indexOf('://') + 1)}${rel}`
  const clean = base.split('?')[0].split('#')[0]
  const slash = clean.lastIndexOf('/')
  return slash >= 0 ? `${clean.slice(0, slash + 1)}${rel}` : rel
}

const fetchText = async (url: string): Promise<string> => {
  const { body, statusCode } = await httpFetch(url, {
    headers: { 'User-Agent': WEB_UA, Accept: '*/*' },
    timeout: 20000,
    skipBusinessCheck: true,
  }).promise
  if (statusCode !== 200 || typeof body !== 'string') {
    throw new Error(`获取 Apple 播放列表失败 (${statusCode})`)
  }
  return body
}

const parseVariants = (text: string, baseUrl: string): HlsVariant[] => {
  const lines = text.split('\n').map((line) => line.trim())
  const variants: HlsVariant[] = []
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (!line.startsWith('#EXT-X-STREAM-INF:')) continue
    const attrs = parseAttributeList(line.slice('#EXT-X-STREAM-INF:'.length))
    let uri = ''
    for (let j = i + 1; j < lines.length; j++) {
      const next = lines[j]
      if (!next || next.startsWith('#')) continue
      uri = next
      break
    }
    if (!uri) continue
    variants.push({
      attrs,
      uri: resolveUrl(baseUrl, uri),
      codec: String(attrs.CODECS ?? '').toLowerCase(),
    })
  }
  return variants
}

const bandwidthOf = (variant: HlsVariant): number =>
  Number(variant.attrs.BANDWIDTH ?? variant.attrs['AVERAGE-BANDWIDTH'] ?? 0) || 0

const pickVariant = (variants: HlsVariant[], quality: LX.Quality): HlsVariant | null => {
  if (!variants.length) return null
  const normal = (variant: HlsVariant) => {
    const audio = String(variant.attrs.AUDIO ?? '').toLowerCase()
    return !audio.includes('binaural') && !audio.includes('downmix')
  }
  const highest = (list: HlsVariant[]) =>
    list.slice().sort((a, b) => bandwidthOf(b) - bandwidthOf(a))[0] ?? null
  const aac = variants.filter((v) => v.codec.includes('mp4a.40.2') && normal(v))

  if (quality === 'atmos') {
    return highest(variants.filter((v) => v.codec.includes('ec-3'))) ?? highest(aac)
  }
  if (quality === 'flac' || quality === 'hires') {
    return highest(variants.filter((v) => v.codec.includes('alac'))) ?? highest(aac)
  }
  if (quality === '320k') {
    const exact = aac.filter(
      (v) => String(v.attrs.AUDIO ?? '').toLowerCase() === 'audio-stereo-256'
    )
    if (exact.length) return exact[0]
    return highest(aac.filter((v) => bandwidthOf(v) >= 200000)) ?? highest(aac)
  }
  const exact128 = aac.filter(
    (v) => String(v.attrs.AUDIO ?? '').toLowerCase() === 'audio-stereo-128'
  )
  if (exact128.length) return exact128[0]
  return highest(aac.filter((v) => bandwidthOf(v) < 200000)) ?? highest(aac)
}

const parseMediaPlaylist = (text: string, baseUrl: string): AmMediaPlaylist => {
  const lines = text.split('\n').map((line) => line.trim())
  let mapUri = ''
  let mediaUri = ''
  let prefetchKey = ''
  let songKey = ''
  for (const line of lines) {
    if (!line) continue
    if (line.startsWith('#EXT-X-MAP:')) {
      const attrs = parseAttributeList(line.slice('#EXT-X-MAP:'.length))
      if (!mapUri && attrs.URI) mapUri = attrs.URI
    } else if (line.startsWith('#EXT-X-KEY:')) {
      const attrs = parseAttributeList(line.slice('#EXT-X-KEY:'.length))
      const uri = String(attrs.URI ?? '')
      if (!uri.startsWith('skd://')) continue
      if (!prefetchKey) prefetchKey = uri
      else if (!songKey) songKey = uri
    } else if (!line.startsWith('#')) {
      if (!mediaUri) mediaUri = line
    }
  }
  return {
    mapUri: mapUri ? resolveUrl(baseUrl, mapUri) : '',
    mediaUri: mediaUri ? resolveUrl(baseUrl, mediaUri) : '',
    prefetchKey,
    songKey,
  }
}

const flatTemplate = (data: Record<string, unknown>): string => {
  const out: Record<string, string> = {}
  for (const key of ['ctx', 'state', 'rcx', 'rax', 'rdx', 'r9', 'rbp']) {
    const value = data?.[key]
    if (value == null) throw new Error(`解密模板缺少字段 ${key}`)
    out[key] = String(value)
  }
  return JSON.stringify(out)
}

const requestTemplate = async (
  apiKey: string,
  musicId: string,
  uri: string
): Promise<string> => {
  const { body, statusCode } = await httpFetch(`${LINGLAN_API_BASE}/music/key`, {
    method: 'post',
    headers: linglanHeaders(apiKey),
    timeout: 20000,
    body: { source: 'am', musicId, uri },
  }).promise
  if (statusCode !== 200) throw new Error(`聆澜解密模板请求失败 (${statusCode})`)
  const root = (body ?? {}) as Record<string, any>
  const code = Number(root.code)
  if (!Number.isNaN(code) && code !== 0 && code !== 200) {
    throw new Error(root.message || `聆澜解密模板错误: ${code}`)
  }
  let data: any = root.data && typeof root.data === 'object' ? root.data : root
  if (typeof data === 'string') {
    try {
      data = JSON.parse(data)
    } catch {
      throw new Error('聆澜解密模板格式异常')
    }
  }
  return flatTemplate(data)
}

let prefetchTemplate: string | null = null
const songTemplates = new Map<string, string>()
const SONG_TEMPLATE_CACHE_MAX = 30

const getPrefetchTemplate = async (apiKey: string): Promise<string> => {
  if (!prefetchTemplate) {
    prefetchTemplate = await requestTemplate(
      apiKey,
      '0',
      'skd://itunes.apple.com/P000000000/s1/e1'
    )
  }
  return prefetchTemplate
}

const getSongTemplate = async (
  apiKey: string,
  adamId: string,
  songKey: string
): Promise<string> => {
  const cacheKey = `${adamId}|${songKey}`
  const cached = songTemplates.get(cacheKey)
  if (cached) return cached
  const template = await requestTemplate(apiKey, adamId, songKey)
  if (songTemplates.size >= SONG_TEMPLATE_CACHE_MAX) {
    const oldest = songTemplates.keys().next().value
    if (oldest) songTemplates.delete(oldest)
  }
  songTemplates.set(cacheKey, template)
  return template
}

// ---------------------------------------------------------------------------
// 本地文件缓存
// ---------------------------------------------------------------------------

const cacheDir = () => RNFetchBlob.fs.dirs.CacheDir

const existsWithData = async (path: string): Promise<boolean> => {
  try {
    if (!(await RNFetchBlob.fs.exists(path))) return false
    const stat = await RNFetchBlob.fs.stat(path)
    return Number(stat.size) > 1024
  } catch {
    return false
  }
}

const inflight = new Map<string, Promise<LinglanMusicUrlResult>>()

const downloadFile = async (url: string, path: string): Promise<void> => {
  // 先写 .part，完整下载后再改名；中途被杀进程不会留下被误判为完整的缓存。
  const partPath = `${path}.part`
  await RNFetchBlob.fs.unlink(partPath).catch(() => {})
  const res = await RNFetchBlob.config({
    path: partPath,
    fileCache: false,
    timeout: 120000,
  }).fetch('GET', url, { 'User-Agent': WEB_UA, Accept: '*/*' })
  const status = res.respInfo?.status ?? 0
  if (status !== 200 && status !== 206) {
    await RNFetchBlob.fs.unlink(partPath).catch(() => {})
    throw new Error(`下载 AM 音频失败 (${status})`)
  }
  if (await RNFetchBlob.fs.exists(path)) await RNFetchBlob.fs.unlink(path).catch(() => {})
  await RNFetchBlob.fs.mv(partPath, path)
}

/**
 * 返回可播放的本地 m4a（`file://`）。内部完成：
 * master m3u8 选档 -> media m3u8 取 skd -> 下载 fMP4 -> 两把模板 -> 原生解密。
 */
export const getLinglanAmPlayUrl = async (
  songInfo: LX.Music.MusicInfo,
  quality: LX.Quality
): Promise<LinglanMusicUrlResult> => {
  const apiKey = getLinglanApiKey()
  if (!apiKey) throw new Error('未配置聆澜 API Key')

  const songId = String(
    (songInfo as any)?.songmid ?? (songInfo as any)?.id ?? (songInfo as any)?.meta?.songId ?? ''
  ).trim()
  if (!songId) throw new Error('歌曲 ID 不存在')

  const cacheKey = `am|${songId}|${quality}`
  const pending = inflight.get(cacheKey)
  if (pending) return pending

  const task = (async (): Promise<LinglanMusicUrlResult> => {
    const info = await getLinglanMusicUrl(songInfo, quality)
    const adamId = String(info.amMeta.adamId ?? songId).trim() || songId
    const decPath = `${cacheDir()}/am_${adamId}_${quality}.m4a`
    const amMeta = { ...info.amMeta, adamId }

    if (await existsWithData(decPath)) {
      log.info(`am_decrypt_cache_hit id=${adamId} quality=${quality}`)
      return { url: `file://${decPath}`, type: quality, amMeta }
    }

    const started = Date.now()
    const master = await fetchText(info.url)
    let variantUrl = info.url
    let codec = String(info.amMeta.codec ?? '')
    if (master.includes('#EXT-X-STREAM-INF:')) {
      const variant = pickVariant(parseVariants(master, info.url), quality)
      if (!variant) throw new Error('AM 播放列表没有可用音质档位')
      variantUrl = variant.uri
      codec = variant.codec
    }

    const media = parseMediaPlaylist(await fetchText(variantUrl), variantUrl)
    const sourceUrl = media.mapUri || media.mediaUri
    if (!sourceUrl) throw new Error('AM 播放列表缺少音频地址')
    if (!media.songKey && !media.prefetchKey) throw new Error('AM 播放列表缺少解密密钥 URI')

    const encPath = `${cacheDir()}/am_${adamId}_${quality}.source.mp4`
    if (!(await existsWithData(encPath))) {
      await downloadFile(sourceUrl, encPath)
    }
    log.info(
      `am_decrypt_download id=${adamId} quality=${quality} codec=${codec || '-'} ` +
        `ms=${Date.now() - started}`
    )

    const prefetchJson = await getPrefetchTemplate(apiKey)
    const songJson = await getSongTemplate(apiKey, adamId, media.songKey || media.prefetchKey)
    try {
      try {
        await decryptAmFmp4(encPath, decPath, prefetchJson, songJson)
      } catch (err) {
        // 模板可能已过期（服务端轮换）：清掉缓存重取一次再试。
        prefetchTemplate = null
        songTemplates.delete(`${adamId}|${media.songKey || media.prefetchKey}`)
        log.warn(`am_decrypt_retry id=${adamId} reason=${(err as Error)?.message || 'unknown'}`)
        const freshPrefetch = await getPrefetchTemplate(apiKey)
        const freshSong = await getSongTemplate(apiKey, adamId, media.songKey || media.prefetchKey)
        await decryptAmFmp4(encPath, decPath, freshPrefetch, freshSong)
      }
    } catch (err) {
      // 密文本身可能已损坏：清掉缓存，下次重新下载。
      await RNFetchBlob.fs.unlink(encPath).catch(() => {})
      throw err
    }
    await RNFetchBlob.fs.unlink(encPath).catch(() => {})
    log.info(
      `am_decrypt_done id=${adamId} quality=${quality} codec=${codec || '-'} ` +
        `ms=${Date.now() - started}`
    )

    return { url: `file://${decPath}`, type: quality, amMeta: { ...amMeta, codec } }
  })()

  inflight.set(cacheKey, task)
  try {
    return await task
  } finally {
    inflight.delete(cacheKey)
  }
}
