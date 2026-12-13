import { httpFetch } from '@/utils/request'
import settingState from '@/store/setting/state'
import type { UserApiAmMeta } from './userApi'

/**
 * 聆澜音源（新澜音乐服务）。
 *
 * 仅内置「AM 取流」这一条链路：用户自行购买并在设置页填写 CERU_KEY，
 * App 不内置、不上传任何密钥。接口与聆澜 LX 插件保持一致：
 *   GET {API_BASE}/music/url?source=am&songId=...&quality=...
 *   Header: X-API-Key
 */
export const LINGLAN_API_BASE = 'https://source.shiqianjiang.cn/api'

// Apple Music 全部可用档位一次性展示，实际能否取流以密钥权限为准。
export const LINGLAN_AM_QUALITYS: LX.Quality[] = ['128k', '320k', 'flac', 'hires', 'atmos']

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

export const getLinglanApiKey = (): string =>
  String(settingState.setting['common.linglanApiKey'] ?? '').trim()

export const isLinglanEnabled = (): boolean => getLinglanApiKey().length > 0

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
    headers: {
      'Content-Type': 'application/json',
      'X-API-Key': apiKey,
      'User-Agent': 'lx-music-mobile/linglan',
    },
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
