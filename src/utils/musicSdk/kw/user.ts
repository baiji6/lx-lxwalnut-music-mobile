// 酷我音乐登录与用户数据 —— 移植自 baiji-music（lib/network/kuwo/kuwo_auth.dart）
//
// 协议要点：
//   GET https://i.kuwo.cn/<path>?f=ar&q=<DES(query)>
//   q = base64(DES-ECB(formEncodedQuery, "kwks&@69"))，外层 q 不再编码
//   响应体 = base64(DES-ECB(JSON, sx))，sx 是查询串里自带的 8 位纯数字
//   设备元数据走 `Cookies`（复数）头，而不是标准 `Cookie`
//
// 会话以 key=value 形式保存在 common.kw_cookie，与项目现有的 cookie 清洗、
// 账号校验、会话版本、WebDAV 同步机制完全兼容。

import AsyncStorage from '@react-native-async-storage/async-storage'
import { stringMd5 } from 'react-native-quick-md5'
import { httpFetch } from '../../request'
import { newResponseKey, openResponse, sealQuery } from './cipher'

const HOST = 'https://i.kuwo.cn'
const PASSWORD_PATH = '/US_NEW/kuwo/login_kw'
const SMS_SEND_PATH = '/US_NEW/kuwo/send_sms'
const SMS_LOGIN_PATH = '/US_NEW/kuwo/login_sms'
const AUTO_LOGIN_PATH = '/US_NEW/kuwo/login/auto_login'
const PROFILE_PATH = '/userinfo/lua_get_user_and_follow'
const NPL_HOST = 'http://nplserver.kuwo.cn/pl.svc'

const CLIENT_VERSION = '12.2.2.0'
const CLIENT_SOURCE = 'kwplayer_ar_12.2.2.0_newpcguanwangmobile.apk'
const QIMEI36 = 'f2ce3c2ef68ddfd1b2bea7ed00001f314716'
const ROM = 'lx_music_mobile/26.12.28'
const DEVICE_NAME = 'lx music'
const SMS_CODE_LENGTH = 5

const K_DEVICE_USER = 'kuwo_device_user'
const K_ANDROID_ID = 'kuwo_device_android_id'
const K_APP_UID = 'kuwo_device_app_uid'

export class KwAuthError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'KwAuthError'
  }
}

export interface KwDevice {
  deviceUser: string
  androidId: string
  appUid: string
}

export interface KwSession {
  uid: string
  sid: string
  nickname?: string
  avatar?: string
  username?: string
  deviceUser?: string
  androidId?: string
  appUid?: string
  loginType?: 'sms' | 'password'
}

export interface KwSmsChallenge {
  phone: string
  serverTm: string
  deviceUser: string
  appUid: string
}

export interface KwUserPlaylist {
  id: string
  title: string
  pic: string
  musicnum: number
  type: string
  info: string
  uid: string
  isFavorites: boolean
}

export const isValidPhone = (phone: string): boolean => /^1[3-9]\d{9}$/.test(phone.trim())

const md5Upper = (text: string): string => stringMd5(text).toUpperCase()

/** secret = MD5_upper(MD5_upper("imbadboy@!153") + MD5_upper(phone + "4" + tm)) */
export const smsSecret = (phone: string, tm: string): string =>
  md5Upper(`${md5Upper('imbadboy@!153')}${md5Upper(`${phone}4${tm}`)}`)

const b64Encode = (text: string): string => {
  const bytes: number[] = []
  const utf8 = encodeURIComponent(text).replace(/%([0-9A-F]{2})/g, (_, hex: string) =>
    String.fromCharCode(parseInt(hex, 16))
  )
  for (let i = 0; i < utf8.length; i++) bytes.push(utf8.charCodeAt(i) & 0xff)
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
  let out = ''
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i]
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0
    out +=
      chars[b0 >> 2] +
      chars[((b0 & 3) << 4) | (b1 >> 4)] +
      (i + 1 < bytes.length ? chars[((b1 & 15) << 2) | (b2 >> 6)] : '=') +
      (i + 2 < bytes.length ? chars[b2 & 63] : '=')
  }
  return out
}

const formEncode = (params: Record<string, string>): string =>
  Object.entries(params)
    .map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(value)}`)
    .join('&')

const randomHex32 = (): string => {
  const bytes = new Uint8Array(16)
  if (global.crypto?.getRandomValues) global.crypto.getRandomValues(bytes)
  else for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256)
  // 类 UUIDv4：酷我的 valid_id 按此形状校验
  bytes[6] = (bytes[6] & 15) | 64
  bytes[8] = (bytes[8] & 63) | 128
  return [...bytes].map((v) => v.toString(16).padStart(2, '0')).join('')
}

const randomAppUid = (): string => {
  const bytes = new Uint8Array(9)
  if (global.crypto?.getRandomValues) global.crypto.getRandomValues(bytes)
  else for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256)
  return '9' + [...bytes].map((v) => v % 10).join('')
}

const metadata = (device: Partial<KwDevice>, uid = '0', sid = '0'): string =>
  `user=${device.deviceUser || ''},ct=11,cv=12220,chid=newpcguanwangmobile,` +
  `QIMEI36=${QIMEI36},tmeAppID=kwplayer,loginUid=${uid},loginSid=${sid},` +
  `appUid=${device.appUid || ''},rom=${ROM},`

const errorText = (body: Record<string, any>): string | undefined => {
  for (const key of ['msg', 'text', 'message', 'error']) {
    const value = String(body[key] ?? '').trim()
    if (value && value !== 'fail' && value !== 'null') return value
  }
  return undefined
}

const requestAr = async (
  path: string,
  params: Record<string, string>,
  meta?: string
): Promise<Record<string, any>> => {
  const sx = newResponseKey()
  const plain = formEncode({ ...params, sx })
  const q = sealQuery(plain)
  const url = `${HOST}${path}?f=ar&q=${q}`
  const { statusCode, body } = await httpFetch(url, {
    headers: {
      Accept: 'application/json',
      ...(meta ? { Cookies: meta } : {}),
    },
    skipBusinessCheck: true,
  }).promise
  if (statusCode !== 200) throw new KwAuthError(`酷我服务器返回 HTTP ${statusCode}`)
  const text = typeof body === 'string' ? body.trim() : ''
  if (!text) throw new KwAuthError('酷我服务器没有返回内容')
  let jsonText: string
  try {
    jsonText = openResponse(text, sx)
  } catch {
    throw new KwAuthError('酷我响应解密失败，请稍后重试')
  }
  let data: any
  try {
    data = JSON.parse(jsonText)
  } catch {
    throw new KwAuthError('酷我响应格式不正确')
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new KwAuthError('酷我响应格式不正确')
  }
  return data
}

// ==================== 会话序列化（common.kw_cookie） ====================

export const stringifyKwSession = (session: KwSession): string => {
  const fields: Record<string, string> = {
    kw_uid: session.uid,
    kw_sid: session.sid,
    kw_device_user: session.deviceUser || '',
    kw_android_id: session.androidId || '',
    kw_app_uid: session.appUid || '',
    kw_nickname: session.nickname || '',
    kw_avatar: session.avatar || '',
    kw_username: session.username || '',
    kw_login_type: session.loginType || '',
  }
  return Object.entries(fields)
    .filter(([, value]) => !!value)
    .map(([key, value]) => `${key}=${encodeURIComponent(value)}`)
    .join('; ')
}

export const parseKwSession = (raw?: string | null): KwSession | null => {
  if (!raw) return null
  const fields = new Map<string, string>()
  for (const part of String(raw).split(';')) {
    const eq = part.indexOf('=')
    if (eq <= 0) continue
    const key = part.slice(0, eq).trim()
    const value = part.slice(eq + 1).trim()
    try {
      fields.set(key, decodeURIComponent(value))
    } catch {
      fields.set(key, value)
    }
  }
  const uid = fields.get('kw_uid') || ''
  const sid = fields.get('kw_sid') || ''
  if (!uid || !sid) return null
  return {
    uid,
    sid,
    deviceUser: fields.get('kw_device_user') || '',
    androidId: fields.get('kw_android_id') || '',
    appUid: fields.get('kw_app_uid') || '',
    nickname: fields.get('kw_nickname') || '',
    avatar: fields.get('kw_avatar') || '',
    username: fields.get('kw_username') || '',
    loginType: (fields.get('kw_login_type') as 'sms' | 'password') || undefined,
  }
}

// ==================== 设备身份 ====================

export const getKwDevice = async (session?: KwSession | null): Promise<KwDevice> => {
  const cached: Partial<KwDevice> = {
    deviceUser: session?.deviceUser,
    androidId: session?.androidId,
    appUid: session?.appUid,
  }
  const keys: Array<[keyof KwDevice, string]> = [
    ['deviceUser', K_DEVICE_USER],
    ['androidId', K_ANDROID_ID],
    ['appUid', K_APP_UID],
  ]
  for (const [field, key] of keys) {
    if (cached[field]) continue
    try {
      const saved = await AsyncStorage.getItem(key)
      if (saved) cached[field] = saved
    } catch {}
  }
  let changed = false
  if (!cached.deviceUser || cached.deviceUser.length !== 32) {
    cached.deviceUser = randomHex32()
    changed = true
  }
  if (!cached.androidId || cached.androidId.length !== 32) {
    cached.androidId = randomHex32()
    changed = true
  }
  if (!cached.appUid || cached.appUid.startsWith('0') || !/^\d+$/.test(cached.appUid)) {
    cached.appUid = randomAppUid()
    changed = true
  }
  if (changed) {
    await Promise.all([
      AsyncStorage.setItem(K_DEVICE_USER, cached.deviceUser!),
      AsyncStorage.setItem(K_ANDROID_ID, cached.androidId!),
      AsyncStorage.setItem(K_APP_UID, cached.appUid!),
    ]).catch(() => {})
  }
  return { deviceUser: cached.deviceUser!, androidId: cached.androidId!, appUid: cached.appUid! }
}

// ==================== 登录流程 ====================

const parseSession = (body: Record<string, any>): KwSession => {
  if (String(body.ret ?? body.result ?? '') !== 'succ') {
    throw new KwAuthError(errorText(body) || '酷我登录失败')
  }
  const sid = String(body.sid ?? '')
  let userInfo: any = body.userInfo
  if (typeof userInfo === 'string') {
    try {
      userInfo = JSON.parse(userInfo)
    } catch {
      userInfo = null
    }
  }
  const uid = String(userInfo?.uid ?? userInfo?.UID ?? '')
  if (!uid || !sid) throw new KwAuthError('酷我登录响应不完整')
  return {
    uid,
    sid,
    nickname: String(userInfo?.nickName ?? userInfo?.nickname ?? ''),
  }
}

const fillProfile = async (session: KwSession, device: KwDevice): Promise<KwSession> => {
  try {
    const body = await requestAr(
      PROFILE_PATH,
      {
        uid: session.uid,
        tid: session.uid,
        src: CLIENT_SOURCE,
        version: CLIENT_VERSION,
        dev_id: device.appUid,
        app_id: device.appUid,
        user: device.deviceUser,
        from: 'android',
      },
      metadata(device, session.uid, session.sid)
    )
    const info = body.info
    if (Array.isArray(info) && info.length && info[0] && typeof info[0] === 'object') {
      const m = info[0]
      return {
        ...session,
        nickname: String(m.nickname ?? m.nickName ?? session.nickname ?? ''),
        avatar: String(m.picture ?? m.pic ?? session.avatar ?? ''),
      }
    }
  } catch {}
  return session
}

/** 账号密码登录（账号可为用户名 / 手机号 / 邮箱）。 */
export const loginWithPassword = async (
  username: string,
  password: string,
  device?: KwDevice
): Promise<KwSession> => {
  const u = username.trim()
  if (!u) throw new KwAuthError('请输入账号')
  if (!password) throw new KwAuthError('请输入密码')
  const dev = device ?? (await getKwDevice())
  const body = await requestAr(
    PASSWORD_PATH,
    {
      username: u,
      password: b64Encode(password),
      dev_id: dev.appUid,
      user: dev.deviceUser,
      dev_name: DEVICE_NAME,
      urlencode: '0',
      src: CLIENT_SOURCE,
      devResolution: '0*0',
      from: 'android',
      devType: 'SDK',
      version: CLIENT_VERSION,
    },
    metadata(dev)
  )
  const session = parseSession(body)
  const full = await fillProfile({ ...session, username: u, loginType: 'password', ...dev }, dev)
  return full
}

/** 发送短信验证码（仅中国大陆手机号，验证码 5 位）。 */
export const sendSms = async (phone: string, device?: KwDevice): Promise<KwSmsChallenge> => {
  const p = phone.trim()
  if (!isValidPhone(p)) throw new KwAuthError('请输入 11 位中国大陆手机号')
  const dev = device ?? (await getKwDevice())
  const tm = String(Date.now())
  const body = await requestAr(
    SMS_SEND_PATH,
    {
      mobile: p,
      type: '4',
      tm,
      secret: smsSecret(p, tm),
      src: CLIENT_SOURCE,
      version: CLIENT_VERSION,
      dev_id: dev.appUid,
      user: dev.deviceUser,
      dev_name: DEVICE_NAME,
      devType: 'SDK',
      from: 'android',
      devResolution: '0*0',
    },
    metadata(dev)
  )
  if (String(body.result ?? body.ret ?? '') !== 'succ') {
    throw new KwAuthError(errorText(body) || '验证码发送失败')
  }
  const serverTm = String(body.tm ?? '')
  if (!serverTm || serverTm === '0') throw new KwAuthError('验证码发送失败（服务端未返回凭证）')
  return { phone: p, serverTm, deviceUser: dev.deviceUser, appUid: dev.appUid }
}

/** 用短信验证码登录。 */
export const loginWithSms = async (challenge: KwSmsChallenge, code: string): Promise<KwSession> => {
  const c = code.trim()
  if (c.length !== SMS_CODE_LENGTH || !/^\d+$/.test(c)) {
    throw new KwAuthError(`请输入 ${SMS_CODE_LENGTH} 位数字验证码`)
  }
  const dev: KwDevice = {
    deviceUser: challenge.deviceUser,
    androidId: '',
    appUid: challenge.appUid,
  }
  const body = await requestAr(
    SMS_LOGIN_PATH,
    {
      mobile: challenge.phone,
      code: c,
      tm: challenge.serverTm,
      src: CLIENT_SOURCE,
      version: CLIENT_VERSION,
      dev_id: challenge.appUid,
      dev_name: DEVICE_NAME,
      devType: 'SDK',
      from: 'android',
      devResolution: '0*0',
    },
    metadata(dev)
  )
  const session = parseSession(body)
  const full = await fillProfile({ ...session, loginType: 'sms', ...dev }, dev)
  // 补齐 androidId，保证后续会话元数据完整
  return getKwDevice(full).then((complete) => ({ ...full, ...complete }))
}

/** 会话续期（换新 sid，不需要密码）。 */
export const renewSession = async (current: KwSession): Promise<KwSession> => {
  const dev = await getKwDevice(current)
  const body = await requestAr(
    AUTO_LOGIN_PATH,
    {
      uid: current.uid,
      sid: current.sid,
      username: '',
      password: '',
      dev_id: dev.appUid,
      dev_name: DEVICE_NAME,
      user: dev.deviceUser,
      src: CLIENT_SOURCE,
      urlencode: '1',
      devResolution: '0*0',
      devType: 'SDK',
      from: 'android',
      version: CLIENT_VERSION,
    },
    metadata(dev, current.uid, current.sid)
  )
  const renewed = parseSession(body)
  return {
    ...current,
    ...dev,
    uid: renewed.uid,
    sid: renewed.sid,
    nickname: renewed.nickname || current.nickname,
  }
}

/** 账号校验 / 获取个人资料，返回给 platformAccount 使用。 */
export const getUserInfo = async (
  cookie: string
): Promise<{ name: string; avatar: string; userId?: string }> => {
  const session = parseKwSession(cookie)
  if (!session) throw new KwAuthError('酷我登录已过期，请重新登录')
  const dev = await getKwDevice(session)
  const body = await requestAr(
    PROFILE_PATH,
    {
      uid: session.uid,
      tid: session.uid,
      src: CLIENT_SOURCE,
      version: CLIENT_VERSION,
      dev_id: dev.appUid,
      app_id: dev.appUid,
      user: dev.deviceUser,
      from: 'android',
    },
    metadata(dev, session.uid, session.sid)
  )
  const info = body.info
  if (!Array.isArray(info) || !info.length || !info[0] || typeof info[0] !== 'object') {
    if (String(body.result ?? body.ret ?? 'succ') === 'fail') {
      throw new KwAuthError(errorText(body) || '酷我登录已过期，请重新登录')
    }
    return {
      name: session.nickname || '',
      avatar: session.avatar || '',
      userId: session.uid,
    }
  }
  const m = info[0]
  return {
    name: String(m.nickname ?? m.nickName ?? session.nickname ?? ''),
    avatar: String(m.picture ?? m.pic ?? session.avatar ?? ''),
    userId: session.uid,
  }
}

// ==================== 用户歌单 ====================

const normalizeCover = (url: string): string => {
  if (!url) return ''
  return url.startsWith('http://') ? `https://${url.slice(7)}` : url
}

/** 拉当前用户的全部歌单（含默认列表、我喜欢听、自建、收藏），分页直到取全。 */
export const getUserPlaylists = async (uid: string, cookie = ''): Promise<KwUserPlaylist[]> => {
  const session = parseKwSession(cookie)
  const dev = session ? await getKwDevice(session) : null
  const out: KwUserPlaylist[] = []
  const seen = new Set<string>()
  const rn = 100
  for (let pn = 0; pn < 20; pn++) {
    const { statusCode, body } = await httpFetch(
      `${NPL_HOST}?op=getuserlist&uid=${encodeURIComponent(uid)}&pn=${pn}&rn=${rn}` +
        `&encode=utf8&keyset=pl2012&identity=kuwo&pcmp4=1&vipver=MUSIC_9.0.5.0_W1&newver=1`,
      {
        headers: dev && session
          ? { Cookies: metadata(dev, session.uid, session.sid), 'User-Agent': 'Mozilla/5.0' }
          : { 'User-Agent': 'Mozilla/5.0' },
        skipBusinessCheck: true,
      }
    ).promise
    const data: any = body
    if (statusCode !== 200 || data?.result !== 'ok') break
    const rawList: any[] = Array.isArray(data.plist) ? data.plist : []
    for (const item of rawList) {
      const id = String(item?.id ?? '')
      const title = String(item?.title ?? '').trim()
      const type = String(item?.type ?? '')
      // ORDER / PLAYLIST 为无标题占位容器，跳过
      if (!id || !title || seen.has(id)) continue
      seen.add(id)
      out.push({
        id,
        title,
        pic: normalizeCover(String(item?.pic ?? '')),
        musicnum: Number(item?.musicnum ?? 0) || 0,
        type,
        info: String(item?.info ?? ''),
        uid: String(item?.uid ?? uid),
        isFavorites: type === 'MYFAVORITE' || title === '我喜欢听',
      })
    }
    if (rawList.length < rn || out.length >= Number(data.total ?? 0)) break
  }
  return out
}

export default {
  loginWithPassword,
  sendSms,
  loginWithSms,
  renewSession,
  getUserInfo,
  getUserPlaylists,
  getKwDevice,
  parseKwSession,
  stringifyKwSession,
  isValidPhone,
}
