import { httpFetch } from '../../request'
import { formatPlayTime } from '../../index'
import { simplify } from '@/utils/simplify-chinese-main'
import { searchLog } from '@/utils/log'

const log = searchLog

const SEARCH_URL = 'https://cache.api.joox.com/openjoox/v3/search'
const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36'
const COOKIE =
  'wmid=142420656; user_type=1; country=id; session_key=2a5d97d05dc8fe238150184eaf3519ad;'

const headers = {
  'User-Agent': UA,
  Cookie: COOKIE,
  'X-Forwarded-For': '36.73.34.109',
  Accept: 'application/json',
}

// 服务端固定每页返回 10 首，pagesize/limit 等参数都会被忽略；
// 实测 page=3 起开始重复第 2 页，所以只提供第一页，避免列表里出现重复条目。
const PAGE_SIZE = 10

// 搜索接口不返回逐首档位与体积，先只声明有损两档占位；
// 真实档位由 core/search/music.ts 调 fetchActualQualities 按歌曲实际拥有情况重建。
const BUILTIN_QUALITYS = ['320k', '128k']

const getQualitys = () => BUILTIN_QUALITYS

const pickCover = (images) => {
  if (!Array.isArray(images) || !images.length) return ''
  let best = ''
  let bestWidth = -1
  for (const img of images) {
    const url = typeof img?.url === 'string' ? img.url : ''
    if (!url) continue
    const width = Number(img.width) || 0
    if (width > bestWidth) {
      best = url
      bestWidth = width
    }
  }
  return best
}

export default {
  limit: PAGE_SIZE,
  total: 0,
  page: 0,
  allPage: 1,

  musicSearch(str, page = 1) {
    return httpFetch(SEARCH_URL, {
      headers,
      params: { keyword: str, page, pagesize: PAGE_SIZE },
    }).promise.then(({ body }) => {
      return typeof body === 'string' ? JSON.parse(body) : body
    })
  },

  filterData(rawData) {
    const list = []
    const ids = new Set()
    const sections = Array.isArray(rawData?.section_list) ? rawData.section_list : []
    const qualitys = getQualitys()

    for (const section of sections) {
      // section_type 0 是 Tracks；其它是歌手/专辑/歌单/用户，忽略
      if (section?.section_type !== 0) continue
      for (const item of section.item_list ?? []) {
        // 同一首歌在 JOOX 会按不同专辑给出多个 song 条目，全部平铺展示
        for (const song of item?.song ?? []) {
          const songInfo = song?.song_info
          if (!songInfo?.id) continue
          const id = String(songInfo.id)
          if (ids.has(id)) continue
          ids.add(id)

          const duration = Number(songInfo.play_duration)
          list.push({
            // JOOX 是繁体音源，歌名/歌手/专辑统一转简体展示
            singer: simplify(
              (songInfo.artist_list ?? [])
                .map((artist) => artist?.name)
                .filter(Boolean)
                .join('、')
            ),
            name: simplify(typeof songInfo.name === 'string' ? songInfo.name : ''),
            albumName: simplify(
              typeof songInfo.album_name === 'string' ? songInfo.album_name : ''
            ),
            songmid: id,
            source: 'joox',
            interval: formatPlayTime(Number.isFinite(duration) ? duration : 0),
            img: pickCover(songInfo.images),
            lrc: null,
            types: qualitys.map((type) => ({ type, size: null })),
            _types: Object.fromEntries(qualitys.map((type) => [type, { size: null }])),
            typeUrl: {},
          })
        }
      }
    }

    return list
  },

  search(str, page = 1) {
    if (page > 1) {
      return Promise.resolve({
        list: [],
        allPage: 1,
        limit: PAGE_SIZE,
        total: 0,
        source: 'joox',
      })
    }

    return this.musicSearch(str, 1)
      .then((result) => {
        if (result?.error_code) throw new Error(`JOOX 搜索失败(${result.error_code})`)
        const list = this.filterData(result)
        this.page = 1
        this.total = list.length
        this.allPage = 1
        log.info(`search_done source=joox keyword="${str}" count=${list.length}`)

        return {
          list,
          allPage: 1,
          limit: PAGE_SIZE,
          total: list.length,
          source: 'joox',
        }
      })
      .catch((err) => {
        log.error(`request_failed source=joox stage=search reason=${err?.message || 'unknown'}`)
        throw err
      })
  },
}
