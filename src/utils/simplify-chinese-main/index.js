import stMap from './chinese'

// 简 -> 繁 映射反转成 繁 -> 简，用于 JOOX 这类繁体音源的展示与歌词转换
const tsMap = {}
for (const [simplified, traditional] of Object.entries(stMap)) {
  tsMap[traditional] = simplified
}

function simplify(source) {
  let result = []
  for (const char of source) {
    result.push(tsMap[char] || char)
  }
  return result.join('')
}

// simplified.split('').forEach((char, index) => {
//   stMap[char] = traditional[index]
//   // stMap.set(char, traditional[index])
//   // tsMap.set(traditional[index], char)
// })
//     result.push(tsMap.get(char) || char)
//   }

function tranditionalize(source) {
  let result = []
  for (const char of source) {
    result.push(stMap[char] || char)
  }
  return result.join('')
}

// module.exports = {
//   // simplify,
//   tranditionalize,
// }
export { simplify, tranditionalize }
