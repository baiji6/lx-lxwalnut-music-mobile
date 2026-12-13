import { NativeModules } from 'react-native'

const { AmDecryptModule } = NativeModules

export const isAmDecryptAvailable = typeof AmDecryptModule?.decryptFmp4 === 'function'

/**
 * 解密 Apple Music fMP4 并输出可拖动的本地 m4a。
 * prefetchJson / songJson 为已拍平的 40020 模板（仅含 ctx/state/rcx/rax/rdx/r9/rbp）。
 */
export const decryptAmFmp4 = async (
  inputPath: string,
  outputPath: string,
  prefetchJson: string,
  songJson: string
): Promise<string> => {
  if (!isAmDecryptAvailable) {
    throw new Error('当前安装包缺少 AM 解密模块')
  }
  await AmDecryptModule.decryptFmp4(inputPath, outputPath, prefetchJson, songJson)
  return outputPath
}
