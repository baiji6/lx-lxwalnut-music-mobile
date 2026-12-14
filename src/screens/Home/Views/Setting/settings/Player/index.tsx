import { memo, useCallback, useEffect, useRef } from 'react'
import { useI18n } from '@/lang'
import { useSettingValue } from '@/store/setting/hook'
import { updateSetting } from '@/core/common'
import { toast } from '@/utils/tools'

import Section from '../../components/Section'
import IsEnableWordByWordLyric from '../Basic/IsEnableWordByWordLyric'
import IsShowBluetoothLyric from './IsShowBluetoothLyric'
import IsPlayDetailKeepAwake from '../Basic/IsPlayDetailKeepAwake'
import IsEnableAudioPreload from './IsEnableAudioPreload'
import IsEnableCacheValidation from './IsEnableCacheValidation'
import IsAutoCleanPlayedList from './IsAutoCleanPlayedList'
import IsHandleAudioFocus from './IsHandleAudioFocus'
import IsShowLyricTranslation from './IsShowLyricTranslation'
import IsShowLyricRoma from './IsShowLyricRoma'
import IsLyricBold from './IsLyricBold'
import PlayHighQuality from './PlayHighQuality'
import LiquidGlassSettings from './LiquidGlassSettings'
import IsS2T from './IsS2T'
import IsEnableAutoToggleSource from './IsEnableAutoToggleSource'
import ToggleSourceMaxRetry from './ToggleSourceMaxRetry'
import RequestTimeout from './RequestTimeout'
import FailureStrategy from './FailureStrategy'
import IsEnableBuiltinAm from './IsEnableBuiltinAm'
import PlayerLayoutSettings from '../PlayerLayoutSettings'

export const PlayerStyleSettings = () => {
  const t = useI18n()
  const showLiquidGlass = useSettingValue('debug.showLiquidGlass') === true
  const showBuiltinAmSwitch = useSettingValue('player.showBuiltinAmSwitch')
  const taps = useRef(0)
  const resetTimer = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(
    () => () => {
      if (resetTimer.current) clearTimeout(resetTimer.current)
    },
    []
  )

  const handleTitlePress = useCallback(() => {
    if (showBuiltinAmSwitch) return
    taps.current += 1
    if (resetTimer.current) clearTimeout(resetTimer.current)
    resetTimer.current = setTimeout(() => {
      taps.current = 0
    }, 1500)
    if (taps.current >= 10) {
      taps.current = 0
      if (resetTimer.current) clearTimeout(resetTimer.current)
      updateSetting({ 'player.showBuiltinAmSwitch': true })
      toast('已解锁「开启内置AM接口」开关')
    }
  }, [showBuiltinAmSwitch])

  return (
    <Section title={t('setting_player')} sectionId="setting_player" onTitlePress={handleTitlePress}>
      <IsEnableWordByWordLyric />
      <IsEnableAudioPreload />
      <IsEnableCacheValidation />
      <IsShowBluetoothLyric />
      <IsPlayDetailKeepAwake />
      <IsAutoCleanPlayedList />
      <IsHandleAudioFocus />
      <IsShowLyricTranslation />
      <IsShowLyricRoma />
      <IsLyricBold />
      <IsS2T />
      <PlayHighQuality />
      {showLiquidGlass ? <LiquidGlassSettings /> : null}
    </Section>
  )
}

export const PlayerStrategySettings = () => {
  const t = useI18n()
  return (
    <Section title={t('setting_play_strategy')} sectionId="setting_play_strategy">
      <RequestTimeout />
      <IsEnableAutoToggleSource />
      <ToggleSourceMaxRetry />
      <FailureStrategy />
    </Section>
  )
}

export const BuiltinAmSettings = () => {
  const visible = useSettingValue('player.showBuiltinAmSwitch')
  if (!visible) return null
  return (
    <Section title="AM 接口" showTitle>
      <IsEnableBuiltinAm />
    </Section>
  )
}

export default memo(() => (
  <>
    <PlayerStyleSettings />
    <PlayerLayoutSettings />
    <PlayerStrategySettings />
    <BuiltinAmSettings />
  </>
))
