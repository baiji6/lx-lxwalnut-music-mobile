import { forwardRef, useEffect, useImperativeHandle, useRef, useState } from 'react'
import { StyleSheet, TouchableOpacity, View } from 'react-native'
import { useI18n } from '@/lang'
import Modal, { type ModalType } from '@/components/common/Modal'
import {
  LoginButton,
  LoginCard,
  LoginCodeButton,
  LoginField,
  LoginPage,
  LoginScroll,
  LoginTip,
} from '@/components/login/PhoneLoginUI'
import Text from '@/components/common/Text'
import { useTheme } from '@/store/theme/hook'
import { toast } from '@/utils/tools'
import kwUser, {
  KwAuthError,
  loginWithPassword,
  loginWithSms,
  sendSms,
  stringifyKwSession,
  type KwSmsChallenge,
  type KwSession,
} from '@/utils/musicSdk/kw/user'

export interface KwLoginModalType {
  show: () => void
}

type Tab = 'sms' | 'password'

const errorMessage = (error: unknown): string =>
  error instanceof Error ? error.message : String(error)

export default forwardRef<KwLoginModalType, object>((_, ref) => {
  const t = useI18n()
  const theme = useTheme()
  const modalRef = useRef<ModalType>(null)
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null)

  const [tab, setTab] = useState<Tab>('sms')
  const [phone, setPhone] = useState('')
  const [code, setCode] = useState('')
  const [challenge, setChallenge] = useState<KwSmsChallenge | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [sending, setSending] = useState(false)
  const [logging, setLogging] = useState(false)
  const [cooldown, setCooldown] = useState(0)

  const stopTimer = () => {
    if (timerRef.current) {
      clearInterval(timerRef.current)
      timerRef.current = null
    }
  }

  const handleClose = () => {
    stopTimer()
    modalRef.current?.setVisible(false)
  }

  useImperativeHandle(
    ref,
    () => ({
      show: () => {
        stopTimer()
        setTab('sms')
        setPhone('')
        setCode('')
        setChallenge(null)
        setUsername('')
        setPassword('')
        setSending(false)
        setLogging(false)
        setCooldown(0)
        modalRef.current?.setVisible(true)
      },
    }),
    []
  )

  useEffect(() => () => stopTimer(), [])

  const startCooldown = () => {
    stopTimer()
    setCooldown(60)
    timerRef.current = setInterval(() => {
      setCooldown((prev) => {
        if (prev <= 1) {
          stopTimer()
          return 0
        }
        return prev - 1
      })
    }, 1000)
  }

  const applySession = (session: KwSession) => {
    const cookie = stringifyKwSession(session)
    if (!kwUser.parseKwSession(cookie)) throw new KwAuthError('酷我登录凭证不完整')
    global.app_event.emit('kw-cookie-set', cookie)
    toast('酷我登录成功')
    handleClose()
  }

  const handleSendSms = async () => {
    if (sending || logging || cooldown > 0) return
    if (!kwUser.isValidPhone(phone)) {
      toast('请输入 11 位中国大陆手机号', 'long')
      return
    }
    setSending(true)
    try {
      const result = await sendSms(phone)
      setChallenge(result)
      startCooldown()
      toast('验证码已发送，请输入 5 位验证码')
    } catch (error) {
      toast(errorMessage(error), 'long')
    } finally {
      setSending(false)
    }
  }

  const handleSmsLogin = async () => {
    if (logging) return
    if (!challenge) {
      toast('请先获取验证码')
      return
    }
    setLogging(true)
    try {
      const session = await loginWithSms(challenge, code)
      applySession(session)
    } catch (error) {
      toast(errorMessage(error), 'long')
    } finally {
      setLogging(false)
    }
  }

  const handlePasswordLogin = async () => {
    if (logging) return
    setLogging(true)
    try {
      const session = await loginWithPassword(username, password)
      applySession(session)
    } catch (error) {
      toast(errorMessage(error), 'long')
    } finally {
      setLogging(false)
    }
  }

  const renderTabButton = (id: Tab, label: string) => {
    const active = tab === id
    return (
      <TouchableOpacity
        key={id}
        activeOpacity={0.7}
        onPress={() => setTab(id)}
        style={[
          styles.tabBtn,
          {
            backgroundColor: active ? theme['c-primary'] : theme['c-primary-light-700-alpha-500'],
          },
        ]}
      >
        <Text size={13} color={active ? theme['c-on-primary'] || '#fff' : theme['c-font']}>
          {label}
        </Text>
      </TouchableOpacity>
    )
  }

  return (
    <Modal ref={modalRef} statusBarPadding={false} bgHide={false} bgColor="rgba(0,0,0,0.5)">
      <LoginPage title="酷我音乐登录" onClose={handleClose}>
        <LoginScroll>
          <View style={styles.tabs}>
            {renderTabButton('sms', '手机号验证码')}
            {renderTabButton('password', '账号密码')}
          </View>
          {tab === 'sms' ? (
            <>
              <LoginCard title="短信验证码登录（仅支持中国大陆手机号）">
                <LoginField
                  prefix="+86"
                  value={phone}
                  onChangeText={setPhone}
                  onClearText={() => setPhone('')}
                  clearBtn
                  placeholder={t('phone_placeholder')}
                  keyboardType="phone-pad"
                  maxLength={11}
                  editable={!logging}
                />
                <LoginField
                  value={code}
                  onChangeText={setCode}
                  onClearText={() => setCode('')}
                  clearBtn
                  placeholder="5 位验证码"
                  keyboardType="number-pad"
                  maxLength={5}
                  editable={!logging}
                  accessory={
                    <LoginCodeButton
                      onPress={handleSendSms}
                      disabled={cooldown > 0 || sending || logging}
                    >
                      {cooldown > 0 ? `${cooldown}s` : sending ? t('sending') : t('get_code')}
                    </LoginCodeButton>
                  }
                />
              </LoginCard>
              <LoginButton
                label={logging ? t('logging_in') : t('login')}
                disabled={logging || !challenge}
                onPress={handleSmsLogin}
              />
              <LoginTip>验证码由酷我官方下发，登录后可读取完整用户歌单</LoginTip>
            </>
          ) : (
            <>
              <LoginCard title="账号密码登录（用户名 / 手机号 / 邮箱）">
                <LoginField
                  value={username}
                  onChangeText={setUsername}
                  onClearText={() => setUsername('')}
                  clearBtn
                  placeholder="酷我账号"
                  autoCapitalize="none"
                  autoCorrect={false}
                  editable={!logging}
                />
                <LoginField
                  value={password}
                  onChangeText={setPassword}
                  onClearText={() => setPassword('')}
                  clearBtn
                  placeholder="密码"
                  secureTextEntry
                  editable={!logging}
                />
              </LoginCard>
              <LoginButton
                label={logging ? t('logging_in') : t('login')}
                disabled={logging}
                onPress={handlePasswordLogin}
              />
              <LoginTip>口令仅用于本次登录，不会明文保存在设置中</LoginTip>
            </>
          )}
        </LoginScroll>
      </LoginPage>
    </Modal>
  )
})

const styles = StyleSheet.create({
  tabs: {
    flexDirection: 'row',
    gap: 10,
    marginBottom: 16,
  },
  tabBtn: {
    flex: 1,
    height: 38,
    borderRadius: 19,
    alignItems: 'center',
    justifyContent: 'center',
  },
})
