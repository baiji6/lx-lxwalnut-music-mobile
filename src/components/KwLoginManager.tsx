import { useEffect, useRef, useState } from 'react'
import KwLoginModal, { type KwLoginModalType } from './KwLoginModal'

export default () => {
  const modalRef = useRef<KwLoginModalType>(null)
  const [visible, setVisible] = useState(false)

  useEffect(() => {
    const handleShow = () => {
      if (visible) {
        modalRef.current?.show()
      } else {
        setVisible(true)
        requestAnimationFrame(() => {
          modalRef.current?.show()
        })
      }
    }

    global.app_event.on('showKwLogin', handleShow)
    return () => {
      global.app_event.off('showKwLogin', handleShow)
    }
  }, [visible])

  return visible ? <KwLoginModal ref={modalRef} /> : null
}
