import { useRef, useState, type FormEvent } from 'react'
import { FileUp, Plus, ShieldCheck, Trash2 } from 'lucide-react'
import { Panel } from '@/components/common'
import { useDashboard } from '@/hooks/useDashboard'

export default function AmneziaWgPanel() {
  const { snapshot, call, busy } = useDashboard()
  const [mode, setMode] = useState<'conf' | 'vpn'>('vpn')
  const [content, setContent] = useState('')
  const [vpnLink, setVpnLink] = useState('')
  const [luciName, setLuciName] = useState('')
  const [fileLabel, setFileLabel] = useState('')
  const [localError, setLocalError] = useState('')
  const [working, setWorking] = useState(false)
  const fileInput = useRef<HTMLInputElement>(null)

  if (!snapshot) return null

  const cleanInterfaceInput = (raw: string): string | null => {
    const v = raw.trim()
    if (!v) return ''
    if (!/^[A-Za-z0-9_]{1,15}$/.test(v)) return null
    if (['wan', 'wan6', 'lan', 'loopback', 'eth0', 'lo'].includes(v.toLowerCase())) return null
    return v
  }

  const submitConf = async (event: FormEvent) => {
    event.preventDefault()
    setLocalError('')
    const text = content.trim()
    if (!text) { setLocalError('Выберите файл .conf с компьютера или вставьте его текст.'); return }
    const cleanIf = cleanInterfaceInput(luciName)
    if (cleanIf === null) { setLocalError('Имя для LuCI: только латинские буквы, цифры и _, от 1 до 15 символов (например NL или EE).'); return }
    setWorking(true)
    const result = await call('import_amneziawg', {
      content: text,
      format: 'conf',
      interfaceName: cleanIf || undefined,
      name: cleanIf || undefined,
    })
    if (result) {
      const applied = await call('apply')
      if (applied) {
        setContent(''); setLuciName(''); setFileLabel('')
        if (fileInput.current) fileInput.current.value = ''
      }
    }
    setWorking(false)
  }

  const submitVpn = async (event: FormEvent) => {
    event.preventDefault()
    setLocalError('')
    if (!vpnLink.trim()) { setLocalError('Вставьте ссылку vpn:// из приложения AmneziaVPN.'); return }
    setWorking(true)
    const result = await call('import_amneziawg', { content: vpnLink.trim(), format: 'vpn' })
    if (result) {
      const applied = await call('apply')
      if (applied) setVpnLink('')
    }
    setWorking(false)
  }

  const removeProfile = async (profileName: string) => {
    setLocalError('')
    const result = await call('delete_amneziawg', { name: profileName })
    if (result) await call('apply')
  }

  const readFile = async (file: File | undefined) => {
    if (!file) return
    if (file.size > 64 * 1024) { setFileLabel('Файл больше 64 КБ'); return }
    const text = await file.text()
    setContent(text)
    setFileLabel(file.name)
    setLocalError('')
    const stem = file.name.replace(/\.conf$/i, '').replace(/[^A-Za-z0-9_]/g, '').slice(0, 15)
    setLuciName(stem)
  }

  const isBusy = busy !== null || working

  return <Panel
    title="AmneziaWG"
    description="Нативный туннель в ядре OpenWrt: регионы появляются в LuCI «Сеть → Интерфейсы» и переключаются на главной без перезапуска Meow"
    action={<div className="panel-actions">
      <button type="button" className={mode === 'vpn' ? 'button button-primary button-small' : 'button button-secondary button-small'} onClick={() => { setMode('vpn'); setLocalError('') }}>Ссылка vpn://</button>
      <button type="button" className={mode === 'conf' ? 'button button-primary button-small' : 'button button-secondary button-small'} onClick={() => { setMode('conf'); setLocalError('') }}>Файл .conf</button>
    </div>}
  >
    {snapshot.amneziawg.length > 0 && <div className="awg-profile-list">
      {snapshot.amneziawg.map((item) => <div className="subscription-row" key={item.id}>
        <div>
          <strong>{item.countryCode ? `${isoFlag(item.countryCode)} ` : ''}{item.name}</strong>
          <span>Интерфейс в LuCI: <b className="inline-b">{item.interfaceName}</b> · MTU {item.mtu} · {item.hasObfuscation ? 'AmneziaWG' : 'WireGuard совместимый'}</span>
        </div>
        <div className="row-actions">
          <span className="protocol-chip">AWG</span>
          <button type="button" className="icon-button danger-text" title="Удалить этот VPN-интерфейс и регион" aria-label={`Удалить AmneziaWG ${item.name}`} disabled={isBusy} onClick={() => void removeProfile(item.name)}><Trash2 /></button>
        </div>
      </div>)}
    </div>}

    {mode === 'vpn' ? <form className="form-grid" onSubmit={submitVpn}>
      <label className="form-field">
        <span>Ссылка vpn:// из приложения AmneziaVPN</span>
        <input type="text" aria-label="Ссылка vpn://" autoComplete="off" spellCheck={false} value={vpnLink} onChange={(e) => setVpnLink(e.target.value)} placeholder="vpn://…" disabled={isBusy} />
        <p className="field-help">Просто вставьте ссылку — название региона, страна и все ключи подставятся из неё сами, вручную ничего вводить не нужно.</p>
      </label>
      {localError && <p className="form-error" role="alert">{localError}</p>}
      <div className="form-actions">
        <button type="submit" className="button button-primary" disabled={!vpnLink.trim() || isBusy}><Plus />{working ? 'Добавляем и применяем…' : 'Добавить регион'}</button>
      </div>
    </form> : <form className="form-grid" onSubmit={submitConf}>
      <label className="form-field"><span>Файл конфигурации (.conf)</span><input ref={fileInput} aria-label="Файл .conf" type="file" accept=".conf,text/plain" disabled={isBusy} onChange={(e) => void readFile(e.target.files?.[0])} /></label>
      <label className="form-field">
        <span>Название VPN в разделе LuCI «Сеть → Интерфейсы»</span>
        <input aria-label="Название интерфейса в LuCI" value={luciName} onChange={(e) => setLuciName(e.target.value)} placeholder="Например: NL" disabled={isBusy} />
        <p className="field-help">Это имя увидит роутер в своих интерфейсах. Только латиница и цифры (например NL, EE), до 15 символов.</p>
      </label>
      {fileLabel && <p className="field-help"><FileUp size={14} /> Загружен файл: {fileLabel}. Ключи проверяются на роутере.</p>}
      {localError && <p className="form-error" role="alert">{localError}</p>}
      <div className="form-actions"><button type="submit" className="button button-primary" disabled={!content.trim() || isBusy}><Plus />{working ? 'Добавляем и применяем…' : 'Добавить файл .conf'}</button></div>
    </form>}

    <p className="field-help"><ShieldCheck size={14} /> Добавление и удаление применяются сразу. После добавления регион появляется на главной в разделе «VPN» — переключение между добавленными регионами мгновенное, без перезапуска службы.</p>
  </Panel>
}

function isoFlag(code: string): string {
  const up = code.toUpperCase()
  if (!/^[A-Z]{2}$/.test(up)) return ''
  return String.fromCodePoint(0x1f1e6 + up.charCodeAt(0) - 65, 0x1f1e6 + up.charCodeAt(1) - 65)
}
