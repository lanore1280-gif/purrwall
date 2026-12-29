import type { ReactNode } from 'react'

export function SettingToggle({ checked, onChange, title, description, disabled = false, icon }: { checked: boolean; onChange: (checked: boolean) => void; title: string; description: string; disabled?: boolean; icon?: ReactNode }) {
  return <div className="setting-toggle"><div className="setting-copy">{icon && <span className="setting-icon">{icon}</span>}<div><strong>{title}</strong><p>{description}</p></div></div><button type="button" className="switch" role="switch" aria-label={title} aria-checked={checked} disabled={disabled} onClick={() => onChange(!checked)}><span /></button></div>
}
