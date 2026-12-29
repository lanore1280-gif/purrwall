import { useState, type FormEvent } from 'react'
import { ArrowDown, ArrowUp, ChevronDown, Layers, ListFilter, Pencil, Plus, Trash2, X } from 'lucide-react'
import { EmptyState, Panel } from '@/components/common'
import { SettingToggle } from '@/components/SettingToggle'
import { useDashboard } from '@/hooks/useDashboard'
import type { CommunityListOption, RouteRule, UserList, UserListInputMode } from '@/types'

const emptyRule = (target: string): RouteRule => ({ id: '', type: 'DOMAIN-SUFFIX', value: '', target, noResolve: false, listId: null })
const emptyList = (target: string): UserList => ({
  id: '',
  name: '',
  enabled: true,
  target,
  communityLists: [],
  domainListType: 'text',
  domains: [],
  domainsText: '',
  subnetListType: 'text',
  subnets: [],
  subnetsText: '',
  noResolve: true,
})

const normalizeList = (list: UserList): UserList => ({
  ...list,
  communityLists: [...(list.communityLists ?? [])],
  domainListType: list.domainListType ?? 'text',
  domains: [...(list.domains ?? [])],
  domainsText: list.domainsText ?? '',
  subnetListType: list.subnetListType ?? 'text',
  subnets: [...(list.subnets ?? [])],
  subnetsText: list.subnetsText ?? '',
})

function targetLabel(target: string) {
  if (target === 'DIRECT') return 'Напрямую (DIRECT)'
  if (target === 'REJECT') return 'Блокировать (REJECT)'
  if (target === 'VPN') return 'Через VPN-туннель (VPN)'
  return target
}


interface ListFieldsProps {
  value: UserList
  onChange: (next: UserList) => void
  catalog: CommunityListOption[]
  listTargets: string[]
  pickedCommunity: string
  onPickedCommunityChange: (value: string) => void
  autoFocus?: boolean
}

function ListFields({ value, onChange, catalog, listTargets, pickedCommunity, onPickedCommunityChange, autoFocus }: ListFieldsProps) {
  const domainMode = value.domainListType ?? 'text'
  const subnetMode = value.subnetListType ?? 'text'
  const catalogLabel = (id: string) => catalog.find((item) => item.id === id)?.label ?? id
  const popularIds = ['youtube', 'googlevideo', 'discord', 'telegram', 'meta', 'instagram', 'tiktok', 'twitter', 'openai', 'chatgpt']
  const quickChips = popularIds
    .map((id) => catalog.find((item) => item.id === id || item.id.includes(id)))
    .filter((item): item is CommunityListOption => Boolean(item))
    .filter((item, index, arr) => arr.findIndex((other) => other.id === item.id) === index)
    .slice(0, 8)

  const changeCommunityRow = (index: number, nextKey: string) => {
    if (!nextKey) return
    const next = [...value.communityLists]
    next[index] = nextKey
    onChange({ ...value, communityLists: [...new Set(next)] })
  }
  const removeCommunityRow = (index: number) => {
    onChange({ ...value, communityLists: value.communityLists.filter((_, i) => i !== index) })
  }
  const appendCommunityRow = (key: string) => {
    onPickedCommunityChange('')
    if (!key || value.communityLists.includes(key)) return
    onChange({ ...value, communityLists: [...value.communityLists, key] })
  }

  const updateDynamicRow = (field: 'domains' | 'subnets', index: number, rowValue: string) => {
    const rows = [...(value[field] ?? [])]
    rows[index] = rowValue
    onChange({ ...value, [field]: rows })
  }
  const removeDynamicRow = (field: 'domains' | 'subnets', index: number) => {
    onChange({ ...value, [field]: (value[field] ?? []).filter((_, i) => i !== index) })
  }

  return <div className="user-list-fields">
    <label className="form-field">
      <span>Название списка</span>
      <input autoFocus={autoFocus} aria-label="Название списка" value={value.name} onChange={(event) => onChange({ ...value, name: event.target.value })} placeholder="Например: Мой VPN-список" />
      <p className="field-help">Простое название, чтобы вы сразу узнавали этот набор сайтов.</p>
    </label>
    <label className="form-field">
      <span>Маршрут списка — куда идут эти сайты</span>
      <select aria-label="Маршрут списка" value={value.target} onChange={(event) => onChange({ ...value, target: event.target.value })}>
        {listTargets.map((target) => <option key={target} value={target}>{targetLabel(target)}</option>)}
      </select>
      <p className="field-help">VPN — сайты из списка идут через туннель. DIRECT — напрямую (для локальных сервисов или скачивания файлов). REJECT — отклонять.</p>
    </label>

    <div className="user-list-block">
      <span className="field-label">Списки сообщества</span>
      <p className="field-help">Готовые наборы сайтов от сообщества (YouTube, Meta, TikTok и другие). Они обновляются сами — не нужно вписывать сотни адресов руками.</p>
      {quickChips.length > 0 && <div className="community-quick-chips" aria-label="Быстрый выбор сервисов">
        {quickChips.map((item) => {
          const active = value.communityLists.includes(item.id)
          return <button key={item.id} type="button" className={`community-quick-chip${active ? ' is-active' : ''}`} aria-pressed={active} disabled={active} onClick={() => appendCommunityRow(item.id)}>{active ? '✓ ' : '+ '}{item.label}</button>
        })}
      </div>}
      <div className="community-picker-list" data-testid="community-list-rows">
        {value.communityLists.map((key, index) => {
          const usedElsewhere = new Set(value.communityLists.filter((_, i) => i !== index))
          return <div key={`${index}-${key}`} className="community-picker-row">
            <select aria-label={`Список сообщества ${index + 1}`} value={key} onChange={(event) => changeCommunityRow(index, event.target.value)}>
              <option value={key}>{catalogLabel(key)}</option>
              {catalog.filter((item) => !usedElsewhere.has(item.id) && item.id !== key).map((item) => <option key={item.id} value={item.id}>{item.label}</option>)}
            </select>
            <button type="button" className="community-remove-btn" aria-label={`Убрать список ${catalogLabel(key)}`} title="Удалить этот список" onClick={() => removeCommunityRow(index)}><X /></button>
          </div>
        })}
        <select
          className="community-add-select"
          aria-label="Меню списков сообщества"
          value={pickedCommunity}
          onChange={(event) => appendCommunityRow(event.target.value)}
        >
          <option value="">Список сервисов</option>
          {catalog.filter((item) => !value.communityLists.includes(item.id)).map((item) => <option key={item.id} value={item.id}>{item.label}</option>)}
        </select>
      </div>
      <p className="field-help">Выберите сервис в меню «Список сервисов» или нажмите на кнопку с названием — он добавится строкой выше. Красный крестик × убирает список.</p>
    </div>

    <label className="form-field">
      <span>Тип пользовательского списка доменов</span>
      <select
        aria-label="Тип пользовательского списка доменов"
        value={domainMode}
        onChange={(event) => {
          const nextMode = event.target.value as UserListInputMode
          onChange({
            ...value,
            domainListType: nextMode,
            domains: nextMode === 'dynamic' && (value.domains ?? []).length === 0 ? [''] : value.domains,
          })
        }}
      >
        <option value="disabled">Отключено</option>
        <option value="dynamic">Динамический список (по строкам)</option>
        <option value="text">Текстовый список</option>
      </select>
      <p className="field-help">«Отключено» — только готовые списки выше; «Текстовый» — одно общее поле для вставки; «Динамический» — отдельные строки по одному домену.</p>
    </label>

    {domainMode === 'dynamic' && <div className="user-list-block">
      <span className="field-label">Список пользовательских доменов</span>
      <div className="dynamic-list-rows">
        {(value.domains ?? []).map((row, index) => <div key={index} className="dynamic-list-row">
          <input aria-label={`Домен в строке ${index + 1}`} value={row} onChange={(event) => updateDynamicRow('domains', index, event.target.value)} placeholder="example.com" />
          <button type="button" className="community-remove-btn" aria-label={`Удалить строку домена ${index + 1}`} onClick={() => removeDynamicRow('domains', index)}><X /></button>
        </div>)}
      </div>
      <button type="button" className="button button-secondary button-small align-self-start" onClick={() => onChange({ ...value, domains: [...(value.domains ?? []), ''] })}><Plus />Добавить строку</button>
      <p className="field-help">Вводите домены без http:// и без /пути — например example.com. В одну строку можно вписать несколько доменов через пробел.</p>
    </div>}

    {domainMode === 'text' && <label className="form-field">
      <span>Список пользовательских доменов</span>
      <textarea aria-label="Список пользовательских доменов" rows={6} value={value.domainsText} onChange={(event) => onChange({ ...value, domainsText: event.target.value })} placeholder={'chatgpt.com, youtube.com\nexample.com\n// Это комментарий — он не влияет на работу'} />
      <p className="field-help">Можно оставить пустым — список всё равно будет работать. Вводите домены через запятую или с новой строки без http://. Комментарии — после //.</p>
    </label>}

    <label className="form-field">
      <span>Тип пользовательского списка подсетей</span>
      <select
        aria-label="Тип пользовательского списка подсетей"
        value={subnetMode}
        onChange={(event) => {
          const nextMode = event.target.value as UserListInputMode
          onChange({
            ...value,
            subnetListType: nextMode,
            subnets: nextMode === 'dynamic' && (value.subnets ?? []).length === 0 ? [''] : value.subnets,
          })
        }}
      >
        <option value="disabled">Отключено</option>
        <option value="dynamic">Динамический список (по строкам)</option>
        <option value="text">Текстовый список</option>
      </select>
      <p className="field-help">Подсети — это адреса целых сетей или сервисов. Если они вам не нужны, оставьте «Отключено».</p>
    </label>

    {subnetMode === 'dynamic' && <div className="user-list-block">
      <span className="field-label">Список пользовательских подсетей</span>
      <div className="dynamic-list-rows">
        {(value.subnets ?? []).map((row, index) => <div key={index} className="dynamic-list-row">
          <input aria-label={`Подсеть в строке ${index + 1}`} value={row} onChange={(event) => updateDynamicRow('subnets', index, event.target.value)} placeholder="103.21.244.0/22 или 8.8.8.8" />
          <button type="button" className="community-remove-btn" aria-label={`Удалить строку подсети ${index + 1}`} onClick={() => removeDynamicRow('subnets', index)}><X /></button>
        </div>)}
      </div>
      <button type="button" className="button button-secondary button-small align-self-start" onClick={() => onChange({ ...value, subnets: [...(value.subnets ?? []), ''] })}><Plus />Добавить строку</button>
      <p className="field-help">Укажите один IP (8.8.8.8) или подсеть в формате CIDR (103.21.244.0/22).</p>
    </div>}

    {subnetMode === 'text' && <label className="form-field">
      <span>Список пользовательских подсетей</span>
      <textarea aria-label="Список пользовательских подсетей" rows={4} value={value.subnetsText} onChange={(event) => onChange({ ...value, subnetsText: event.target.value })} placeholder={'103.21.244.0/22\n8.8.8.8'} />
      <p className="field-help">Введите IP-адреса или подсети (CIDR) через запятую, пробел или с новой строки. Комментарии — после //.</p>
    </label>}

    <SettingToggle title="Не спрашивать DNS для подсетей (no-resolve)" description="Правила подсетей сравниваются с уже известным IP без лишнего вопроса к DNS — так маршрут определяется быстрее." checked={value.noResolve} onChange={(noResolve) => onChange({ ...value, noResolve })} />
    <SettingToggle title="Список включён" description="Если выключить, список останется сохранённым, но его сайты перестанут идти по выбранному маршруту." checked={value.enabled} onChange={(enabled) => onChange({ ...value, enabled })} />
  </div>
}

interface InlineRuleFieldsProps {
  value: RouteRule
  onChange: (next: RouteRule) => void
  targets: string[]
  idPrefix: string
}

function InlineRuleFields({ value, onChange, targets, idPrefix }: InlineRuleFieldsProps) {
  return <div className="inline-rule-editor">
    <div className="inline-rule-grid">
      <label className="form-field">
        <span>Тип</span>
        <select aria-label="Тип правила" value={value.type} disabled={value.type === 'MATCH'} onChange={(event) => onChange({ ...value, type: event.target.value as RouteRule['type'] })}>
          {['DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'IP-CIDR', 'DST-PORT'].map((type) => <option key={type} value={type}>{type}</option>)}
          {value.type === 'MATCH' && <option value="MATCH">MATCH (весь остальной трафик)</option>}
        </select>
      </label>
      {value.type !== 'MATCH' && <label className="form-field">
        <span>Значение</span>
        <input id={`${idPrefix}-value`} aria-label={`Значение правила ${idPrefix}`} value={value.value} onChange={(event) => onChange({ ...value, value: event.target.value })} placeholder={value.type === 'IP-CIDR' ? '192.168.0.0/16' : value.type === 'DST-PORT' ? '443' : 'example.com'} />
      </label>}
      <label className="form-field">
        <span>Маршрут</span>
        <select aria-label={`Маршрут правила ${idPrefix}`} value={value.target} onChange={(event) => onChange({ ...value, target: event.target.value })}>
          {targets.map((target) => <option key={target} value={target}>{targetLabel(target)}</option>)}
        </select>
      </label>
    </div>
    {value.type === 'IP-CIDR' && <SettingToggle title="Не спрашивать DNS (no-resolve)" description="Сравнивать с уже известным IP — быстрее и без лишних запросов." checked={value.noResolve} onChange={(noResolve) => onChange({ ...value, noResolve })} />}
  </div>
}

export default function Routing() {
  const { snapshot, call, busy } = useDashboard()
  const [editingId, setEditingId] = useState<string | null>(null)
  const [ruleDraft, setRuleDraft] = useState<RouteRule | null>(null)
  const [newRule, setNewRule] = useState<RouteRule | null>(null)
  const [drafts, setDrafts] = useState<Record<string, UserList>>({})
  const [expanded, setExpanded] = useState<Record<string, boolean>>({})
  const [pickedByCard, setPickedByCard] = useState<Record<string, string>>({})
  const [errors, setErrors] = useState<Record<string, string>>({})
  const ifDisabled = busy !== null
  if (!snapshot) return null

  const catalog: CommunityListOption[] = snapshot.communityCatalog?.length
    ? snapshot.communityCatalog
    : [
        { id: 'youtube', label: 'YouTube' },
        { id: 'discord', label: 'Discord' },
        { id: 'telegram', label: 'Telegram' },
        { id: 'meta', label: 'Meta' },
      ]
  const catalogLabel = (id: string) => catalog.find((item) => item.id === id)?.label ?? id
  const userLists = snapshot.userLists ?? []
  const manualRules = snapshot.rules.filter((rule) => !rule.listId)
  const generatedCount = snapshot.rules.length - manualRules.length
  const targets = [...new Set(['DIRECT', 'REJECT', ...snapshot.groups.map((group) => group.name).filter((name) => name !== 'GLOBAL')])]
  const listTargets = [...targets, ...snapshot.proxies.map((proxy) => proxy.name).filter((name) => name !== 'DIRECT' && name !== 'REJECT' && !targets.includes(name))]
  const defaultTarget = targets.includes('VPN') ? 'VPN' : (targets.find((t) => t !== 'DIRECT' && t !== 'REJECT') ?? 'DIRECT')
  const matchRule = snapshot.rules.find((rule) => rule.type === 'MATCH')
  const isListMode = (matchRule?.target ?? 'DIRECT') === 'DIRECT'

  // Main list form: always open immediately, no "New list" button needed.
  const baseMain = userLists[0]
  const mainKey = '__main'
  const mainDraft = drafts[mainKey] ?? (baseMain ? normalizeList(baseMain) : emptyList(defaultTarget))
  const updateMainDraft = (next: UserList) => setDrafts((prev) => ({ ...prev, [mainKey]: next }))
  const clearDraft = (key: string) => {
    setDrafts((prev) => { const next = { ...prev }; delete next[key]; return next })
    setErrors((prev) => { const next = { ...prev }; delete next[key]; return next })
  }

  const saveListAndApply = async (event: FormEvent, key: string, list: UserList) => {
    event.preventDefault()
    const current = drafts[key] ?? normalizeList(list)
    const payload: UserList = {
      ...current,
      id: current.id || list.id || '',
      name: current.name.trim() || (key === mainKey ? 'Мой VPN-список' : list.name || 'Мой список'),
      domainListType: current.domainListType ?? 'text',
      domains: (current.domains ?? []).map((row) => row.trim()).filter(Boolean),
      subnetListType: current.subnetListType ?? 'text',
      subnets: (current.subnets ?? []).map((row) => row.trim()).filter(Boolean),
    }
    const result = await call('save_user_list', { list: payload })
    if (result) {
      clearDraft(key)
      setPickedByCard((prev) => { const next = { ...prev }; delete next[key]; return next })
      await call('apply')
    }
  }

  const saveListOnly = async (key: string, list: UserList) => {
    const current = drafts[key] ?? normalizeList(list)
    const payload: UserList = {
      ...current,
      id: current.id || list.id || '',
      name: current.name.trim() || (key === mainKey ? 'Мой VPN-список' : list.name || 'Мой список'),
      domains: (current.domains ?? []).map((row) => row.trim()).filter(Boolean),
      subnets: (current.subnets ?? []).map((row) => row.trim()).filter(Boolean),
    }
    const result = await call('save_user_list', { list: payload })
    if (result) clearDraft(key)
  }

  const toggleListEnabled = async (list: UserList, enabled: boolean) => {
    const result = await call('save_user_list', { list: normalizeList({ ...list, enabled }) })
    if (result) await call('apply')
  }

  const switchMode = async (target: 'DIRECT' | 'VPN') => {
    if (!matchRule) return
    const saved = await call('save_rule', { rule: { id: matchRule.id, type: 'MATCH', value: '', target, noResolve: false } })
    if (saved) await call('apply')
  }

  const submitNewRule = async (event: FormEvent) => {
    event.preventDefault()
    const draft = newRule ?? emptyRule(defaultTarget)
    if (draft.type !== 'MATCH' && !draft.value.trim()) {
      setErrors((prev) => ({ ...prev, __newRule: 'Укажите значение правила (например домен или подсеть)' }))
      return
    }
    const saved = await call('save_rule', { rule: { ...draft, value: draft.type === 'MATCH' ? '' : draft.value.trim() } })
    if (saved) {
      setNewRule(null)
      setErrors((prev) => { const next = { ...prev }; delete next.__newRule; return next })
      await call('apply')
    }
  }

  const submitEditRule = async (event: FormEvent) => {
    event.preventDefault()
    if (!ruleDraft) return
    if (ruleDraft.type !== 'MATCH' && !ruleDraft.value.trim()) {
      setErrors((prev) => ({ ...prev, __editRule: 'Укажите значение правила' }))
      return
    }
    const saved = await call('save_rule', { rule: { ...ruleDraft, value: ruleDraft.type === 'MATCH' ? '' : ruleDraft.value.trim() } })
    if (saved) {
      setEditingId(null)
      setRuleDraft(null)
    }
  }

  const applyEditedRule = async () => {
    if (!ruleDraft) return
    const saved = await call('save_rule', { rule: { ...ruleDraft, value: ruleDraft.type === 'MATCH' ? '' : ruleDraft.value.trim() } })
    if (saved) {
      setEditingId(null)
      setRuleDraft(null)
      await call('apply')
    }
  }

  return <div className="page-stack">
    <div className="toolbar">
      <div className="toolbar-note"><ListFilter />Порядок важен: индивидуальные правила → списки сверху вниз → последним всегда MATCH</div>
    </div>

    <Panel
      title="Списки маршрутизации"
      description="Меню уже открыто ниже: выберите, какие сайты пускать через VPN, а какие пускать напрямую или блокировать"
    >
      <div className="traffic-mode-block mode-switch-box">
        <div className="traffic-mode-head"><span className="field-label">Режим распределения трафика</span></div>
        <div className="segmented traffic-mode-switch" role="group" aria-label="Режим распределения трафика">
          <button type="button" className={isListMode ? 'active' : ''} aria-pressed={isListMode} disabled={ifDisabled} onClick={() => void switchMode('DIRECT')}>Из списка маршрутизации</button>
          <button type="button" className={!isListMode ? 'active' : ''} aria-pressed={!isListMode} disabled={ifDisabled} onClick={() => void switchMode('VPN')}>Весь трафик</button>
        </div>
        <p className="field-help">«Из списка маршрутизации» — в VPN идут только сайты из списков ниже с маршрутом VPN, а всё остальное идёт напрямую (даже если списки пустые). «Весь трафик» — весь интернет идёт в туннель, кроме списков с маршрутом «Напрямую (DIRECT)».</p>
      </div>

      <form className="routing-main-list-form user-list-section is-open" data-testid="main-list-form" onSubmit={(event) => void saveListAndApply(event, mainKey, mainDraft)}>
        <div className="main-list-form-head">
          <Layers className="section-icon" />
          <strong className="section-title">{baseMain ? `Основной список: ${mainDraft.name || baseMain.name}` : 'Ваш VPN-список (редактируйте прямо здесь)'}</strong>
          <span className={mainDraft.target === 'DIRECT' ? 'target-chip direct' : mainDraft.target === 'REJECT' ? 'target-chip reject' : 'target-chip'}>{targetLabel(mainDraft.target)}</span>
        </div>
        <ListFields
          value={mainDraft}
          onChange={updateMainDraft}
          catalog={catalog}
          listTargets={listTargets}
          pickedCommunity={pickedByCard[mainKey] ?? ''}
          onPickedCommunityChange={(value) => setPickedByCard((prev) => ({ ...prev, [mainKey]: value }))}
        />
        {errors[mainKey] && <p className="form-error" role="alert">{errors[mainKey]}</p>}
        <div className="user-list-section-footer">
          <button type="submit" className="button button-primary" disabled={ifDisabled}>Сохранить и применить сейчас</button>
          <button type="button" className="button button-secondary" disabled={ifDisabled} onClick={() => void saveListOnly(mainKey, mainDraft)}>Сохранить без применения</button>
          {baseMain && <button type="button" className="button button-secondary" disabled={ifDisabled} onClick={() => clearDraft(mainKey)}>Сбросить правки</button>}
        </div>
      </form>

      {userLists.length > 1 && <div className="user-list-sections extra-lists-block">
        <p className="field-help">Дополнительные списки ({userLists.length - 1}): первым по порядку проверяется основной список выше, затем дополнительные.</p>
        {userLists.slice(1).map((list, offset) => {
          const index = offset + 1
          const key = list.id
          const draft = drafts[key] ?? normalizeList(list)
          const open = expanded[key] ?? false
          return <article key={key} data-testid={`user-list-section-${key}`} className={`user-list-section${draft.enabled ? '' : ' is-disabled'}${open ? ' is-open' : ''}`}>
            <div className="user-list-section-head">
              <button type="button" className="user-list-section-toggle" aria-expanded={open} aria-label={`${open ? 'Свернуть' : 'Раскрыть'} список ${list.name}`} onClick={() => setExpanded((prev) => ({ ...prev, [key]: !prev[key] }))}>
                <ChevronDown className="section-chevron" />
                <strong className="section-title">{list.name}</strong>
                <span className="user-list-meta"><span className="target-chip">{targetLabel(draft.target)}</span></span>
              </button>
              <div className="user-list-section-controls">
                <button type="button" className="switch" role="switch" aria-label={`Включить список ${list.name}`} aria-checked={draft.enabled} disabled={ifDisabled} onClick={() => void toggleListEnabled(list, !list.enabled)}><span /></button>
                <button type="button" className="icon-button" aria-label={`Сдвинуть список ${list.name} вверх`} disabled={index === 0 || ifDisabled} onClick={() => void call('move_user_list', { id: list.id, direction: 'up' }).then(() => call('apply'))}><ArrowUp /></button>
                <button type="button" className="icon-button" aria-label={`Сдвинуть список ${list.name} вниз`} disabled={index >= userLists.length - 1 || ifDisabled} onClick={() => void call('move_user_list', { id: list.id, direction: 'down' }).then(() => call('apply'))}><ArrowDown /></button>
                <button type="button" className="icon-button danger-text" aria-label={`Удалить список ${list.name}`} disabled={ifDisabled} onClick={() => void call('delete_user_list', { id: list.id }).then((res) => res ? call('apply') : null)}><Trash2 /></button>
              </div>
            </div>
            {open && <form className="user-list-section-body" onSubmit={(event) => void saveListAndApply(event, key, list)}>
              <ListFields
                value={draft}
                onChange={(next) => setDrafts((prev) => ({ ...prev, [key]: next }))}
                catalog={catalog}
                listTargets={listTargets}
                pickedCommunity={pickedByCard[key] ?? ''}
                onPickedCommunityChange={(value) => setPickedByCard((prev) => ({ ...prev, [key]: value }))}
              />
              <div className="user-list-section-footer">
                <button type="submit" className="button button-primary button-small" disabled={ifDisabled}>Сохранить и применить сейчас</button>
                <button type="button" className="button button-secondary button-small" disabled={ifDisabled} onClick={() => { clearDraft(key); setExpanded((prev) => ({ ...prev, [key]: false })) }}>Отмена</button>
              </div>
            </form>}
          </article>
        })}
      </div>}

      <p className="field-help user-list-footnote">Всего правил в конфигурации: {snapshot.rules.length} (из них {generatedCount} созданы списками автоматически). Если список пустой — всё работает без ошибок: в режиме «Из списка маршрутизации» интернет идёт напрямую.</p>
    </Panel>

    <Panel title="Индивидуальные правила и MATCH" description={`${manualRules.length} отдельных правил · редактирование прямо в строке таблицы, без всплывающих окон`}>
      <form className="inline-rule-editor inline-new-rule" onSubmit={(event) => void submitNewRule(event)}>
        <span className="field-label">Добавить одно правило</span>
        <InlineRuleFields
          value={newRule ?? emptyRule(defaultTarget)}
          onChange={(next) => setNewRule(next)}
          targets={targets}
          idPrefix="new"
        />
        {errors.__newRule && <p className="form-error" role="alert">{errors.__newRule}</p>}
        <button type="submit" className="button button-primary button-small align-self-start" disabled={ifDisabled}><Plus />Добавить и применить</button>
      </form>

      {manualRules.length ? <div className="rules-table-wrap"><table className="data-table rules-table"><thead><tr><th>Порядок</th><th>Тип</th><th>Значение</th><th>Маршрут</th><th>DNS</th><th><span className="sr-only">Действия</span></th></tr></thead><tbody>
        {manualRules.map((rule, index) => editingId === rule.id && ruleDraft ? (
          <tr key={rule.id} className="rule-editing-row">
            <td colSpan={6}>
              <form onSubmit={(event) => void submitEditRule(event)}>
                <InlineRuleFields value={ruleDraft} onChange={setRuleDraft} targets={targets} idPrefix={rule.id} />
                {errors.__editRule && <p className="form-error" role="alert">{errors.__editRule}</p>}
                <div className="user-list-section-footer">
                  <button type="button" className="button button-primary button-small" disabled={ifDisabled} onClick={() => void applyEditedRule()}>Сохранить и применить</button>
                  <button type="submit" className="button button-secondary button-small" disabled={ifDisabled}>В черновик</button>
                  <button type="button" className="button button-secondary button-small" onClick={() => { setEditingId(null); setRuleDraft(null) }}>Отмена</button>
                </div>
              </form>
            </td>
          </tr>
        ) : (
          <tr key={rule.id}>
            <td><div className="order-controls"><span>{String(index + 1).padStart(2, '0')}</span><button type="button" className="icon-button" aria-label={`Переместить вверх ${index + 1}`} disabled={index === 0 || rule.type === 'MATCH' || ifDisabled} onClick={() => void call('move_rule', { id: rule.id, direction: 'up' })}><ArrowUp /></button><button type="button" className="icon-button" aria-label={`Переместить вниз ${index + 1}`} disabled={rule.type === 'MATCH' || manualRules[index + 1]?.type === 'MATCH' || ifDisabled} onClick={() => void call('move_rule', { id: rule.id, direction: 'down' })}><ArrowDown /></button></div></td>
            <td><span className="rule-type">{rule.type}</span></td>
            <td><strong className="rule-value">{rule.value || 'Весь остальной трафик'}</strong></td>
            <td><span className={rule.target === 'DIRECT' ? 'target-chip direct' : rule.target === 'REJECT' ? 'target-chip reject' : 'target-chip'}>{rule.target}</span></td>
            <td>{rule.type === 'IP-CIDR' && rule.noResolve ? 'Без резолва' : 'Обычный'}</td>
            <td><div className="row-actions">
              <button type="button" className="icon-button" aria-label={`Изменить правило ${index + 1}`} disabled={ifDisabled} onClick={() => { setEditingId(rule.id); setRuleDraft({ ...rule }) }}><Pencil /></button>
              <button type="button" className="icon-button danger-text" aria-label={`Удалить правило ${index + 1}`} disabled={rule.type === 'MATCH' || ifDisabled} onClick={() => void call('delete_rule', { id: rule.id }).then((res) => res ? call('apply') : null)}><Trash2 /></button>
            </div></td>
          </tr>
        ))}
      </tbody></table></div> : <EmptyState title="Правил пока нет" detail="Форма добавления правила находится прямо выше." />}
      {userLists.length > 0 && <p className="field-help user-list-footnote">Подсказка: {catalogLabel('youtube')} и другие выбранные сервисы добавляются как готовые наборы правил.</p>}
    </Panel>
  </div>
}
