import { useEffect, useState } from 'react'
import { ArrowUpCircle, CheckCircle2, Download, Layers, RefreshCw, ShieldCheck } from 'lucide-react'
import { Panel } from '@/components/common'
import { SettingToggle } from '@/components/SettingToggle'
import { useDashboard } from '@/hooks/useDashboard'
import type { KernelProfileOption, UpdateJobState } from '@/types'

function JobProgress({ job }: { job: UpdateJobState }) {
  const mb = (n: number) => (n / (1024 * 1024)).toFixed(1)
  return <div className={`update-job-box${job.error ? ' has-error' : job.done ? ' is-done' : ''}`} data-testid={`update-job-${job.kind}`}>
    <div className="update-job-head">
      <span className="update-job-stage">{job.stage}</span>
      <strong className="update-job-pct">{job.percent}%</strong>
    </div>
    <div
      className="meter-track update-meter"
      role="progressbar"
      aria-label={`Прогресс установки ${job.kind === 'meow' ? 'Meow' : 'PurrWall'}`}
      aria-valuenow={job.percent}
      aria-valuemin={0}
      aria-valuemax={100}
    >
      <div className={`meter-fill${job.error ? '' : job.done ? ' fill-green' : ''}`} style={{ width: `${Math.max(2, job.percent)}%` }} />
    </div>
    <div className="update-job-meta">
      {job.bytesTotal > 0 && <span>Скачано {mb(job.bytesDone)} из {mb(job.bytesTotal)} МБ</span>}
      {job.running && job.bytesTotal > 0 && job.bytesDone > 0 && job.percent >= 5 && job.percent < 75 && (
        <span>Осталось примерно {Math.max(1, Math.round(((job.bytesTotal - job.bytesDone) / Math.max(job.bytesDone, 1)) * 8))} с</span>
      )}
    </div>
    {job.error && <p className="form-error update-job-error" role="alert">{job.error}</p>}
  </div>
}

export default function UpdatesPanel() {
  const { snapshot, call, busy, refresh } = useDashboard()
  const [purrwallRepo, setPurrwallRepo] = useState(snapshot?.settings.purrwallRepo || 'https://github.com/lanore1280-gif/purrwall')
  const [meowRepo, setMeowRepo] = useState(snapshot?.settings.meowRepo ?? 'https://github.com/madeye/meow-rs')
  const [formError, setFormError] = useState('')
  const [kernelSel, setKernelSel] = useState<{ base: string; choice: string }>(() => {
    const init = snapshot?.kernel?.profile || 'upstream'
    return { base: init, choice: init }
  })
  const [kernelConfirm, setKernelConfirm] = useState(false)
  const jobRunning = snapshot?.updateJob?.running ?? false
  const currentKernelProfile = snapshot?.kernel?.profile || 'upstream'
  const kernelChoice = kernelSel.base === currentKernelProfile ? kernelSel.choice : currentKernelProfile

  // Fast live updates for the progress bar while a background install job is running.
  useEffect(() => {
    if (!jobRunning) return
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') void refresh()
    }, 1500)
    return () => window.clearInterval(timer)
  }, [jobRunning, refresh])

  if (!snapshot) return null
  const { updates, settings } = snapshot
  const fallbackOptions: KernelProfileOption[] = [
    { id: 'tiny', label: 'meow-tiny (лёгкое)', hint: 'Минимум ОЗУ: VLESS Reality/Vision, Hysteria2, Trojan, mux. Без Shadowsocks, VMess, AnyTLS и ShadowTLS.' },
    { id: 'meow', label: 'meow lightweight (+SS/VMess/AnyTLS)', hint: 'tiny плюс Shadowsocks, AnyTLS, VMess, ShadowTLS. Для широкой совместимости подписок.' },
    { id: 'full', label: 'meow-full (расширенное форка)', hint: 'Logbook, учёт трафика и kernel WireGuard. Только для мощных роутеров с большим запасом flash и ОЗУ.' },
    { id: 'tiny-upx', label: 'meow-tiny-upx (лёгкое, UPX)', hint: 'Протоколы как у tiny, файл на flash вдвое меньше (~3,8 МБ), но при запуске распаковывается целиком в ОЗУ.' },
    { id: 'upstream', label: 'meow-rs (официальное полное)', hint: 'Полный официальный набор протоколов, максимальный расход flash (~16 МБ) и ОЗУ (~36 МБ).' },
  ]
  const kernel = snapshot.kernel
  const profileOptions = kernel?.profiles?.length ? kernel.profiles : fallbackOptions
  const selectedOption = profileOptions.find((p) => p.id === kernelChoice) || profileOptions[0]
  const kernelInfoLabel = kernel?.label || profileOptions.find((p) => p.id === currentKernelProfile)?.label || currentKernelProfile
  const tinyIncompatibleCount = snapshot.proxies.filter((p) => /^(shadowsocks|vmess|anytls|shadowtls)$/i.test(String(p.protocol))).length
  const meowJob = updates && snapshot.updateJob?.kind === 'meow' ? snapshot.updateJob : undefined
  const pwJob = snapshot.updateJob?.kind === 'purrwall' ? snapshot.updateJob : undefined

  const saveRepos = async () => {
    const bad = [purrwallRepo, meowRepo].find((value) => value.trim() !== '' && !/^https?:\/\/\S+$/.test(value.trim()))
    if (bad) {
      setFormError('Адрес репозитория должен начинаться с https:// и не содержать пробелов')
      return
    }
    setFormError('')
    await call('update_settings', {
      settings: {
        ...settings,
        purrwallRepo: purrwallRepo.trim(),
        meowRepo: meowRepo.trim() || 'https://github.com/madeye/meow-rs',
      },
    })
  }

  return <Panel
    title="Обновления PurrWall и Meow"
    description="Ручная установка в любой момент или независимое автообновление раз в сутки для Meow и PurrWall."
    className="updates-panel"
    action={<button className="button button-secondary button-small" disabled={busy !== null || jobRunning} onClick={() => void call('check_updates')}>
      <RefreshCw />{busy === 'check_updates' ? 'Проверяем…' : 'Проверить обновления'}
    </button>}
  >
    <div className="updates-grid">
      <div className={updates.purrwall.updateAvailable ? 'update-card update-card-new' : 'update-card'}>
        <div className="update-card-head">
          <ArrowUpCircle />
          <strong>PurrWall (панель и роутер)</strong>
          <span className={updates.purrwall.updateAvailable ? 'update-pill new' : 'update-pill'}>
            {updates.purrwall.updateAvailable ? 'Есть новая версия' : 'Актуально'}
          </span>
        </div>
        <p className="update-versions">Установлена: <b>{updates.purrwall.current}</b>{updates.purrwall.latest && <> · Последняя: <b>{updates.purrwall.latest}</b></>}</p>
        {updates.purrwall.updateAvailable && <button className="button button-primary button-small" disabled={busy !== null || jobRunning} onClick={() => void call('update_purrwall')}>
          <Download />{jobRunning ? 'Установка идёт…' : 'Обновить PurrWall'}
        </button>}
        {pwJob && <JobProgress job={pwJob} />}
        <SettingToggle
          title="Автообновление PurrWall (раз в сутки)"
          description="Раз в сутки сам проверяет и устанавливает новую версию PurrWall, если она вышла. Настройки, профили и списки сохраняются."
          checked={settings.autoUpdatePurrwall}
          disabled={busy !== null || jobRunning}
          onChange={(autoUpdatePurrwall) => void call('update_settings', { settings: { ...settings, autoUpdatePurrwall } })}
        />
        {updates.purrwall.error && <p className="update-note">{updates.purrwall.error}</p>}
      </div>

      <div className={updates.meow.updateAvailable ? 'update-card update-card-new' : 'update-card'}>
        <div className="update-card-head">
          <ShieldCheck />
          <strong>Ядро Meow</strong>
          <span className={updates.meow.updateAvailable ? 'update-pill new' : 'update-pill'}>
            {updates.meow.updateAvailable ? 'Есть новая версия' : 'Актуально'}
          </span>
        </div>
        <p className="update-versions">Версия: <b>{updates.meow.current || '—'}</b>{updates.meow.latest && <> · Последняя: <b>{updates.meow.latest}</b></>}</p>
        <div className="kernel-current-box">
          <div className="kernel-current-title"><Layers /><span>Сборка ядра: <b>{kernelInfoLabel}</b></span></div>
          <p className="update-note">
            {kernel ? <>Файл: ~{kernel.binaryMb} МБ{kernel.rssMb ? <> · ОЗУ (RSS): ~{kernel.rssMb} МБ</> : null}{kernel.version ? <> · версия {kernel.version}</> : null}</> : 'Профиль определяется автоматически'}
          </p>
          {kernel?.hint && <p className="update-note kernel-hint">{kernel.hint}</p>}
        </div>

        <div className="kernel-switch-box">
          <label className="kernel-switch-label" htmlFor="kernel-profile-select">Сменить сборку ядра (например с тяжёлой на лёгкую)</label>
          <select
            id="kernel-profile-select"
            className="kernel-select"
            value={kernelChoice}
            disabled={busy !== null || jobRunning}
            onChange={(e) => { setKernelSel({ base: currentKernelProfile, choice: e.target.value }); setKernelConfirm(false) }}
          >
            {profileOptions.map((opt) => {
              const sizeText = opt.id === 'tiny-upx'
                ? `~${opt.approxMb ?? '—'} МБ файл (пакет ~${opt.packageMb ?? '—'} МБ)`
                : opt.approxMb ? `~${opt.approxMb} МБ на flash` : ''
              const unavailable = opt.available === false
              return <option key={opt.id} value={opt.id} disabled={unavailable}>{opt.label}{sizeText ? ` — ${sizeText}` : ''}{unavailable ? ' (нет сборки для этого CPU)' : ''}</option>
            })}
          </select>
          {selectedOption && <p className="update-note kernel-hint">Ожидаемый размер для вашего CPU: файл на flash ~{selectedOption.approxMb ?? '—'} МБ{selectedOption.id === 'tiny-upx' ? <> · скачиваемый пакет ~{selectedOption.packageMb ?? '—'} МБ (после распаковки ELF распаковывается в ОЗУ при запуске)</> : ' (распакованный бинарник)'}.</p>}
          <p className="update-note kernel-hint">{selectedOption?.hint}</p>
          <div className="kernel-switch-actions">
            <button
              type="button"
              className="button button-secondary button-small"
              disabled={busy !== null || jobRunning || !kernelChoice || kernelChoice === currentKernelProfile}
              onClick={() => setKernelConfirm(true)}
            >
              <Layers />{kernelChoice === currentKernelProfile ? 'Эта сборка уже стоит' : 'Сменить ядро'}
            </button>
          </div>
          {kernelConfirm && !jobRunning && kernelChoice !== currentKernelProfile && (
            <div className="kernel-confirm-box" role="alertdialog" aria-label="Подтверждение смены ядра">
              <strong>Перейти на «{selectedOption?.label}»?</strong>
              {(kernelChoice === 'tiny' || kernelChoice === 'tiny-upx') && (
                <p>Это ядро не содержит Shadowsocks, VMess, AnyTLS и ShadowTLS.{tinyIncompatibleCount > 0 ? ` Сейчас в конфигурации ${tinyIncompatibleCount} узлов этих типов — в выбранном ядре они не заработают.` : ''}</p>
              )}
              {kernelChoice === 'tiny-upx' && <p>Бинарник UPX распаковывается в оперативную память целиком при запуске — экономия только на flash.</p>}
              {(kernelChoice === 'full' || kernelChoice === 'upstream') && <p>Полное ядро занимает больше места на flash (~12–16 МБ) и больше оперативной памяти. Убедитесь, что на роутере есть запас.</p>}
              <p>Перед заменой: проверка SHA-256 и тест вашего конфига (<code>meow -t</code>). Служба перезапустится; если ядро не поднимется, автоматически вернётся прежний бинарник из <code>meow.bak</code>.</p>
              <div className="kernel-switch-actions">
                <button type="button" className="button button-primary button-small" disabled={busy !== null || jobRunning} onClick={() => { setKernelConfirm(false); void call('update_meow', { profile: kernelChoice }) }}>
                  <Download />{jobRunning ? 'Установка идёт…' : 'Да, сменить ядро'}
                </button>
                <button type="button" className="button button-secondary button-small" disabled={jobRunning} onClick={() => setKernelConfirm(false)}>Отмена</button>
              </div>
            </div>
          )}
        </div>

        {updates.meow.updateAvailable && <button className="button button-primary button-small" disabled={busy !== null || jobRunning} onClick={() => void call('update_meow')}>
          <Download />{jobRunning ? 'Установка идёт…' : 'Обновить Meow (текущую сборку)'}
        </button>}
        {meowJob && <JobProgress job={meowJob} />}
        <SettingToggle
          title="Автообновление Meow (раз в сутки)"
          description="Раз в сутки обновляет текущую сборку ядра (лёгкая остаётся лёгкой и не заменяется полной) с проверкой SHA-256, meow -t и откатом при ошибке."
          checked={settings.autoUpdateMeow}
          disabled={busy !== null || jobRunning}
          onChange={(autoUpdateMeow) => void call('update_settings', { settings: { ...settings, autoUpdateMeow } })}
        />
        {updates.meow.error && <p className="update-note">{updates.meow.error}</p>}
      </div>
    </div>

    <div className="info-banner compact updates-safe-banner">
      <CheckCircle2 />
      <div>
        <strong>Как защищено обновление</strong>
        <p>Meow скачивается в фоне через официальный GitHub Releases API с проверкой контрольной суммы SHA-256, сохраняется копия <code>/usr/bin/meow.bak</code> и проверяется на вашем конфиге (<code>meow -t</code>) ещё до замены. Если что-то пойдёт не так — старая версия вернётся сама.</p>
      </div>
    </div>

    <details className="updates-repo-details">
      <summary>Адреса репозиториев GitHub и проверка наличия</summary>
      <SettingToggle
        title="Проверять наличие обновлений раз в сутки"
        description="Раз в сутки проверяет наличие новых версий без их установки. Для автоматической установки включите переключатели «Автообновление» выше."
        checked={settings.autoCheckUpdates}
        disabled={busy !== null}
        onChange={(autoCheckUpdates) => void call('update_settings', { settings: { ...settings, autoCheckUpdates } })}
      />
      <div className="form-grid updates-repo-form">
        <label className="form-field"><span>Репозиторий PurrWall (URL GitHub)</span><input value={purrwallRepo} placeholder="https://github.com/lanore1280-gif/purrwall" onChange={(e) => setPurrwallRepo(e.target.value)} /></label>
        <label className="form-field"><span>Репозиторий Meow (URL GitHub)</span><input value={meowRepo} placeholder="https://github.com/madeye/meow-rs" onChange={(e) => setMeowRepo(e.target.value)} /></label>
      </div>
      {formError && <p className="form-error" role="alert">{formError}</p>}
      <div style={{ marginTop: 12 }}><button type="button" className="button button-secondary button-small" disabled={busy !== null} onClick={() => void saveRepos()}>Сохранить адреса</button></div>
    </details>
  </Panel>
}
