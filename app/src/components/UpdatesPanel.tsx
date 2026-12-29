import { useEffect, useState } from 'react'
import { ArrowUpCircle, CheckCircle2, Download, RefreshCw, ShieldCheck } from 'lucide-react'
import { Panel } from '@/components/common'
import { SettingToggle } from '@/components/SettingToggle'
import { useDashboard } from '@/hooks/useDashboard'
import type { UpdateJobState } from '@/types'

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
  const jobRunning = snapshot?.updateJob?.running ?? false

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
        <p className="update-versions">Установлена: <b>{updates.meow.current || '—'}</b>{updates.meow.latest && <> · Последняя: <b>{updates.meow.latest}</b></>}</p>
        {updates.meow.updateAvailable && <button className="button button-primary button-small" disabled={busy !== null || jobRunning} onClick={() => void call('update_meow')}>
          <Download />{jobRunning ? 'Установка идёт…' : 'Обновить Meow'}
        </button>}
        {meowJob && <JobProgress job={meowJob} />}
        <SettingToggle
          title="Автообновление Meow (раз в сутки)"
          description="Раз в сутки сам проверяет и обновляет ядро Meow при выходе новой версии — с проверкой SHA-256, meow -t и откатом при ошибке."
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
