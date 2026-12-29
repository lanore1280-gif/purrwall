export function formatBytes(value: number, suffix = '/с') {
  if (!Number.isFinite(value)) return '—'
  const units = ['Б', 'КБ', 'МБ', 'ГБ']
  let scaled = value
  let unit = 0
  while (scaled >= 1024 && unit < units.length - 1) { scaled /= 1024; unit += 1 }
  return `${scaled >= 100 || unit === 0 ? Math.round(scaled) : scaled.toFixed(1)} ${units[unit]}${suffix}`
}

export function formatUptime(seconds: number) {
  const days = Math.floor(seconds / 86400)
  const hours = Math.floor(seconds % 86400 / 3600)
  const minutes = Math.floor(seconds % 3600 / 60)
  return days ? `${days} д ${hours} ч` : `${hours} ч ${minutes} мин`
}

export function formatTime(value: string | null) {
  if (!value) return 'Не выполнялось'
  return new Intl.DateTimeFormat('ru-RU', { hour: '2-digit', minute: '2-digit', second: '2-digit' }).format(new Date(value))
}
