import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ApiError, createApi } from '@/lib/api'
import type { MutationResult, PurrwallApi } from '@/types'

type SnapshotT = Awaited<ReturnType<PurrwallApi['getSnapshot']>>
interface TrafficRpcResult {
  traffic?: SnapshotT['traffic']
  router?: { dnsPingMs?: number | null; dnsServer?: string }
}

export function usePurrwall() {
  const api = useMemo<PurrwallApi | null>(() => {
    try { return createApi() } catch { return null }
  }, [])
  const [snapshot, setSnapshot] = useState<SnapshotT | null>(null)
  const [loading, setLoading] = useState(true)
  const [stale, setStale] = useState(false)
  const [error, setError] = useState<string | null>(api ? null : 'LuCI session не передана. Откройте PurrWall через меню OpenWrt.')
  const [busy, setBusy] = useState<string | null>(null)
  const [notice, setNotice] = useState<{ text: string; error: boolean } | null>(null)
  const [paused, setPaused] = useState(false)
  const mounted = useRef(true)
  const busyRef = useRef<string | null>(null)
  const snapshotInFlight = useRef(false)
  const trafficInFlight = useRef(false)

  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])

  const refresh = useCallback(async (signal?: AbortSignal) => {
    if (!api || snapshotInFlight.current) return
    snapshotInFlight.current = true
    try {
      const next = await api.getSnapshot(signal)
      if (!mounted.current) return
      setSnapshot(next)
      setError(null)
      setStale(false)
    } catch (reason) {
      if (reason instanceof DOMException && reason.name === 'AbortError') return
      if (!mounted.current) return
      setStale(true)
      setError(reason instanceof Error ? reason.message : 'Не удалось получить состояние')
    } finally {
      snapshotInFlight.current = false
      if (mounted.current) setLoading(false)
    }
  }, [api])

  // Lightweight 2s traffic tick: WAN speed + DNS ping without full snapshot or busy lock.
  const refreshTraffic = useCallback(async () => {
    if (!api || trafficInFlight.current) return
    trafficInFlight.current = true
    try {
      const res = await api.call<TrafficRpcResult>('traffic')
      if (!mounted.current || !res.traffic) return
      setSnapshot((prev) => prev ? {
        ...prev,
        traffic: res.traffic ?? prev.traffic,
        router: res.router ? {
          ...prev.router,
          dnsPingMs: res.router.dnsPingMs !== undefined ? res.router.dnsPingMs : prev.router.dnsPingMs,
          dnsServer: res.router.dnsServer ?? prev.router.dnsServer,
        } : prev.router,
      } : prev)
    } catch {
      // Silent: next 2s tick retries; full snapshot errors surface via refresh().
    } finally {
      trafficInFlight.current = false
    }
  }, [api])

  useEffect(() => {
    const controller = new AbortController()
    void refresh(controller.signal)
    void refreshTraffic()
    return () => controller.abort()
  }, [refresh, refreshTraffic])

  // Poll only while the browser tab/window is visible (no background load for a closed tab).
  useEffect(() => {
    if (paused) return
    const isVisible = () => document.visibilityState === 'visible'
    const snapshotTimer = window.setInterval(() => {
      if (isVisible() && busyRef.current === null) void refresh()
    }, 3000)
    const trafficTimer = window.setInterval(() => {
      if (isVisible()) void refreshTraffic()
    }, 2000)
    const onVisibility = () => {
      if (isVisible() && !paused) {
        void refresh()
        void refreshTraffic()
      }
    }
    document.addEventListener('visibilitychange', onVisibility)
    return () => {
      window.clearInterval(snapshotTimer)
      window.clearInterval(trafficTimer)
      document.removeEventListener('visibilitychange', onVisibility)
    }
  }, [paused, refresh, refreshTraffic])

  useEffect(() => {
    if (!notice) return
    const timer = window.setTimeout(() => setNotice(null), 5000)
    return () => window.clearTimeout(timer)
  }, [notice])

  const call = useCallback(async (method: string, params: Record<string, unknown> = {}) => {
    if (!api) return null
    busyRef.current = method
    setBusy(method)
    setNotice(null)
    try {
      const result = await api.call<MutationResult>(method, params)
      if (result.snapshot) setSnapshot(result.snapshot)
      setNotice({ text: result.message, error: false })
      setError(null)
      return result
    } catch (reason) {
      const message = reason instanceof ApiError || reason instanceof Error ? reason.message : 'Действие не выполнено'
      setNotice({ text: message, error: true })
      return null
    } finally {
      busyRef.current = null
      setBusy(null)
    }
  }, [api])

  return { api, snapshot, loading, stale, error, busy, notice, paused, setPaused, refresh, call }
}
