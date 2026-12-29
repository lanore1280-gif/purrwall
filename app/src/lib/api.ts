import type { AppSnapshot, MutationResult, PurrwallApi } from '@/types'
import { createPreviewApi } from './preview'

interface RuntimeConfig {
  session: string
  endpoint?: string
  logoUrl?: string
}

declare global {
  interface Window {
    PurrwallRuntime?: RuntimeConfig
  }
}

export class ApiError extends Error {
  readonly code: string

  constructor(message: string, code = 'RPC_ERROR') {
    super(message)
    this.name = 'ApiError'
    this.code = code
  }
}

const sleep = (ms: number) => new Promise((resolve) => window.setTimeout(resolve, ms))

class LuciApi implements PurrwallApi {
  readonly mode = 'luci' as const
  private sequence = 0
  private readonly runtime: RuntimeConfig

  constructor(runtime: RuntimeConfig) {
    this.runtime = runtime
  }

  getSnapshot(signal?: AbortSignal): Promise<AppSnapshot> {
    return this.request<AppSnapshot>('snapshot', {}, signal, 10_000, 1)
  }

  async call<T = MutationResult>(method: string, params: Record<string, unknown> = {}, signal?: AbortSignal): Promise<T> {
    const timeoutMs = method === 'traffic' ? 6_000 : 25_000
    const maxAttempts = method === 'traffic' || method === 'snapshot' ? 1 : 6
    return this.request<T>(method, params, signal, timeoutMs, maxAttempts)
  }

  private async request<T>(method: string, params: Record<string, unknown>, signal: AbortSignal | undefined, timeoutMs: number, maxAttempts: number): Promise<T> {
    let lastError: unknown
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const controller = new AbortController()
      const timer = window.setTimeout(() => controller.abort(), timeoutMs)
      const onAbort = () => controller.abort()
      signal?.addEventListener('abort', onAbort, { once: true })
      try {
        const response = await fetch(this.runtime.endpoint ?? '/ubus', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: ++this.sequence,
            method: 'call',
            params: [this.runtime.session, 'purrwall', method, params],
          }),
          signal: controller.signal,
        })
        if (!response.ok) throw new ApiError(`LuCI RPC недоступен (HTTP ${response.status})`, 'HTTP_ERROR')
        const body = await response.json() as {
          error?: { message?: string; code?: number }
          result?: [number, T?]
        }
        if (body.error) throw new ApiError(body.error.message ?? 'LuCI RPC отклонил запрос', String(body.error.code ?? 'RPC_ERROR'))
        if (!body.result || body.result[0] !== 0 || body.result[1] === undefined) {
          throw new ApiError(`PurrWall RPC: метод ${method} завершился с кодом ${body.result?.[0] ?? 'неизвестно'}`, 'UBUS_ERROR')
        }
        const payload = body.result[1] as T & { error?: { code?: string; message?: string } }
        if (payload && typeof payload === 'object' && payload.error) {
          throw new ApiError(payload.error.message ?? 'PurrWall RPC отклонил операцию', payload.error.code ?? 'RPC_ERROR')
        }
        return payload
      } catch (reason) {
        lastError = reason
        if (signal?.aborted) throw reason
        const isBusy = reason instanceof ApiError && (reason.code === 'BUSY' || /in progress|уже выполняется/i.test(reason.message))
        if (!isBusy || attempt >= maxAttempts) {
          if (reason instanceof DOMException && reason.name === 'AbortError') {
            throw new ApiError('Роутер не ответил вовремя — операция не выполнена. Попробуйте ещё раз.', 'TIMEOUT')
          }
          throw reason
        }
        await sleep(1000 * Math.min(attempt, 3))
      } finally {
        window.clearTimeout(timer)
        signal?.removeEventListener('abort', onAbort)
      }
    }
    throw lastError
  }
}

export function createApi(): PurrwallApi {
  if (import.meta.env.DEV) return createPreviewApi()
  if (!window.PurrwallRuntime?.session) {
    throw new ApiError('LuCI session не передана. Откройте PurrWall через меню OpenWrt.', 'NO_SESSION')
  }
  return new LuciApi(window.PurrwallRuntime)
}
