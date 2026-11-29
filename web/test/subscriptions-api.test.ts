import assert from 'node:assert/strict'
import { test } from 'node:test'
import { api } from '../src/api.ts'

test('subscription commands post JSON to the guarded endpoints', async (t) => {
  const calls: { url: string; method?: string; contentType?: string; body: unknown }[] = []
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    const headers = init.headers as Record<string, string>
    calls.push({ url, method: init.method, contentType: headers['Content-Type'], body: init.body && JSON.parse(String(init.body)) })
    return Response.json({ ok: true })
  })
  await api.subscriptionRefresh('feed')
  await api.subscriptionApply('feed', 'config-1', 'pending-1')
  assert.deepEqual(calls, [
    // Refresh never bypasses the idle gate; only the revision-checked override does.
    { url: '/api/subscriptions/refresh', method: 'POST', contentType: 'application/json', body: { id: 'feed' } },
    // The override applies exactly the configuration and pending update the operator confirmed.
    { url: '/api/subscriptions/apply', method: 'POST', contentType: 'application/json', body: { id: 'feed', config_revision: 'config-1', pending_revision: 'pending-1' } },
  ])
})
