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
  await api.subscriptionApply('feed')
  assert.deepEqual(calls, [
    { url: '/api/subscriptions/refresh', method: 'POST', contentType: 'application/json', body: { id: 'feed', force: false } },
    // The override applies the staged revision; it must not re-download the feed.
    { url: '/api/subscriptions/apply', method: 'POST', contentType: 'application/json', body: { id: 'feed' } },
  ])
})
