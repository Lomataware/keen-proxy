import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ref } from 'vue'
import type { JournalEntry, JournalKind, JournalPage } from '../src/types.ts'
import { useJournalHistory } from '../src/useJournalHistory.ts'

const entry = (id: number): JournalEntry => ({ id, time: '2026-11-06T10:24:01Z' })
const page = (ids: number[], has_more = true): JournalPage => ({ entries: ids.map(entry), has_more, facets: {} })

function setup(kind: JournalKind = 'system') {
  const requests: {
    before: number | undefined
    hideQUICCancel: '1' | undefined
    respond: (page: JournalPage) => void
    reject: (error: Error) => void
  }[] = []
  const errors: Error[] = []
  const history = useJournalHistory(ref(2), () => kind, (before, hideQUICCancel) => {
    const { promise, resolve, reject } = Promise.withResolvers<JournalPage>()
    requests.push({ before, hideQUICCancel, respond: resolve, reject })
    return promise
  }, error => errors.push(error))
  return { ...history, requests, errors, ids: () => history.entries.value.map(row => row.id) }
}

test('a delayed live row below an accepted page cannot skip server history', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([10, 9]))
  await initial

  const older = journal.load(true)
  assert.equal(journal.requests[1]?.before, 9)
  journal.receive(entry(5), true)
  assert.deepEqual(journal.ids(), [10, 9, 5])
  journal.requests[1]!.respond(page([8, 7]))
  await older
  assert.deepEqual(journal.ids(), [10, 9, 8, 7, 5])

  const next = journal.load(true)
  assert.equal(journal.requests[2]?.before, 7)
  journal.requests[2]!.respond(page([6, 5], false))
  await next
  assert.deepEqual(journal.ids(), [10, 9, 8, 7, 6, 5])
  assert.deepEqual(journal.errors, [])
})

test('an overflowing live burst invalidates delayed history and allows retry from the retained boundary', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([10, 9]))
  await initial

  const older = journal.load(true)
  assert.equal(journal.requests[1]?.before, 9)
  for (const id of [11, 12, 13]) journal.receive(entry(id), true)
  assert.deepEqual(journal.ids(), [13, 12])
  assert.equal(journal.hasMore.value, true)

  journal.requests[1]!.respond(page([8, 7], false))
  await older
  assert.deepEqual(journal.ids(), [13, 12])
  assert.equal(journal.loading.value, false)
  assert.equal(journal.hasMore.value, true)

  const retry = journal.load(true)
  assert.equal(journal.requests[2]?.before, 12)
  journal.requests[2]!.respond(page([11, 10]))
  await retry
  assert.deepEqual(journal.ids(), [13, 12, 11, 10])
  assert.equal(journal.loading.value, false)
  assert.deepEqual(journal.errors, [])
})

test('refresh preserves matching live arrivals but discards rows from the previous filter', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([10, 9]))
  await initial

  const refresh = journal.load()
  journal.receive(entry(12), true)
  journal.receive({ ...entry(11), count: 2 }, true)
  journal.requests[1]!.respond(page([11, 9]))
  await refresh
  assert.deepEqual(journal.ids(), [12, 11, 9])
  assert.equal(journal.entries.value[1]?.count, 2)

  const older = journal.load(true)
  assert.equal(journal.requests[2]?.before, 9)
  journal.requests[2]!.respond(page([8], false))
  await older
  assert.deepEqual(journal.ids(), [12, 11, 9, 8])
})

test('an overflowing refresh can paginate through rows evicted by the live burst', async () => {
  const journal = setup()
  const refresh = journal.load()
  for (const id of [12, 11, 9]) journal.receive(entry(id), true)
  journal.requests[0]!.respond(page([10, 9], false))
  await refresh
  assert.deepEqual(journal.ids(), [12, 11])
  assert.equal(journal.hasMore.value, true)

  const older = journal.load(true)
  assert.equal(journal.requests[1]?.before, 11)
  journal.requests[1]!.respond(page([10, 9], false))
  await older
  assert.deepEqual(journal.ids(), [12, 11, 10, 9])
})

test('a failed older-page request trims delayed live rows without displacing newer history', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([10, 9]))
  await initial

  const older = journal.load(true)
  journal.receive(entry(5), true)
  journal.receive(entry(6), true)
  assert.deepEqual(journal.ids(), [10, 9, 6, 5])
  const failure = new Error('History request failed')
  journal.requests[1]!.reject(failure)
  await older
  assert.deepEqual(journal.ids(), [10, 9])
  assert.deepEqual(journal.errors, [failure])

  const retry = journal.load(true)
  assert.equal(journal.requests[2]?.before, 9)
  journal.requests[2]!.respond(page([8, 7]))
  await retry
  assert.deepEqual(journal.ids(), [10, 9, 8, 7])
})

test('the System cancellation filter hides live and paused events until the checkbox is cleared', async () => {
  const journal = setup()
  const canceled: JournalEntry = {
    ...entry(12), level: 'ERROR', source: 'sing-box',
    message: 'connection: connection upload closed: stream 276 canceled by remote with error code 0',
  }
  const initial = journal.load()
  assert.equal(journal.requests[0]?.hideQUICCancel, '1')
  journal.requests[0]!.respond(page([10, 9]))
  await initial

  assert.equal(journal.receive(canceled, true), false)
  journal.receive(canceled, false)
  assert.deepEqual(journal.ids(), [10, 9])
  assert.equal(journal.missed.value, 0)

  const unfiltered = journal.setHideQUICCancel(false)
  assert.equal(journal.requests[1]?.hideQUICCancel, undefined)
  journal.requests[1]!.respond({ ...page([10]), entries: [canceled, entry(10)] })
  await unfiltered
  assert.deepEqual(journal.ids(), [12, 10])
  assert.equal(journal.receive({ ...canceled, id: 13 }, true), true)
  assert.deepEqual(journal.ids(), [13, 12])

  const filtered = journal.setHideQUICCancel(true)
  assert.deepEqual(journal.ids(), [])
  assert.equal(journal.requests[2]?.hideQUICCancel, '1')
  journal.requests[2]!.respond(page([10, 9]))
  await filtered
  assert.deepEqual(journal.ids(), [10, 9])

  const audit = setup('audit')
  const auditLoad = audit.load()
  assert.equal(audit.requests[0]?.hideQUICCancel, undefined)
  audit.requests[0]!.respond(page([10, 9]))
  await auditLoad
  assert.equal(audit.receive(canceled, true), true)
  assert.deepEqual(audit.ids(), [12, 10])
})
