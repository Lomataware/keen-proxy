import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ref } from 'vue'
import type { JournalEntry, JournalPage } from '../src/types.ts'
import { useJournalHistory } from '../src/useJournalHistory.ts'

const entry = (id: number): JournalEntry => ({ id, time: '2026-11-06T10:24:01Z' })
const page = (ids: number[], has_more = true): JournalPage => ({ entries: ids.map(entry), has_more, facets: {} })

function setup() {
  const requests: { before: number | undefined; respond: (page: JournalPage) => void }[] = []
  const errors: Error[] = []
  const history = useJournalHistory(ref(2), before => {
    const { promise, resolve } = Promise.withResolvers<JournalPage>()
    requests.push({ before, respond: resolve })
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
