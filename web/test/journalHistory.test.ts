import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ref } from 'vue'
import type { JournalEntry, JournalKind, JournalPage } from '../src/types.ts'
import { useJournalHistory } from '../src/useJournalHistory.ts'

const entry = (id: number): JournalEntry => ({ id, time: '2026-11-06T10:24:01Z' })
const page = (ids: number[], has_more = true, generation = 'generation-a'): JournalPage =>
  ({ generation, entries: ids.map(entry), has_more, facets: {} })

function setup(kind: JournalKind = 'system', limit = 2, reloadRequired = ref(false)) {
  const requests: {
    before: number | undefined
    hideQUICCancel: '1' | undefined
    respond: (page: Omit<JournalPage, 'generation'> & { generation?: string }) => void
    reject: (error: Error) => void
  }[] = []
  const errors: Error[] = []
  const history = useJournalHistory(ref(limit), () => kind, (before, hideQUICCancel) => {
    const { promise, resolve, reject } = Promise.withResolvers<JournalPage>()
    requests.push({ before, hideQUICCancel, respond: value => resolve(value as JournalPage), reject })
    return promise
  }, error => errors.push(error), reloadRequired)
  return {
    ...history, requests, errors, ids: () => history.entries.value.map(row => row.id),
    receive: (row: JournalEntry, live: boolean, generation = 'generation-a', matches?: (entry: JournalEntry) => boolean) =>
      history.receive(row, live, generation, matches),
  }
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

test('an overflowing older request reloads from the server, including a row missed by SSE', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([10, 9]))
  await initial

  const older = journal.load(true)
  assert.equal(journal.requests[1]?.before, 9)
  for (const id of [11, 12, 14]) journal.receive(entry(id), true)
  assert.deepEqual(journal.ids(), [14, 12])
  assert.equal(journal.hasMore.value, false)
  assert.equal(journal.needsRefresh.value, true)

  journal.requests[1]!.respond(page([8, 7], false))
  await older
  assert.deepEqual(journal.ids(), [14, 12])
  await journal.load(true)
  assert.equal(journal.requests.length, 2)

  const retry = journal.load()
  assert.equal(journal.requests[2]?.before, undefined)
  journal.requests[2]!.respond(page([14, 13]))
  await retry
  assert.deepEqual(journal.ids(), [14, 13])
  const next = journal.load(true)
  assert.equal(journal.requests[3]?.before, 13)
  journal.requests[3]!.respond(page([12, 11]))
  await next
  assert.deepEqual(journal.ids(), [14, 13, 12, 11])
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

test('an overflowing refresh requires a fresh server page rather than an SSE cursor', async () => {
  const journal = setup()
  const refresh = journal.load()
  for (const id of [12, 14, 11]) journal.receive(entry(id), true)
  journal.requests[0]!.respond(page([10, 9], false))
  await refresh
  assert.deepEqual(journal.ids(), [14, 12])
  assert.equal(journal.hasMore.value, false)
  assert.equal(journal.needsRefresh.value, true)

  const retry = journal.load()
  assert.equal(journal.requests[1]?.before, undefined)
  journal.requests[1]!.respond(page([14, 13]))
  await retry
  assert.deepEqual(journal.ids(), [14, 13])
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
  assert.deepEqual(journal.ids(), [13, 12, 10])

  const filtered = journal.setHideQUICCancel(true)
  assert.deepEqual(journal.ids(), [10])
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
  assert.deepEqual(audit.ids(), [12, 10, 9])
})

test('an unhide failure cannot use the filtered cursor; retry restores the missing entry', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([10, 8]))
  await initial

  const unhide = journal.setHideQUICCancel(false)
  const failure = new Error('Unhide request failed')
  journal.requests[1]!.reject(failure)
  await unhide
  assert.deepEqual(journal.errors, [failure])
  assert.deepEqual(journal.ids(), [10, 8])
  assert.equal(journal.hasMore.value, false)
  assert.equal(journal.needsRefresh.value, true)
  await journal.load(true)
  assert.equal(journal.requests.length, 2)

  const retry = journal.load()
  assert.equal(journal.requests[2]?.before, undefined)
  assert.equal(journal.requests[2]?.hideQUICCancel, undefined)
  journal.requests[2]!.respond(page([10, 9]))
  await retry
  assert.deepEqual(journal.ids(), [10, 9])
  assert.equal(journal.needsRefresh.value, false)
})

test('a paused event outside a filter refresh snapshot is loaded on resume', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([10, 8]))
  await initial

  const unhide = journal.setHideQUICCancel(false)
  journal.receive({
    ...entry(11), level: 'ERROR', source: 'sing-box',
    message: 'connection: connection upload closed: stream 276 canceled by remote with error code 0',
  }, false)
  journal.requests[1]!.respond(page([10, 9]))
  await unhide
  assert.deepEqual(journal.ids(), [10, 9])
  assert.equal(journal.missed.value, 1)

  const older = journal.load(true)
  journal.requests[2]!.respond(page([8], false))
  await older
  assert.equal(journal.missed.value, 1)
  const resumed = journal.resume()
  assert.equal(journal.requests[3]?.before, undefined)
  journal.requests[3]!.respond(page([11, 10]))
  await resumed
  assert.deepEqual(journal.ids(), [11, 10])
  assert.equal(journal.missed.value, 0)
})

test('reconnect replaces old IDs and keeps live arrivals from the new journal', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([200, 199]))
  await initial

  const stale = journal.load(true)
  const reconnected = journal.reconnect(true)
  assert.equal(journal.requests[2]?.before, undefined)
  journal.receive(entry(2), true, 'generation-b')
  journal.requests[1]!.respond(page([198, 197]))
  journal.requests[2]!.respond(page([1], false, 'generation-b'))
  await Promise.all([stale, reconnected])
  assert.deepEqual(journal.ids(), [2, 1])
  assert.equal(journal.receive(entry(3), true, 'generation-b'), true)
  assert.deepEqual(journal.ids(), [3, 2, 1])
})

test('the first SSE open reconciles a record written after the initial snapshot', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([100, 99]))
  await initial
  const opened = journal.reconnect(true)
  assert.deepEqual(journal.ids(), [100, 99])
  assert.equal(journal.requests[1]?.before, undefined)
  journal.requests[1]!.respond(page([101, 100]))
  await opened
  assert.deepEqual(journal.ids(), [101, 100])
})

test('a tab switch cannot show old rows or facets when its post-open request fails', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond({ ...page([100]), facets: { outbound: ['old'] } })
  await initial
  journal.receive(entry(101), false)
  const switched = journal.switchJournal()
  const opened = journal.reconnect(true)
  journal.requests[1]!.respond(page([1]))
  journal.requests[2]!.reject(new Error('History unavailable'))
  await Promise.all([switched, opened])
  assert.deepEqual(journal.ids(), [])
  assert.deepEqual(journal.facets.value, {})
  assert.equal(journal.missed.value, 0)
  assert.equal(journal.needsRefresh.value, true)
})

test('paused reconnect does not mistake a reused ID for an old repeat', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([2]))
  await initial
  journal.reconnect(false)
  const reload = journal.load()
  journal.receive({ ...entry(2), message: 'New daemon' }, false, 'generation-b')
  journal.receive({ ...entry(2), message: 'New daemon', count: 2 }, false, 'generation-b')
  assert.equal(journal.missed.value, 1)
  assert.deepEqual(journal.entries.value, [entry(2)])
  journal.requests[1]!.respond(page([1], false, 'generation-b'))
  await reload
  assert.deepEqual(journal.ids(), [1])
  assert.equal(journal.missed.value, 1)
  const resumed = journal.resume()
  journal.requests[2]!.respond(page([2, 1], false, 'generation-b'))
  await resumed
  assert.deepEqual(journal.ids(), [2, 1])
  assert.equal(journal.missed.value, 0)
})

test('a paused refresh retains updated repeats only for rows in the server page', async () => {
  const journal = setup('system', 4)
  const initial = journal.load()
  const repeated = { ...entry(10), count: 2 }
  journal.requests[0]!.respond({ ...page([]), entries: [repeated, entry(9)] })
  await initial
  const refresh = journal.load()
  const latest = { ...repeated, count: 3, time: '2026-11-06T10:24:03Z' }
  journal.receive(latest, false)
  journal.receive({ ...entry(9), count: 2 }, false)
  const newlyVisible = { ...entry(11), count: 3 }
  const stillHidden = { ...entry(12), count: 4 }
  journal.receive(newlyVisible, false)
  journal.receive(stillHidden, false)
  journal.requests[1]!.respond({ ...page([]), entries: [{ ...newlyVisible, count: 2 }, repeated] })
  await refresh
  assert.deepEqual(journal.entries.value, [newlyVisible, latest])
  assert.equal(journal.missed.value, 1)
})

test('a failed post-open snapshot keeps SSE running without an SSE pagination cursor', async () => {
  for (const oldIDs of [[], [200, 199]]) {
    const journal = setup()
    const initial = journal.load()
    journal.requests[0]!.respond({ ...page(oldIDs), facets: { level: ['WARN'] } })
    await initial
    const opened = journal.reconnect(true)
    journal.receive(entry(1), true)
    journal.requests[1]!.reject(new Error('503'))
    await opened
    assert.deepEqual(journal.ids(), [1])
    assert.deepEqual(journal.facets.value, {})
    assert.equal(journal.receive(entry(2), true), true)
    assert.deepEqual(journal.ids(), [2, 1])
    assert.equal(journal.needsRefresh.value, true)
    await journal.load(true)
    assert.equal(journal.requests.length, 2)
    const reload = journal.load()
    journal.requests[2]!.respond(page([2, 1]))
    await reload
    const older = journal.load(true)
    assert.equal(journal.requests[3]?.before, 1)
    journal.requests[3]!.respond(page([], false))
    await older
  }
})

test('paused same-daemon reconnect does not report repeats as new rows', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([42]))
  await initial
  journal.reconnect(false)
  journal.receive({ ...entry(42), count: 2 }, false)
  journal.receive({ ...entry(42), count: 3 }, false)
  assert.equal(journal.missed.value, 0)
  assert.deepEqual(journal.entries.value, [entry(42)])
  journal.receive(entry(43), false)
  journal.receive({ ...entry(43), count: 2 }, false)
  assert.equal(journal.missed.value, 1)
  assert.deepEqual(journal.entries.value, [entry(42)])
  assert.equal(journal.requests.length, 1)
  const resumed = journal.resume()
  const current = [{ ...entry(43), count: 2 }, { ...entry(42), count: 3 }]
  journal.requests[1]!.respond({ ...page([]), entries: current })
  await resumed
  assert.deepEqual(journal.entries.value, current)
  assert.equal(journal.missed.value, 0)
})

test('a failed post-open snapshot allows live rows without counting unseen repeats on pause', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([42]))
  await initial
  const opened = journal.reconnect(true)
  journal.requests[1]!.reject(new Error('503'))
  await opened
  assert.equal(journal.receive(entry(43), true), true)
  journal.receive({ ...entry(42), count: 2 }, false)
  assert.equal(journal.missed.value, 0)
  journal.receive(entry(44), false)
  assert.equal(journal.missed.value, 1)
  assert.deepEqual(journal.ids(), [43])
  assert.equal(journal.hasMore.value, false)
})

test('resuming during a pending stream snapshot reloads rows missed while paused', async () => {
  const journal = setup()
  const opened = journal.reconnect(true)
  journal.receive(entry(2), false)
  const resumed = journal.resume()
  assert.equal(journal.requests.length, 2)
  journal.requests[0]!.respond(page([1]))
  journal.requests[1]!.respond(page([2, 1]))
  await Promise.all([opened, resumed])
  assert.deepEqual(journal.ids(), [2, 1])
})

test('a paused burst retains a bounded lower bound on distinct unread rows', async () => {
  const journal = setup()
  for (const id of [1, 2, 2]) journal.receive(entry(id), false)
  assert.equal(journal.missed.value, 2)
  assert.equal(journal.unreadOverflow.value, false)
  journal.receive(entry(3), false)
  assert.equal(journal.missed.value, 2)
  assert.equal(journal.unreadOverflow.value, true)
  const resumed = journal.resume()
  journal.requests[0]!.respond(page([3, 2]))
  await resumed
  assert.equal(journal.missed.value, 0)
  assert.equal(journal.unreadOverflow.value, false)
})

test('a paused burst during refresh keeps a lower bound after the snapshot', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([2, 1]))
  await initial
  const refresh = journal.load()
  for (const id of [3, 4, 5]) journal.receive(entry(id), false)
  journal.requests[1]!.respond(page([2, 1]))
  await refresh
  assert.deepEqual(journal.ids(), [2, 1])
  assert.equal(journal.missed.value, 2)
  assert.equal(journal.unreadOverflow.value, true)
  assert.equal(journal.needsRefresh.value, false)
  const older = journal.load(true)
  assert.equal(journal.requests[2]?.before, 1)
  journal.requests[2]!.respond(page([], false))
  await older
  assert.equal(journal.missed.value, 2)
  assert.equal(journal.unreadOverflow.value, true)
})

test('a paused arrival that evicts an insertable update still requires a new server page', async () => {
  const journal = setup()
  const refresh = journal.load()
  journal.receive(entry(11), true)
  journal.receive(entry(12), false)
  journal.receive(entry(13), false)
  journal.requests[0]!.respond(page([10, 9]))
  await refresh
  assert.equal(journal.needsRefresh.value, true)
  await journal.load(true)
  assert.equal(journal.requests.length, 1)
})

test('new paused rows still count after a burst snapshot displays the retained rows', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([2, 1]))
  await initial
  const refresh = journal.load()
  for (const id of [3, 4, 5]) journal.receive(entry(id), false)
  journal.requests[1]!.respond(page([5, 4]))
  await refresh
  assert.equal(journal.missed.value, 0)
  journal.receive(entry(6), false)
  assert.equal(journal.missed.value, 1)
  assert.equal(journal.unreadOverflow.value, true)
})

test('trimming live rows after an empty server page exposes first-page recovery', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([], false))
  await initial
  for (const id of [1, 2]) journal.receive(entry(id), true)
  assert.equal(journal.needsRefresh.value, false)
  journal.receive(entry(3), true)
  assert.deepEqual(journal.ids(), [3, 2])
  assert.equal(journal.needsRefresh.value, true)
  const reload = journal.load()
  journal.requests[1]!.respond(page([3, 2]))
  await reload
  const older = journal.load(true)
  assert.equal(journal.requests[2]?.before, 2)
  journal.requests[2]!.respond(page([1], false))
  await older
  assert.deepEqual(journal.ids(), [3, 2, 1])
})

test('a delayed SSE update cannot downgrade a newer repeated record from history', async () => {
  const journal = setup()
  const refresh = journal.load()
  const earlier = { ...entry(11), count: 2 }
  journal.receive(earlier, true)
  const latest = { ...earlier, count: 3, time: '2026-11-06T10:24:03Z' }
  journal.requests[0]!.respond({ ...page([]), entries: [latest] })
  await refresh
  journal.receive(earlier, true)
  assert.deepEqual(journal.entries.value, [latest])
})

test('a successful recovery restores pagination despite a live event trimming the old window', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([10, 9]))
  await initial
  for (const id of [11, 12, 13]) journal.receive(entry(id), true)
  assert.equal(journal.needsRefresh.value, true)

  const reload = journal.load()
  journal.receive(entry(14), true)
  journal.requests[1]!.respond(page([13, 12]))
  await reload
  assert.deepEqual(journal.ids(), [14, 13, 12])
  assert.equal(journal.needsRefresh.value, false)
  const older = journal.load(true)
  assert.equal(journal.requests[2]?.before, 12)
  journal.requests[2]!.respond(page([11, 10]))
  await older
  assert.deepEqual(journal.ids(), [14, 13, 12, 11, 10])
})

test('older pages clear displayed unread IDs without clearing overflow uncertainty', async () => {
  for (const overflow of [false, true]) {
    const journal = setup()
    const initial = journal.load()
    journal.requests[0]!.respond(page([10, 9]))
    await initial
    for (const id of overflow ? [8, 7, 6] : [8, 7]) journal.receive(entry(id), false)
    assert.equal(journal.missed.value, 2)

    const first = journal.load(true)
    assert.equal(journal.requests[1]?.before, 9)
    journal.requests[1]!.respond(page([8]))
    await first
    assert.equal(journal.missed.value, 1)
    const second = journal.load(true)
    assert.equal(journal.requests[2]?.before, 8)
    journal.requests[2]!.respond(page([7], false))
    await second
    assert.equal(journal.missed.value, 0)
    assert.equal(journal.unreadOverflow.value, overflow)

    const resumed = journal.resume()
    assert.equal(journal.requests.length, overflow ? 4 : 3)
    if (overflow) {
      assert.equal(journal.requests[3]?.before, undefined)
      journal.requests[3]!.respond(page([10, 9]))
    }
    await resumed
    assert.equal(journal.unreadOverflow.value, false)
  }
})

test('a same-stream snapshot preserves a displayed repeat evicted from the refresh buffer', async () => {
  const journal = setup()
  const initial = journal.load()
  const stale = { ...entry(10), count: 2 }
  journal.requests[0]!.respond({ ...page([]), entries: [stale, entry(9)] })
  await initial
  const reload = journal.load()
  const latest = { ...stale, count: 3, time: '2026-11-06T10:24:03Z' }
  journal.receive(latest, false)
  journal.receive(entry(11), false)
  journal.receive(entry(12), false)
  journal.requests[1]!.respond({ ...page([]), entries: [stale] })
  await reload
  assert.deepEqual(journal.entries.value, [latest])

  const reopened = journal.reconnect(true)
  const reused = { ...entry(10), message: 'New daemon' }
  journal.requests[2]!.respond({ ...page([], false, 'generation-b'), entries: [reused] })
  await reopened
  assert.deepEqual(journal.entries.value, [reused])
})

test('HTTP can replace reused IDs before the paused stream reopens', async () => {
  for (const sameText of [false, true]) {
    const journal = setup()
    const stale = { ...entry(10), message: 'Old timeout', count: 8 }
    const initial = journal.load()
    journal.requests[0]!.respond({ ...page([]), entries: [stale] })
    await initial
    const reload = journal.load()
    journal.receive({ ...stale, count: 9 }, false)
    const current = { ...entry(10), message: sameText ? stale.message : 'New daemon' }
    journal.requests[1]!.respond({ ...page([], false, 'generation-b'), entries: [current] })
    await reload
    journal.receive({ ...stale, count: 10 }, false)
    journal.reconnect(false)
    assert.deepEqual(journal.entries.value, [current])
    assert.equal(journal.missed.value, 0)
  }
})

test('an older page from another generation discards its cursor and reloads page one', async () => {
  const journal = setup()
  const initial = journal.load()
  journal.requests[0]!.respond(page([10, 9]))
  await initial
  const older = journal.load(true)
  assert.equal(journal.requests[1]?.before, 9)
  journal.requests[1]!.respond(page([8, 7], true, 'generation-b'))
  await Promise.resolve()
  assert.equal(journal.requests.length, 3)
  assert.equal(journal.requests[2]?.before, undefined)
  journal.receive(entry(11), true)
  assert.deepEqual(journal.ids(), [])
  journal.requests[2]!.respond(page([2, 1], false, 'generation-b'))
  await older
  assert.deepEqual(journal.ids(), [2, 1])
})

test('same-generation reopen keeps a repeat evicted during paused reconciliation', async () => {
  const journal = setup()
  const stale = { ...entry(10), count: 2 }
  const initial = journal.load()
  journal.requests[0]!.respond({ ...page([]), entries: [stale] })
  await initial

  journal.reconnect(false)
  const reload = journal.load()
  const latest = { ...stale, count: 3 }
  journal.receive(latest, false)
  journal.receive(entry(11), false)
  journal.receive(entry(12), false)
  journal.requests[1]!.respond({ ...page([]), entries: [stale] })
  await reload
  assert.deepEqual(journal.entries.value, [latest])
})

test('an untagged HTTP page requires a panel reload instead of retrying journal history', async () => {
  for (const older of [false, true]) {
    const journal = setup()
    const initial = journal.load()
    journal.requests[0]!.respond(page([10, 9]))
    await initial
    const request = journal.load(older)
    assert.equal(journal.requests[1]?.before, older ? 9 : undefined)
    journal.requests[1]!.respond({ entries: [entry(8)], has_more: true, facets: {} })
    await request
    assert.equal(journal.reloadRequired.value, true)
    assert.deepEqual(journal.ids(), [])
    assert.equal(journal.hasMore.value, false)
    assert.equal(journal.needsRefresh.value, false)
    assert.equal(journal.receive(entry(11), true, ''), false)
    await journal.load(true)
    await journal.reconnect(true)
    await journal.resume()
    await journal.setHideQUICCancel(false)
    await journal.switchJournal()
    assert.equal(journal.requests.length, 2)
    assert.deepEqual(journal.errors, [])
  }
})

test('untagged SSE requires a document reload even when paused and filtered out', async () => {
  const documentState = ref(false)
  const journal = setup('system', 2, documentState)
  const initial = journal.load()
  journal.requests[0]!.respond(page([10, 9]))
  await initial
  const opened = journal.reconnect(true)
  assert.equal(journal.receive(entry(11), false, '', () => false), false)
  journal.requests[1]!.respond(page([11, 10]))
  await opened
  assert.equal(journal.reloadRequired.value, true)
  assert.equal(journal.loading.value, false)
  assert.deepEqual(journal.ids(), [])
  const remounted = setup('routes', 2, documentState)
  await remounted.switchJournal()
  assert.equal(remounted.reloadRequired.value, true)
  assert.equal(remounted.requests.length, 0)
})

test('a superseded untagged response cannot block a healthy journal', async () => {
  const journal = setup()
  const stale = journal.load()
  const current = journal.reconnect(true)
  journal.requests[1]!.respond(page([10, 9]))
  await current
  journal.requests[0]!.respond(page([2, 1], true, ''))
  await stale
  assert.equal(journal.reloadRequired.value, false)
  assert.deepEqual(journal.ids(), [10, 9])
  assert.equal(journal.receive(entry(11), true), true)
})
