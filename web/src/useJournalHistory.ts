import { ref, type Ref } from 'vue'
import { appendJournalPage } from './journal.ts'
import type { JournalEntry, JournalPage } from './types.ts'

// Keep the server's history boundary independent of the live display order.
export function useJournalHistory(
  limit: Readonly<Ref<number>>,
  fetchPage: (before: number | undefined) => Promise<JournalPage>,
  reportError: (error: Error) => void,
) {
  const entries = ref<JournalEntry[]>([])
  const facets = ref<Record<string, string[]>>({})
  const hasMore = ref(false)
  const loading = ref(false)
  const missed = ref(0)
  let loadSequence = 0
  let olderCapacity: number | undefined
  let historyCursor: number | undefined

  function rewindHistoryCursor() {
    const cursor = historyCursor
    if (cursor === undefined) return
    let oldest = Infinity
    for (const { id } of entries.value) {
      if (id === cursor) return
      if (id > cursor && id < oldest) oldest = id
    }
    if (oldest !== Infinity) historyCursor = oldest
  }

  function invalidate() {
    loadSequence++
  }

  async function load(more = false) {
    if (more && loading.value) return
    const before = more ? historyCursor : undefined
    if (more && before === undefined) return
    const seq = ++loadSequence
    const capacity = Math.max(limit.value, entries.value.length)
    olderCapacity = more ? capacity + limit.value : undefined
    loading.value = true
    try {
      const page = await fetchPage(before)
      if (seq !== loadSequence) return
      entries.value = more ? appendJournalPage(entries.value, page.entries) : page.entries
      historyCursor = page.entries.at(-1)?.id ?? before
      hasMore.value = page.has_more
      facets.value = page.facets
      missed.value = 0
    } catch (e) {
      if (seq === loadSequence) {
        if (more && entries.value.length > capacity) {
          entries.value = entries.value.slice(0, capacity)
          rewindHistoryCursor()
        }
        reportError(e as Error)
      }
    } finally {
      if (seq === loadSequence) {
        olderCapacity = undefined
        loading.value = false
      }
    }
  }

  // Return true for genuinely new visible rows so callers can highlight them.
  function receive(entry: JournalEntry, live: boolean) {
    const i = entries.value.findIndex(row => row.id === entry.id)
    if (i >= 0) {
      entries.value[i] = entry
      return false
    }
    if (!live) {
      missed.value++
      return false
    }
    let capacity = olderCapacity ?? Math.max(limit.value, entries.value.length)
    if (olderCapacity !== undefined && entries.value.length >= olderCapacity) {
      capacity = olderCapacity - limit.value
      olderCapacity = undefined
      invalidate()
      loading.value = false
    }
    entries.value = [entry, ...entries.value.slice(0, capacity - 1)]
    if (entries.value.length === capacity && olderCapacity === undefined) rewindHistoryCursor()
    return true
  }

  return { entries, facets, hasMore, loading, missed, load, receive, invalidate }
}
