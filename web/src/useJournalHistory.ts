import { computed, ref, type Ref } from 'vue'
import { appendJournalPage, isRemoteQUICCancel } from './journal.ts'
import type { JournalEntry, JournalKind, JournalPage } from './types.ts'

// Keep the server's history boundary independent of the live display order.
export function useJournalHistory(
  limit: Readonly<Ref<number>>,
  kind: () => JournalKind,
  fetchPage: (before: number | undefined, hideQUICCancel: '1' | undefined) => Promise<JournalPage>,
  reportError: (error: Error) => void,
) {
  const entries = ref<JournalEntry[]>([])
  const facets = ref<Record<string, string[]>>({})
  const hasMore = ref(false)
  const loading = ref(false)
  const missed = ref(0)
  const hideQUICCancel = ref(true)
  const hidesCancel = computed(() => kind() === 'system' && hideQUICCancel.value)
  let loadSequence = 0
  let olderCapacity: number | undefined
  let historyCursor: number | undefined
  let refresh: { live: Map<number, JournalEntry>; overflow: boolean } | undefined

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
    refresh = undefined
  }

  async function load(more = false) {
    if (more && loading.value) return
    const before = more ? historyCursor : undefined
    if (more && before === undefined) return
    const seq = ++loadSequence
    const capacity = Math.max(limit.value, entries.value.length)
    olderCapacity = more ? capacity + limit.value : undefined
    const pending = more ? undefined : { live: new Map<number, JournalEntry>(), overflow: false }
    refresh = pending
    loading.value = true
    try {
      const page = await fetchPage(before, hidesCancel.value ? '1' : undefined)
      if (seq !== loadSequence) return
      const merged = more
        ? appendJournalPage(entries.value, page.entries)
        : pending?.live.size
          ? appendJournalPage([...pending.live.values()], page.entries)
          : page.entries
      if (pending?.overflow) {
        // Re-fetch below the retained window rather than jumping over evicted rows.
        entries.value = merged.slice(0, limit.value)
        historyCursor = entries.value.at(-1)?.id
        hasMore.value = true
      } else {
        entries.value = merged
        historyCursor = page.entries.at(-1)?.id ?? before
        hasMore.value = page.has_more
      }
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
        refresh = undefined
        loading.value = false
      }
    }
  }

  async function setHideQUICCancel(hide: boolean) {
    if (hide === hideQUICCancel.value) return
    hideQUICCancel.value = hide
    if (kind() !== 'system') return
    if (hide) entries.value = entries.value.filter(entry => !isRemoteQUICCancel(entry))
    await load()
  }

  // Return true for genuinely new visible rows so callers can highlight them.
  function receive(entry: JournalEntry, live: boolean) {
    if (hidesCancel.value && isRemoteQUICCancel(entry)) return false
    const rows = entries.value
    let i = 0
    let end = rows.length
    while (i < end) {
      const mid = (i + end) >>> 1
      if (rows[mid]!.id > entry.id) i = mid + 1
      else end = mid
    }
    if (live && refresh) {
      // Keep only entries accepted by the current view after the request began.
      // A burst keeps only the newest IDs, even if SSE delivery is out of order.
      refresh.live.set(entry.id, entry)
      if (refresh.live.size > limit.value) {
        let oldest = entry.id
        for (const id of refresh.live.keys()) oldest = Math.min(oldest, id)
        refresh.live.delete(oldest)
        refresh.overflow = true
      }
    }
    if (rows[i]?.id === entry.id) {
      rows[i] = entry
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
    const visible = i < capacity
    if (!visible && rows.length <= capacity) return false
    const next = rows.slice(0, visible ? capacity - 1 : capacity)
    if (visible) next.splice(i, 0, entry)
    entries.value = next
    if (next.length === capacity && olderCapacity === undefined) rewindHistoryCursor()
    return visible
  }

  return { entries, facets, hasMore, loading, missed, hideQUICCancel, setHideQUICCancel, load, receive, invalidate }
}
