import { shallowRef, watchEffect } from 'vue'
import type { DomainAddress, DomainRecord } from './types'

export type DomainRecordState = 'active' | 'expired' | 'noUsableIPv4' | 'empty'

export interface DomainRecordDetail {
  record: DomainRecord
  state: DomainRecordState
}

// A missing had_addresses is an older backend: only remembered addresses prove the answer expired.
// A zero checked_at means the name never answered, so remembered addresses cannot expire it.
export function domainRecordState(record: DomainRecord, active: boolean, hadAddresses: boolean): DomainRecordState {
  if (active) return 'active'
  if (record.had_addresses === false) return 'noUsableIPv4'
  if (record.had_addresses || record.addresses.length) return 'expired'
  if (hadAddresses && record.checked_at && !record.checked_at.startsWith('0001')) return 'expired'
  return 'empty'
}

// The record snapshot can be frozen for a draft preview; visible addresses still expire in real time.
export function useCurrentDomainAddresses(visible: () => readonly (readonly DomainRecord[])[]) {
  const addresses = shallowRef<(DomainAddress & { name: string })[][]>([])
  watchEffect((cleanup) => {
    const rows = visible()
    let timer: ReturnType<typeof setTimeout> | undefined
    function refresh() {
      const now = Date.now()
      let next = Infinity
      addresses.value = rows.map(records => {
        const active: (DomainAddress & { name: string })[] = []
        for (const record of records) {
          for (const address of record.addresses) {
            const expiry = Date.parse(address.expires_at)
            if (expiry > now) {
              next = Math.min(next, expiry)
              active.push({ ...address, name: record.name })
            }
          }
        }
        return active
      })
      if (next !== Infinity) timer = setTimeout(refresh, Math.min(next - now, 2_147_483_647))
    }
    refresh()
    cleanup(() => clearTimeout(timer))
  })
  return addresses
}

// Pair every record with its per-name state and remember names that ever showed
// an address within one status source, so applied history cannot expire an
// isolated draft preview.
export function useDomainRecordDetails(
  visible: () => readonly (readonly DomainRecord[])[],
  source: () => string = () => 'live',
) {
  const addresses = useCurrentDomainAddresses(visible)
  const histories = new Map<string, Set<string>>()
  const details = shallowRef<DomainRecordDetail[][]>([])
  watchEffect(() => {
    const active = new Set(addresses.value.flat().map(address => address.name))
    const rows = visible()
    const key = source()
    let history = histories.get(key)
    if (!history) {
      history = new Set()
      histories.set(key, history)
    }
    for (const records of rows) {
      for (const record of records) {
        if (record.had_addresses || record.addresses.length) history.add(record.name)
      }
    }
    details.value = rows.map(records => records.map(record => ({
      record,
      state: domainRecordState(record, active.has(record.name), history.has(record.name)),
    })))
  })
  return { addresses, details }
}
