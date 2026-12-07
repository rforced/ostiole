import { describe, expect, it } from 'vitest'

import heldTable from '../../../../internal/sysupdate/testdata/held.json'
import table from '../../../../internal/sysupdate/testdata/excluded.json'
import { excluded, held as isHeld } from '@/lib/packages'

describe('excluded', () => {
  it.each(table.cases)('answers for $name as the server does', (tc) => {
    expect(excluded(tc.name, tc.exclude)).toBe(tc.excluded)
  })
})

describe('held', () => {
  it.each(heldTable.cases)('answers for $name as the server does', (tc) => {
    const names = heldTable.packages
      .filter((p) => p.security && isHeld(p, tc.exclude))
      .map((p) => p.name)
    expect([...new Set(names)]).toEqual(tc.held)
  })
})
