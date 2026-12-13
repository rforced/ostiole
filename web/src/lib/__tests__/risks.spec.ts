import { describe, expect, it } from 'vitest'

import { codeLabel, levelOf, losesAccessOrOpens, sorted, summary } from '@/lib/risks'
import type { Risk } from '@/lib/types.gen'

const risk = (id: string, ...codes: string[]): Risk => ({
  kind: 'rule',
  id,
  zone: '',
  codes,
  text: id,
})

describe('risks', () => {
  it('reads a warning unless every code is only a note', () => {
    expect(levelOf(risk('a', 'opens_wan'))).toBe('warning')
    expect(levelOf(risk('a', 'closes'))).toBe('note')
    expect(levelOf(risk('a', 'opens'))).toBe('note')
    expect(levelOf(risk('a', 'closes', 'may_lock_out'))).toBe('warning')
    // A code the page has no word for, or none at all, reads wide.
    expect(levelOf(risk('a', 'something_new'))).toBe('warning')
    expect(levelOf(risk('a'))).toBe('warning')
  })

  it('orders a way to lose access first, then the WAN, other warnings, then notes, keeping the rest in order', () => {
    const list = [
      risk('note', 'closes'),
      risk('any', 'any_to_any'),
      risk('wan', 'opens_wan'),
      risk('lock', 'may_lock_out'),
      risk('wan2', 'opens_wan', 'any_to_any'),
      risk('opens', 'opens'),
    ]
    expect(sorted(list).map((r) => r.id)).toEqual(['lock', 'wan', 'wan2', 'any', 'note', 'opens'])
    expect(list[0]?.id).toBe('note')
  })

  it('counts them and names the worst level, or nothing for none', () => {
    expect(summary([])).toBeNull()
    expect(summary([risk('a', 'closes')])).toEqual({ count: 1, level: 'note' })
    expect(summary([risk('a', 'closes'), risk('b', 'router_itself')])).toEqual({
      count: 2,
      level: 'warning',
    })
  })

  it('says when a risk is one the line after the model text answers', () => {
    expect(losesAccessOrOpens([risk('a', 'closes'), risk('b', 'any_to_any')])).toBe(false)
    expect(losesAccessOrOpens([risk('a', 'opens_wan')])).toBe(true)
    expect(losesAccessOrOpens([risk('a', 'any_to_any', 'may_lock_out')])).toBe(true)
  })

  it('has a word for each code the router sends, and shows another as it is', () => {
    expect(codeLabel('may_lock_out')).toBe('May lock you out')
    expect(codeLabel('opens_wan')).toBe('Opens the WAN')
    expect(codeLabel('brand_new')).toBe('brand_new')
  })
})
