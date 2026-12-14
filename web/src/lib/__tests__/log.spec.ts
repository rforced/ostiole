import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h, nextTick, ref, watch } from 'vue'

import { LAND_MS, MAX_ROWS, PAGE, SETTLE_MS, heldLine, useLog, type UseLogOptions } from '@/lib/log'

interface Row {
  seq: number
  word: string
}

/** The stream the log opens; a test sends through the last one. */
let latest: FakeSource | undefined
const source = () => {
  if (!latest) throw new Error('no stream was opened')
  return latest
}
class FakeSource {
  static CLOSED = 2
  url: string
  closed = false
  readyState = 1
  onopen: () => void = () => {}
  onmessage: (m: { data: string }) => void = () => {}
  onerror: () => void = () => {}
  constructor(url: string) {
    this.url = url
    latest = this
  }
  close() {
    this.closed = true
  }
}
const send = (e: Row) => source().onmessage({ data: JSON.stringify(e) })

/** Lets what arrived land, as the next landing does. */
async function land() {
  vi.advanceTimersByTime(LAND_MS)
  await flushPromises()
}

/** The tab hides or shows, as the browser says it. */
function hide(hidden: boolean) {
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => hidden })
  document.dispatchEvent(new Event('visibilitychange'))
}

/** A log of n entries, newest first, served a page at a time like the router. */
function router(n: number) {
  const all: Row[] = Array.from({ length: n }, (_, i) => ({ seq: n - i, word: `w${n - i}` }))
  return vi.fn((params: Record<string, unknown>) => {
    const before = Number(params.before ?? 0)
    const q = typeof params.q === 'string' ? params.q : ''
    const from = before ? all.findIndex((e) => e.seq < before) : 0
    const found = all
      .slice(from)
      .filter((e) => !q || e.word.includes(q))
      .slice(0, Number(params.limit))
    const last = found[found.length - 1]
    const more = last !== undefined && last.seq > 1
    return Promise.resolve({ entries: found, more, next: more ? last?.seq : undefined, held: n })
  })
}

function harness(read: UseLogOptions<Row>['read'], extra: Partial<UseLogOptions<Row>> = {}) {
  let log: ReturnType<typeof useLog<Row>>
  const Host = defineComponent({
    setup() {
      log = useLog({ read, stream: '/stream', values: (e) => [e.word], ...extra })
      return () => h('div')
    },
  })
  const wrapper = mount(Host)
  return { wrapper, log: () => log }
}

const seqs = (log: ReturnType<typeof useLog<Row>>) => log.rows.value.map((e) => e.seq)

describe('useLog', () => {
  beforeEach(() => {
    vi.stubGlobal('EventSource', FakeSource)
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'performance'] })
  })
  afterEach(() => {
    vi.useRealTimers()
    Reflect.deleteProperty(document, 'hidden')
  })

  it('reads the newest page, and the next as asked', async () => {
    const read = router(450)
    const { log } = harness(read)
    await flushPromises()
    expect(read).toHaveBeenCalledWith({ limit: PAGE }, expect.any(AbortSignal))
    expect(seqs(log())).toHaveLength(200)
    expect(log().more.value).toBe(true)
    expect(log().held.value).toBe(450)

    await log().loadMore()
    expect(read).toHaveBeenLastCalledWith({ limit: PAGE, before: 251 }, expect.any(AbortSignal))
    expect(seqs(log())).toHaveLength(400)
    await log().loadMore()
    expect(seqs(log())).toHaveLength(450)
    expect(log().more.value).toBe(false)
  })

  it('tracks explainFrom across reload and loadMore as the ring moves on', async () => {
    const read = vi
      .fn()
      .mockResolvedValueOnce({
        entries: [
          { seq: 20, word: 'b' },
          { seq: 10, word: 'a' },
        ],
        more: true,
        next: 10,
        held: 20,
        explainFrom: 5,
      })
      .mockResolvedValueOnce({
        entries: [{ seq: 4, word: 'old' }],
        more: false,
        held: 20,
        explainFrom: 12,
      })
    const { log } = harness(read)
    await flushPromises()
    expect(log().explainFrom.value).toBe(5)

    await log().loadMore()
    expect(log().explainFrom.value).toBe(12)
  })

  it('keeps explainFrom from an empty page and takes it from a streamed row if the page said 0', async () => {
    const read = vi
      .fn()
      .mockResolvedValueOnce({ entries: [], more: false, held: 0, explainFrom: 1 })
      .mockResolvedValueOnce({ entries: [], more: false, held: 0, explainFrom: 5 })
      .mockResolvedValueOnce({ entries: [], more: false, held: 0, explainFrom: 0 })
    const { log } = harness(read)
    await flushPromises()
    expect(log().explainFrom.value).toBe(1)

    // After Clear, reload keeps Newest()+1 from the empty page.
    await log().reload()
    expect(log().explainFrom.value).toBe(5)

    // If a page reports 0, the first streamed row sets explainFrom and later rows do not raise it.
    await log().reload()
    expect(log().explainFrom.value).toBe(0)
    send({ seq: 6, word: 'first' })
    send({ seq: 7, word: 'second' })
    await land()
    expect(log().explainFrom.value).toBe(6)
  })

  // Reading past the first page is reading history, so Live stops, and what
  // arrives meanwhile waits until it is on again.
  it('turns Live off past the first page and holds what arrives', async () => {
    const { log } = harness(router(450))
    await flushPromises()
    expect(log().live.value).toBe(true)
    send({ seq: 451, word: 'new' })
    await land()
    expect(seqs(log())[0]).toBe(451)

    await log().loadMore()
    expect(log().live.value).toBe(false)
    send({ seq: 452, word: 'held' })
    await land()
    expect(seqs(log())[0]).toBe(451)
    log().live.value = true
    await flushPromises()
    expect(seqs(log())[0]).toBe(452)
  })

  // The router searches once typing rests; the read before it is dropped.
  it('asks the router once typing rests, and drops the read it replaces', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    let pending = 0
    const read = vi.fn(async (params: Record<string, unknown>, signal: AbortSignal) => {
      pending++
      await new Promise((resolve, reject) => {
        signal.addEventListener('abort', () => reject(new DOMException('gone', 'AbortError')))
        setTimeout(resolve, 100)
      })
      return { entries: [{ seq: 1, word: typeof params.q === 'string' ? params.q : '' }], held: 1 }
    })
    const { log } = harness(read)
    log().query.value = 'a'
    await nextTick()
    log().query.value = 'ab'
    await nextTick()
    vi.advanceTimersByTime(SETTLE_MS - 1)
    expect(read).toHaveBeenCalledTimes(1)
    vi.advanceTimersByTime(1)
    expect(read).toHaveBeenCalledTimes(2)
    expect(read).toHaveBeenLastCalledWith({ limit: PAGE, q: 'ab' }, expect.any(AbortSignal))
    await vi.advanceTimersByTimeAsync(200)
    expect(pending).toBe(2)
    // The first read was dropped, not shown, and no error came of it.
    expect(log().rows.value).toEqual([{ seq: 1, word: 'ab' }])
    expect(log().error.value).toBe('')
  })

  // A streamed row lands only when the view and the search keep it, and
  // one the first read already holds does not land twice.
  // A search that stopped on its budget reads on by itself; that is not
  // scrolling into history, so Live stays on.
  it('keeps Live on while a search carries on', async () => {
    const read = vi.fn((params: Record<string, unknown>) =>
      Promise.resolve(
        params.before
          ? { entries: [{ seq: 5, word: 'x' }], more: false, held: 1000 }
          : { entries: [{ seq: 900, word: 'x' }], more: true, next: 600, held: 1000 },
      ),
    )
    const { log } = harness(read)
    await flushPromises()
    await log().loadMore()
    expect(seqs(log())).toEqual([900, 5])
    expect(log().live.value).toBe(true)
  })

  it('filters what arrives as the router would', async () => {
    const keep = (e: Row) => e.word !== 'hidden'
    const { log } = harness(router(3), { keep })
    await flushPromises()
    send({ seq: 3, word: 'w3' })
    send({ seq: 4, word: 'hidden' })
    send({ seq: 5, word: 'shown' })
    await land()
    expect(seqs(log())).toEqual([5, 3, 2, 1])
    log().query.value = 'w'
    await nextTick()
    vi.advanceTimersByTime(SETTLE_MS)
    await flushPromises()
    send({ seq: 6, word: 'nope' })
    send({ seq: 7, word: 'w7' })
    await land()
    expect(seqs(log())).toEqual([7, 3, 2, 1])
  })

  // Rows land together, so a busy log draws the table a few times a second
  // rather than once an entry.
  it('lands what arrives together', async () => {
    const { log } = harness(router(3))
    await flushPromises()
    let draws = 0
    watch(log().rows, () => draws++, { flush: 'sync' })
    // After a quiet spell, at once.
    send({ seq: 4, word: 'x' })
    vi.advanceTimersByTime(0)
    expect(seqs(log())[0]).toBe(4)
    for (let seq = 5; seq <= 54; seq++) send({ seq, word: 'x' })
    vi.advanceTimersByTime(LAND_MS - 1)
    expect(seqs(log())[0]).toBe(4)
    vi.advanceTimersByTime(1)
    expect(seqs(log()).slice(0, 3)).toEqual([54, 53, 52])
    expect(seqs(log())).toHaveLength(54)
    expect(draws).toBe(2)
  })

  it('reads again when a select changes', async () => {
    const read = router(10)
    const verdict = ref('')
    harness(read, { filters: () => (verdict.value ? { verdict: verdict.value } : {}) })
    await flushPromises()
    verdict.value = 'blocked'
    await flushPromises()
    expect(read).toHaveBeenLastCalledWith(
      { verdict: 'blocked', limit: PAGE },
      expect.any(AbortSignal),
    )
  })

  // Live for hours on a busy router would hold every row it was sent. Past
  // the ceiling the oldest go, and can be read again.
  it('keeps the table to its ceiling while Live adds to it', async () => {
    const { log } = harness(router(MAX_ROWS))
    await flushPromises()
    while (log().more.value) await log().loadMore()
    log().live.value = true
    await flushPromises()
    expect(seqs(log())).toHaveLength(MAX_ROWS)
    send({ seq: MAX_ROWS + 1, word: 'x' })
    await land()
    expect(seqs(log())).toHaveLength(MAX_ROWS)
    expect(log().more.value).toBe(true)
    await log().loadMore()
    expect(seqs(log()).at(-1)).toBe(1)
  })

  // More arrived while Live was off than wait for it: rather than land some
  // of them over a gap, Live starts again from the newest page.
  it('reads the newest page again when more arrived than wait', async () => {
    const read = router(300)
    const { log } = harness(read)
    await flushPromises()
    await log().loadMore()
    expect(log().live.value).toBe(false)
    const last = 300 + MAX_ROWS + 1
    for (let seq = 301; seq <= last; seq++) send({ seq, word: 'x' })
    read.mockImplementation(router(last))
    log().live.value = true
    await flushPromises()
    expect(seqs(log())).toHaveLength(PAGE)
    expect(seqs(log())[0]).toBe(last)
    expect(log().more.value).toBe(true)
  })

  // A hidden tab holds no stream and draws nothing. Shown again, Live reads
  // the newest page, since what came meanwhile never arrived.
  it('closes the stream while the tab is hidden', async () => {
    const read = router(300)
    const { log } = harness(read)
    await flushPromises()
    const was = source()
    hide(true)
    expect(was.closed).toBe(true)
    hide(false)
    expect(source()).not.toBe(was)
    source().onopen()
    await flushPromises()
    expect(read).toHaveBeenCalledTimes(2)
    send({ seq: 301, word: 'x' })
    await land()
    expect(seqs(log())[0]).toBe(301)
  })

  // Reading back with Live off, the rows stay put through a hidden spell,
  // and Live starts again from the newest page.
  it('keeps what was read back through a hidden spell', async () => {
    const read = router(300)
    const { log } = harness(read)
    await flushPromises()
    await log().loadMore()
    hide(true)
    hide(false)
    source().onopen()
    await flushPromises()
    expect(read).toHaveBeenCalledTimes(2)
    expect(seqs(log())).toHaveLength(300)
    log().live.value = true
    await flushPromises()
    expect(read).toHaveBeenCalledTimes(3)
    expect(seqs(log())).toHaveLength(PAGE)
  })

  // A restarted router numbers its entries from 1 again, so the page
  // starts over when the stream comes back rather than wait past the
  // newest it saw.
  it('reads again and takes new numbers when the stream reopens', async () => {
    let log = router(500)
    const read = vi.fn((params: Record<string, unknown>) => log(params))
    const { log: l } = harness(read)
    await flushPromises()
    source().onopen()
    send({ seq: 501, word: 'before' })
    await land()
    expect(seqs(l())[0]).toBe(501)

    // Dropped, and the browser retries.
    source().readyState = 0
    source().onerror()
    expect(l().streamError.value).toBe('Stream disconnected, retrying…')
    log = router(3)
    source().onopen()
    await flushPromises()
    expect(read).toHaveBeenCalledTimes(2)
    expect(seqs(l())).toEqual([3, 2, 1])
    send({ seq: 4, word: 'after' })
    await land()
    expect(seqs(l())[0]).toBe(4)
  })

  it('says a read that failed, and closes the stream when it goes', async () => {
    const read = vi.fn().mockRejectedValue(new Error('not root'))
    const { wrapper, log } = harness(read)
    await flushPromises()
    expect(log().error.value).toBe('not root')
    wrapper.unmount()
    expect(source().closed).toBe(true)
  })
})

describe('heldLine', () => {
  it('says how much the log holds and from when', () => {
    expect(heldLine(0)).toBe('No entries.')
    expect(heldLine(1)).toBe('1 entry.')
    expect(heldLine(48213, '2026-09-25T14:02:00Z')).toMatch(/^48,213 entries back to .+\.$/)
    // Kept in files, the page reads on past what memory holds.
    expect(heldLine(48213, '2026-09-25T14:02:00Z', true)).toMatch(
      /^48,213 entries in memory back to .+\.$/,
    )
    expect(heldLine(1, '', true)).toBe('1 entry in memory.')
  })
})
