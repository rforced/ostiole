import { test as base, type Page } from '@playwright/test'

import { startServer, type FakeFirewallLog, type FakeLogSeed, type RunningServer } from './server'

interface Worker {
  port: number
  file: string
  server: RunningServer | null
}

const keepScreenshots = process.env.E2E_SCREENSHOTS === '1'
const patchedPages = new WeakSet<Page>()

// File-writing screenshots are for manual visual review; skipping them unless
// E2E_SCREENSHOTS=1 avoids 100+ full-page rasterizations during test runs.
function patchScreenshots(page: Page) {
  if (keepScreenshots || patchedPages.has(page)) return
  patchedPages.add(page)
  const real = page.screenshot.bind(page)
  page.screenshot = (options?: Parameters<Page['screenshot']>[0]) => {
    if (options?.path) return Promise.resolve(Buffer.alloc(0))
    return real(options)
  }
}

export { expect } from '@playwright/test'

/**
 * The tests of a file run in order against a server of their own. Each
 * worker keeps one on a port of its own and starts it afresh whenever a new
 * file begins, so no file sees what another left behind and files run side
 * by side.
 */
export const test = base.extend<
  {
    seeded: boolean
    fakeFirewallLog: FakeFirewallLog | null
    fakeWAFLog: FakeLogSeed | null
    fakeRequestLog: FakeLogSeed | null
    server: RunningServer
  },
  { worker: Worker }
>({
  // Every file starts from the router global-setup.ts configured, except
  // 01-first-run.spec.ts, which makes one.
  seeded: [true, { option: true }],
  fakeFirewallLog: [null, { option: true }],
  fakeWAFLog: [null, { option: true }],
  fakeRequestLog: [null, { option: true }],
  worker: [
    // eslint-disable-next-line no-empty-pattern
    async ({}, use, workerInfo) => {
      const worker: Worker = { port: 18100 + workerInfo.parallelIndex, file: '', server: null }
      await use(worker)
      await worker.server?.stop()
    },
    { scope: 'worker' },
  ],
  server: [
    async ({ worker, seeded, fakeFirewallLog, fakeWAFLog, fakeRequestLog }, use, testInfo) => {
      if (worker.file !== testInfo.file) {
        await worker.server?.stop()
        worker.server = null
        worker.server = await startServer({
          port: worker.port,
          seed: seeded ? process.env.E2E_SEED : '',
          fakeFirewallLog,
          fakeWAFLog,
          fakeRequestLog,
        })
        worker.file = testInfo.file
      }
      if (!worker.server) throw new Error('no server started')
      await use(worker.server)
    },
    { auto: true },
  ],
  baseURL: async ({ server }, use) => {
    await use(server.url)
  },
  context: async ({ context }, use) => {
    if (!keepScreenshots) context.on('page', patchScreenshots)
    await use(context)
  },
  page: async ({ page }, use) => {
    patchScreenshots(page)
    await use(page)
  },
})
