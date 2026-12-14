import { afterEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import { applyWithConfirm } from '@/lib/apply'
import type { Config, StatusReply } from '@/lib/types.gen'

const dummyConfig = {} as Config

function statusWithPending(
  tag: string,
  deadline: string,
  noFirewallRollback?: boolean,
): StatusReply {
  return {
    configured: true,
    tableLoaded: true,
    network: 'none',
    pending: {
      since: '2026-01-01T00:00:00Z',
      deadline,
      remaining: 60,
      tag,
      ...(noFirewallRollback !== undefined ? { noFirewallRollback } : {}),
    },
  }
}

describe('applyWithConfirm', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('copies noFirewallRollback from status when the apply reply is lost', async () => {
    let sentTag = ''
    vi.spyOn(api.config, 'apply').mockImplementation((...args) => {
      sentTag = args[3] ?? ''
      return Promise.reject(new TypeError('Failed to fetch'))
    })
    vi.spyOn(api, 'status').mockImplementation(() =>
      Promise.resolve(statusWithPending(sentTag, '2026-01-01T00:01:00Z', true)),
    )

    const outcome = await applyWithConfirm(dummyConfig, 'rev-1', 60)

    expect(outcome).toEqual({
      pending: true,
      deadline: '2026-01-01T00:01:00Z',
      noFirewallRollback: true,
    })
  })

  it('leaves noFirewallRollback unset on a lost reply when status omits it', async () => {
    let sentTag = ''
    vi.spyOn(api.config, 'apply').mockImplementation((...args) => {
      sentTag = args[3] ?? ''
      return Promise.reject(new TypeError('Failed to fetch'))
    })
    vi.spyOn(api, 'status').mockImplementation(() =>
      Promise.resolve(statusWithPending(sentTag, '2026-01-01T00:01:00Z')),
    )

    const outcome = await applyWithConfirm(dummyConfig, 'rev-1', 60)

    expect(outcome).toEqual({
      pending: true,
      deadline: '2026-01-01T00:01:00Z',
      noFirewallRollback: undefined,
    })
  })
})
