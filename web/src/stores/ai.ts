import { defineStore } from 'pinia'
import { computed, ref } from 'vue'

import { ApiError, api } from '@/lib/api'
import type { AiModelsReply, AiSettingsReply, AiSettingsRequest } from '@/lib/types.gen'

/**
 * The AI assistant's settings and model list as the router last said them.
 * Nothing here reaches DeepInfra except refreshModels, which an admin asks
 * for. Memory only; sign-out calls reset.
 */
export const useAiStore = defineStore('ai', () => {
  const settings = ref<AiSettingsReply | null>(null)
  const models = ref<AiModelsReply | null>(null)

  /** On, with a key and a model the catalog does not refuse. */
  const ready = computed(() => settings.value?.ready === true)

  async function loadSettings() {
    settings.value = await api.ai.settings()
  }

  async function loadModels() {
    models.value = await api.ai.models()
  }

  /** A read that follows a write that worked must not turn that write into a failure. */
  async function alsoRead(read: () => Promise<void>) {
    try {
      await read()
    } catch {
      /* the write stands; the next load shows the rest */
    }
  }

  /** A write another admin got in front of leaves the card showing what is no longer so. */
  async function written(write: () => Promise<AiSettingsReply>) {
    try {
      settings.value = await write()
    } catch (e) {
      if (e instanceof ApiError && e.code === 'settings_changed') await alsoRead(loadSettings)
      throw e
    }
    await alsoRead(loadModels)
  }

  /** Saves at once; a save that turns it on may have refreshed the catalog, so the list is read again. */
  function save(body: AiSettingsRequest) {
    return written(() => api.ai.saveSettings(body))
  }

  async function refreshModels() {
    models.value = await api.ai.refreshModels()
    await alsoRead(loadSettings)
  }

  /** Writes a backup's AI settings section at once. */
  function restore(source: Parameters<typeof api.ai.restore>[0]) {
    return written(() => api.ai.restore(source))
  }

  function reset() {
    settings.value = null
    models.value = null
  }

  return {
    settings,
    models,
    ready,
    loadSettings,
    loadModels,
    save,
    refreshModels,
    restore,
    reset,
  }
})
