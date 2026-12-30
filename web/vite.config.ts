import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { env } from 'node:process'
import { fileURLToPath, URL } from 'node:url'

import tailwindcss from '@tailwindcss/vite'
import vue from '@vitejs/plugin-vue'
import type { Plugin } from 'vite'
import { defineConfig } from 'vitest/config'

// The Go binary embeds this directory (internal/web/dist).
const outDir = '../internal/web/dist'
const isTest = Boolean(env.VITEST)
const lucideStubId = '\0ostiole:lucide-stub'
const lucideImportRe = /import\s*\{([^}]+)\}\s*from\s*['"]@lucide\/vue['"]\s*;?/g

// emptyOutDir removes the .gitkeep that keeps the embed directory present on a
// fresh clone; put it back after every build.
function keepGitkeep(): Plugin {
  return {
    name: 'ostiole:keep-gitkeep',
    closeBundle() {
      writeFileSync(join(outDir, '.gitkeep'), '')
    },
  }
}

// Vitest loads each spec in its own VM context. Rewriting @lucide/vue imports
// to a small stub keeps the 21 MB icon barrel out of every test worker while
// still rendering an <svg> with forwarded classes and attributes.
function stubLucideIcons(): Plugin {
  return {
    name: 'ostiole:lucide-stub',
    resolveId(id) {
      return id === lucideStubId ? lucideStubId : undefined
    },
    load(id) {
      if (id !== lucideStubId) return undefined
      return `import { defineComponent, h } from 'vue'
export const icon = (name) => defineComponent({
  name,
  inheritAttrs: false,
  render() { return h('svg', this.$attrs) },
})
`
    },
    transform(code) {
      if (!code.includes('@lucide/vue')) return undefined
      let matched = false
      const replaced = code.replace(lucideImportRe, (_, specifiers: string) => {
        matched = true
        return specifiers
          .split(',')
          .map((s) => s.trim())
          .filter((s) => s.length > 0 && !s.startsWith('type '))
          .map((s) => {
            const parts = s.split(/\s+as\s+/)
            const orig = (parts[0] ?? '').trim()
            const local = (parts[1] ?? orig).trim()
            return `const ${local} = __ostioleLucideIcon(${JSON.stringify(orig)});`
          })
          .join(' ')
      })
      if (!matched) return undefined
      return {
        code: `import { icon as __ostioleLucideIcon } from ${JSON.stringify(lucideStubId)};\n${replaced}`,
        map: null,
      }
    },
  }
}

export default defineConfig({
  plugins: [vue(), ...(isTest ? [stubLucideIcons()] : [tailwindcss(), keepGitkeep()])],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  build: {
    outDir,
    emptyOutDir: true,
  },
  server: {
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8080',
      },
    },
  },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.spec.ts'],
    // jsdom is made once per worker rather than once per file; each file
    // still runs in a context of its own. Cap worker memory so vmThreads
    // recycles contexts instead of growing past several GB.
    pool: 'vmThreads',
    maxWorkers: 2,
    vmMemoryLimit: '512MB',
  },
})
