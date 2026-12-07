/**
 * Whether a package is on the never-upgrade list: sysupdate's excluded on
 * the server, held to the same cases (internal/sysupdate/testdata/excluded.json).
 * An entry is a name or a glob, where * stands for any run of characters
 * and ? for one.
 */
export function excluded(name: string, exclude?: string[]) {
  return (exclude ?? []).some((e) => e === name || glob(e).test(name))
}

/** The part of a waiting package a never-upgrade entry can name. */
export interface Held {
  name: string
  to?: string
  arch?: string
}

/**
 * Whether the never-upgrade list holds a package back: sysupdate's
 * Package.held, held to the same cases (internal/sysupdate/testdata/held.json).
 * dnf matches an entry against name, name.arch, name-version,
 * name-version-release and name-version-release.arch, so a package that
 * came with an arch is matched the same way. Without one, the name alone.
 */
export function held(p: Held, exclude?: string[]) {
  return excluded(p.name, exclude) || specs(p).some((spec) => excluded(spec, exclude))
}

function specs(p: Held) {
  if (!p.arch) return []
  const out = [`${p.name}.${p.arch}`]
  const evr = (p.to ?? '').replace(/^[^:]*:/, '')
  if (evr) {
    const dash = evr.lastIndexOf('-')
    const version = dash >= 0 ? evr.slice(0, dash) : evr
    out.push(`${p.name}-${version}`)
    if (dash >= 0) {
      const release = evr.slice(dash + 1)
      out.push(`${p.name}-${version}-${release}`, `${p.name}-${version}-${release}.${p.arch}`)
    }
  }
  return out
}

function glob(pattern: string) {
  const body = pattern.replace(/[.+^${}()|[\]\\*?]/g, (c: string) =>
    c === '*' ? '.*' : c === '?' ? '.' : `\\${c}`,
  )
  return new RegExp(`^${body}$`)
}
