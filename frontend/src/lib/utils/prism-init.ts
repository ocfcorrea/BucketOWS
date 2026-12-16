import { Prism } from 'prism-react-renderer'

const PRISM_INIT_FLAG = Symbol.for('bucketows.prism.initialized')

type GlobalWithPrism = typeof globalThis & {
  Prism?: typeof Prism
  [PRISM_INIT_FLAG]?: boolean
}

const g = globalThis as GlobalWithPrism

// Garante inicialização única e segura para ESM, SSR, testes Vitest e Next.js standalone
// antes de registrar gramáticas em `prismjs/components/*`.
if (!g[PRISM_INIT_FLAG]) {
  if (!g.Prism) {
    g.Prism = Prism
  } else if (g.Prism !== Prism && g.Prism.languages) {
    Object.assign(g.Prism.languages, Prism.languages)
  }
  // Sincroniza o registro no objeto Prism usado por prism-react-renderer
  g.Prism = Prism
  g[PRISM_INIT_FLAG] = true
}

export { Prism }
