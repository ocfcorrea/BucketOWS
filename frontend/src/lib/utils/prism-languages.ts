import { Prism } from '@/lib/utils/prism-init'

// A ordem abaixo respeita dependências topológicas de gramáticas Prism
// (ex.: markup-templating antes de php) após `prism-init` configurar globalThis.Prism.
import 'prismjs/components/prism-markup-templating'
import 'prismjs/components/prism-bash'
import 'prismjs/components/prism-csharp'
import 'prismjs/components/prism-diff'
import 'prismjs/components/prism-docker'
import 'prismjs/components/prism-java'
import 'prismjs/components/prism-php'
import 'prismjs/components/prism-r'
import 'prismjs/components/prism-ruby'

/**
 * Limite máximo de caracteres para syntax highlighting síncrono.
 * Acima deste limite, blocos extensos são exibidos em texto plano estilizado
 * para evitar bloqueio da thread principal durante streaming ou leitura de logs.
 */
export const MAX_SYNTAX_HIGHLIGHT_CHARS = 100_000

const LANGUAGE_ALIASES: Record<string, string> = {
  'c++': 'cpp',
  cc: 'cpp',
  cxx: 'cpp',
  'c#': 'csharp',
  cs: 'csharp',
  dotnet: 'csharp',
  dockerfile: 'docker',
  golang: 'go',
  html: 'markup',
  xml: 'markup',
  svg: 'markup',
  js: 'javascript',
  kt: 'kotlin',
  kts: 'kotlin',
  md: 'markdown',
  py: 'python',
  rb: 'ruby',
  rs: 'rust',
  sh: 'bash',
  shell: 'bash',
  zsh: 'bash',
  ts: 'typescript',
  yml: 'yaml',
}

export function resolvePrismLanguage(rawLanguage?: string): string {
  if (!rawLanguage) {
    return 'text'
  }
  const normalized = rawLanguage.trim().toLowerCase()
  const mapped = LANGUAGE_ALIASES[normalized] ?? normalized
  if (mapped in Prism.languages) {
    return mapped
  }
  if (normalized in Prism.languages) {
    return normalized
  }
  return 'text'
}

const SAFE_RASTER_DATA_IMAGE_RE = /^data:image\/(png|jpeg|jpg|gif|webp);base64,[a-z0-9+/=]+$/i

export function sanitizeMarkdownUrl(url: string, key?: string): string {
  const trimmed = (url ?? '').trim()
  if (!trimmed) {
    return ''
  }
  const compact = trimmed.replace(/[\s\u0000-\u001F\u007F]+/g, '').toLowerCase()
  if (
    compact.startsWith('javascript:') ||
    compact.startsWith('vbscript:') ||
    compact.startsWith('file:')
  ) {
    return ''
  }

  if (key === 'src') {
    if (compact.startsWith('data:')) {
      return SAFE_RASTER_DATA_IMAGE_RE.test(compact) ? trimmed : ''
    }
    if (compact.startsWith('blob:')) {
      return trimmed
    }
    // Bloqueia URLs externas (inclusive //host) para cumprir img-src 'self' data: blob:
    if (trimmed.startsWith('//') || /^[a-z][a-z0-9+.-]*:/i.test(compact)) {
      return ''
    }
    return trimmed
  }

  if (compact.startsWith('data:')) {
    return ''
  }
  if (
    trimmed.startsWith('#') ||
    (trimmed.startsWith('/') && !trimmed.startsWith('//')) ||
    compact.startsWith('http://') ||
    compact.startsWith('https://') ||
    compact.startsWith('mailto:')
  ) {
    return trimmed
  }
  return ''
}
