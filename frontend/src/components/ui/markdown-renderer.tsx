'use client'

import ReactMarkdown from 'react-markdown'
import remarkCjkFriendly from 'remark-cjk-friendly'
import remarkGfm from 'remark-gfm'
import remarkMath from 'remark-math'
import rehypeKatex from 'rehype-katex'

import { Highlight, themes } from 'prism-react-renderer'

import { MermaidBlock } from '@/components/ui/mermaid-block'
import { useThemeStore } from '@/lib/stores/theme-store'
import { KATEX_OPTIONS } from '@/lib/utils/katex-options'
import {
  MAX_SYNTAX_HIGHLIGHT_CHARS,
  resolvePrismLanguage,
  sanitizeMarkdownUrl,
} from '@/lib/utils/prism-languages'

import { memo, useCallback, useMemo, useRef, useState } from 'react'
import type {ExtraProps} from 'react-markdown'
import type {ComponentProps, ElementType} from 'react'

import { remarkCitations } from '@/lib/utils/remark-citations'
import { createCompactReferenceLinkComponent, type ReferenceType } from '@/lib/utils/source-references'

type Components = {
  [Key in Extract<ElementType, string>]?: ElementType<ComponentProps<Key> & ExtraProps>
}

export interface MarkdownRendererProps {
  children: React.ReactNode
  components?: Components
  /**
   * Called when a `[source:id]` / `[note:id]` / `[source_insight:id]` citation
   * is clicked. Also the switch for `remarkCitations`: passing a handler means
   * the markdown may contain citations and gets them rewritten. Callers that
   * render verbatim text (e.g. a source's own full text, where any token like
   * `source:Wikipedia` must survive) omit the handler.
   */
  onReferenceClick?: (type: ReferenceType, id: string) => void
}

const NO_COMPONENTS: Components = {}

const CLOSING_FENCE = /\n[ \t>]*(`{3,}|~{3,})[ \t]*$/

// While an answer streams in, an unfinished fenced block runs to the end of the
// text. Only a block whose closing fence has arrived is complete enough to draw.
// Marca blocos `mermaid` fechados diretamente no AST (sem ler refs no render).
function remarkMermaidFence() {
  return (tree: unknown, file: unknown) => {
    const raw = typeof file === 'object' && file !== null && 'value' in file ? String((file as { value?: unknown }).value ?? '') : String(file ?? '')
    const visit = (node: unknown) => {
      if (!node || typeof node !== 'object') return
      const n = node as {
        type?: string
        lang?: string
        position?: { start?: { offset?: number }; end?: { offset?: number } }
        data?: { hProperties?: Record<string, unknown> }
        children?: unknown[]
      }
      if (n.type === 'code' && n.lang?.toLowerCase() === 'mermaid') {
        const start = n.position?.start?.offset
        const end = n.position?.end?.offset
        const closed =
          start === undefined || end === undefined
            ? true
            : CLOSING_FENCE.test(raw.slice(start, end))
        n.data = n.data ?? {}
        n.data.hProperties = {
          ...(n.data.hProperties ?? {}),
          'data-fence-closed': closed ? 'true' : 'false',
        }
      }
      if (Array.isArray(n.children)) {
        for (const child of n.children) visit(child)
      }
    }
    visit(tree)
  }
}

function CodeBlock({
  code,
  language,
  isDark,
}: {
  code: string
  language: string
  isDark: boolean
}) {
  const [copied, setCopied] = useState(false)
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const handleCopy = useCallback(async () => {
    try {
      await navigator.clipboard?.writeText(code)
      setCopied(true)
      if (timerRef.current) clearTimeout(timerRef.current)
      timerRef.current = setTimeout(() => setCopied(false), 1800)
    } catch {
      // Clipboard API pode não estar disponível em ambientes headless ou HTTP não local
    }
  }, [code])

  const shouldHighlight = language !== 'text' && code.length <= MAX_SYNTAX_HIGHLIGHT_CHARS
  const theme = isDark ? themes.oneDark : themes.oneLight

  return (
    <div className="group relative my-2 max-w-full">
      <button
        type="button"
        data-testid="copy-code-btn"
        onClick={() => void handleCopy()}
        aria-label={copied ? 'Código copiado' : 'Copiar código'}
        className="absolute right-2 top-2 z-10 rounded border border-border bg-background/85 px-2 py-0.5 text-xs text-muted-foreground opacity-90 transition hover:bg-muted hover:text-foreground focus:opacity-100"
      >
        {copied ? 'Copiado' : 'Copiar'}
      </button>
      {shouldHighlight ? (
        <Highlight theme={theme} code={code} language={language}>
          {({ className: highlightClassName, style, tokens, getLineProps, getTokenProps }) => (
            <pre
              className={`${highlightClassName} m-0 max-w-full overflow-x-auto whitespace-pre rounded border border-border p-3 pr-16 font-mono text-sm`}
              style={style}
            >
              <code>
                {tokens.map((line, i) => (
                  <span key={i} {...getLineProps({ line })} className="block">
                    {line.map((token, key) => (
                      <span key={key} {...getTokenProps({ token })} />
                    ))}
                  </span>
                ))}
              </code>
            </pre>
          )}
        </Highlight>
      ) : (
        <pre className="m-0 max-w-full overflow-x-auto whitespace-pre rounded border border-border bg-muted/40 p-3 pr-16 font-mono text-sm text-foreground">
          <code>{code}</code>
        </pre>
      )}
    </div>
  )
}

// Memoized: each render parses the whole Markdown string again, which takes
// seconds for a long source. Parents such as the source chat page re-render on
// every chat state change while the text stays the same.
export const MarkdownRenderer = memo(function MarkdownRenderer({ children, components = NO_COMPONENTS, onReferenceClick }: MarkdownRendererProps) {

  const { getEffectiveTheme } = useThemeStore()
  const isDark = getEffectiveTheme() === 'dark'
  const markdown = String(children)

  // Stable between renders (it only changes with the theme, or when the caller
  // hands in a different click handler). Built inline, the `code` renderer was a
  // new function on every render, which remounted MermaidBlock and lost its
  // diagram and its Show code / Show diagram state. Callers that pass
  // `components` inline do not affect this: only the entries they override are
  // replaced - the chat's numbered citations keep their own `a` renderer.
  const defaultComponents = useMemo<Components>(() => ({
    a: createCompactReferenceLinkComponent(onReferenceClick, { targetBlank: false }),
    p: ({ children }) => <p className="mb-4">{children}</p>,
    h1: ({ children }) => <h1 className="mb-4 mt-6">{children}</h1>,
    h2: ({ children }) => <h2 className="mb-3 mt-5">{children}</h2>,
    h3: ({ children }) => <h3 className="mb-3 mt-4">{children}</h3>,
    h4: ({ children }) => <h4 className="mb-2 mt-4">{children}</h4>,
    h5: ({ children }) => <h5 className="mb-2 mt-3">{children}</h5>,
    h6: ({ children }) => <h6 className="mb-2 mt-3">{children}</h6>,
    li: ({ children }) => <li className="mb-1">{children}</li>,
    ul: ({ children }) => <ul className="mb-4 space-y-1">{children}</ul>,
    ol: ({ children }) => <ol className="mb-4 space-y-1">{children}</ol>,
    table: ({ children }) => (
      <div className="my-4 overflow-x-auto">
        <table className="min-w-full border-collapse border border-border">{children}</table>
      </div>
    ),
    thead: ({ children }) => <thead className="bg-muted">{children}</thead>,
    tbody: ({ children }) => <tbody>{children}</tbody>,
    tr: ({ children }) => <tr className="border-b border-border">{children}</tr>,
    th: ({ children }) => <th className="border border-border px-3 py-2 text-left font-semibold">{children}</th>,
    td: ({ children }) => <td className="border border-border px-3 py-2">{children}</td>,
    // Evita <pre> duplicado porque CodeBlock já renderiza seu próprio <pre> com whitespace-pre e scroll.
    pre: ({ children }) => <>{children}</>,
    img: ({ src, alt }) => {
      if (!src) {
        return (
          <span className="inline-block rounded border border-border bg-muted px-2 py-0.5 text-xs text-muted-foreground">
            [Imagem não autorizada bloqueada{alt ? `: ${alt}` : ''}]
          </span>
        )
      }
      return (
        // eslint-disable-next-line @next/next/no-img-element
        <img src={src} alt={alt ?? ''} className="my-2 max-w-full rounded border border-border" />
      )
    },
    code: ({ children, className, ...props }) => {
      const match = /language-([^\s]+)/.exec(className || '')
      const isBlock = Boolean(match) || String(children).includes('\n')
      if (!isBlock) {
        return <code className="bg-border rounded px-1 py-0.5 font-mono text-[0.9em]">{children}</code>
      }
      const language = resolvePrismLanguage(match?.[1])
      const code = String(children).replace(/\n$/, '')
      const codeBlock = <CodeBlock code={code} language={language} isDark={isDark} />
      const fenceClosedAttr = (props as Record<string, unknown>)['data-fence-closed']
      const fenceClosed = fenceClosedAttr !== 'false'
      return match?.[1]?.toLowerCase() === 'mermaid' && fenceClosed ? (
        <MermaidBlock source={String(children).trim()} isDark={isDark} codeBlock={codeBlock} />
      ) : (
        codeBlock
      )
    },
  }), [isDark, onReferenceClick])

  return (
    <div className="prose prose-sm prose-neutral dark:prose-invert max-w-none break-words prose-headings:font-semibold prose-a:text-primary prose-a:break-all prose-code:before:content-none prose-code:after:content-none prose-pre:p-0 prose-pre:bg-transparent prose-p:mb-4 prose-p:leading-7 prose-li:mb-2">
        <ReactMarkdown
          remarkPlugins={onReferenceClick
            ? [remarkGfm, remarkCjkFriendly, remarkMath, remarkMermaidFence, remarkCitations]
            : [remarkGfm, remarkCjkFriendly, remarkMath, remarkMermaidFence]}
          rehypePlugins={[[rehypeKatex, KATEX_OPTIONS]]}
          urlTransform={sanitizeMarkdownUrl}
          components={{ ...defaultComponents, ...components }}
        >
          {markdown}
        </ReactMarkdown>
      </div>
  )
})
