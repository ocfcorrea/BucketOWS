import { afterEach, beforeEach, describe, it, expect, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { renderToString } from 'react-dom/server'

import { useThemeStore } from '@/lib/stores/theme-store'
import { MAX_SYNTAX_HIGHLIGHT_CHARS, resolvePrismLanguage } from '@/lib/utils/prism-languages'

import { MarkdownRenderer } from './markdown-renderer'
import { SETTLE_DELAY_MS } from './mermaid-block'

// useTranslation is mocked globally in setup.ts (t returns the key string).
// jsdom cannot lay out SVG, so Mermaid itself is mocked.
const mermaidMock = vi.hoisted(() => ({
  initialize: vi.fn(),
  parse: vi.fn(),
  render: vi.fn(),
}))
vi.mock('mermaid', () => ({ default: mermaidMock }))

const DIAGRAM = '```mermaid\ngraph TD\n  A --> B\n```'

// Render as a non-English UI: the compact citation label must follow the
// locale instead of hard-coding the marker word.
vi.mock('@/lib/hooks/use-translation', () => ({
  useTranslation: () => ({
    t: (key: string) =>
      (
        {
          'common.source': 'Quelle',
          'common.note': 'Notiz',
          'common.insight': 'Erkenntnis',
        } as Record<string, string>
      )[key] ?? key,
    language: 'de-DE',
    setLanguage: vi.fn(),
  }),
}))

describe('MarkdownRenderer', () => {
  it('renders basic markdown', () => {
    const { container } = render(<MarkdownRenderer>{'# Title\n\nSome **bold** text'}</MarkdownRenderer>)
    expect(container.querySelector('h1')?.textContent).toBe('Title')
    expect(container.querySelector('strong')?.textContent).toBe('bold')
  })

  it('highlights fenced code blocks for registered languages', () => {
    const { container } = render(
      <MarkdownRenderer>{'```python\ndef hello():\n    return 42\n```'}</MarkdownRenderer>
    )
    // PrismLight emits token spans when the grammar is registered; a plain
    // fallback would leave the code block without any token markup.
    expect(container.querySelectorAll('span[class*="token"]').length).toBeGreaterThan(0)
  })

  it('falls back to plain text for unknown languages without crashing', () => {
    const { container } = render(
      <MarkdownRenderer>{'```notalanguage\nsome content\n```'}</MarkdownRenderer>
    )
    expect(container.textContent).toContain('some content')
  })

  it.each([
    ['Korean', '**요일(일)**입니다', '요일(일)'],
    ['Chinese', '**注意：**请先备份数据。', '注意：'],
    ['Japanese', '**この文は強調されます。**次の文。', 'この文は強調されます。'],
  ])('bolds %s text when ** sits between punctuation and a CJK letter', (_, source, bold) => {
    const { container } = render(<MarkdownRenderer>{source}</MarkdownRenderer>)
    expect(container.querySelector('strong')?.textContent).toBe(bold)
  })

  it('renders inline code without a highlighter block', () => {
    const { container } = render(<MarkdownRenderer>{'Use `npm ci` here'}</MarkdownRenderer>)
    expect(container.querySelector('code')?.textContent).toBe('npm ci')
    expect(container.querySelectorAll('span[class*="token"]').length).toBe(0)
  })

  it('does not render the Markdown again when only the parent re-renders', () => {
    let paragraphRenders = 0
    const components = {
      p: ({ children }: { children?: React.ReactNode }) => {
        paragraphRenders++
        return <p>{children}</p>
      },
    }
    const Parent = ({ tick }: { tick: number }) => (
      <div data-tick={tick}>
        <MarkdownRenderer components={components}>{'Some text'}</MarkdownRenderer>
      </div>
    )

    const { rerender } = render(<Parent tick={0} />)
    rerender(<Parent tick={1} />)
    expect(paragraphRenders).toBe(1)

    rerender(<Parent tick={2} />)
    expect(paragraphRenders).toBe(1)
  })
})

describe('MarkdownRenderer mermaid blocks', () => {
  afterEach(() => {
    vi.useRealTimers()
  })

  beforeEach(() => {
    vi.clearAllMocks()
    mermaidMock.parse.mockResolvedValue(true)
    mermaidMock.render.mockResolvedValue({ svg: '<svg data-testid="fake-svg"></svg>' })
  })

  it('shows the code first, then the diagram once it renders', async () => {
    render(<MarkdownRenderer>{DIAGRAM}</MarkdownRenderer>)
    expect(screen.getByText(/A --> B/)).toBeInTheDocument()
    expect(screen.queryByTestId('mermaid-diagram')).not.toBeInTheDocument()

    expect(await screen.findByTestId('mermaid-diagram')).toBeInTheDocument()
    expect(screen.getByTestId('fake-svg')).toBeInTheDocument()
  })

  it('initialises Mermaid in strict security mode', async () => {
    render(<MarkdownRenderer>{DIAGRAM}</MarkdownRenderer>)
    await screen.findByTestId('mermaid-diagram')
    expect(mermaidMock.initialize).toHaveBeenCalledWith(
      expect.objectContaining({ securityLevel: 'strict', htmlLabels: false, startOnLoad: false })
    )
  })

  it('renders the SVG at its natural width so wide diagrams scroll', async () => {
    mermaidMock.render.mockResolvedValue({
      svg: '<svg width="100%" style="max-width: 4392px;" viewBox="4 4 4392 76.5"></svg>',
    })
    render(<MarkdownRenderer>{DIAGRAM}</MarkdownRenderer>)

    const svg = (await screen.findByTestId('mermaid-diagram')).querySelector('svg')
    expect(svg).toHaveAttribute('width', '4392')
    expect(svg?.getAttribute('style') ?? '').not.toContain('max-width')
  })

  it('toggles between the diagram and the raw code', async () => {
    render(<MarkdownRenderer>{DIAGRAM}</MarkdownRenderer>)
    await screen.findByTestId('mermaid-diagram')

    fireEvent.click(screen.getByRole('button', { name: 'common.showCode' }))
    expect(screen.queryByTestId('mermaid-diagram')).not.toBeInTheDocument()
    expect(screen.getByText(/A --> B/)).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'common.showDiagram' }))
    expect(screen.getByTestId('mermaid-diagram')).toBeInTheDocument()
  })

  it('keeps the code block when the syntax is invalid', async () => {
    mermaidMock.parse.mockResolvedValue(false)
    render(<MarkdownRenderer>{'```mermaid\nnot a diagram\n```'}</MarkdownRenderer>)

    await waitFor(() => expect(mermaidMock.parse).toHaveBeenCalled())
    expect(mermaidMock.render).not.toHaveBeenCalled()
    expect(screen.getByText(/not a diagram/)).toBeInTheDocument()
    expect(screen.queryByTestId('mermaid-diagram')).not.toBeInTheDocument()
  })

  it('keeps the code block when rendering throws', async () => {
    mermaidMock.render.mockRejectedValue(new Error('boom'))
    render(<MarkdownRenderer>{DIAGRAM}</MarkdownRenderer>)

    await waitFor(() => expect(mermaidMock.render).toHaveBeenCalled())
    expect(screen.getByText(/A --> B/)).toBeInTheDocument()
    expect(screen.queryByTestId('mermaid-diagram')).not.toBeInTheDocument()
  })

  it('does not load Mermaid for other languages', async () => {
    vi.useFakeTimers()
    render(<MarkdownRenderer>{'```python\nprint(1)\n```'}</MarkdownRenderer>)
    await act(() => vi.advanceTimersByTimeAsync(SETTLE_DELAY_MS + 1))
    expect(mermaidMock.parse).not.toHaveBeenCalled()
  })

  it('passes the security keys that guard against %%{init}%% overrides', async () => {
    render(<MarkdownRenderer>{DIAGRAM}</MarkdownRenderer>)
    await screen.findByTestId('mermaid-diagram')

    const config = mermaidMock.initialize.mock.calls[0][0]
    expect(config.secure).toEqual(expect.arrayContaining(['securityLevel', 'htmlLabels', 'themeCSS', 'theme']))
  })

  it('keeps an unfinished block as code until its closing fence arrives', async () => {
    vi.useFakeTimers()
    const { rerender } = render(<MarkdownRenderer>{'```mermaid\ngraph TD\n  A --> B'}</MarkdownRenderer>)
    await act(() => vi.advanceTimersByTimeAsync(SETTLE_DELAY_MS + 1))
    expect(mermaidMock.parse).not.toHaveBeenCalled()
    expect(screen.queryByTestId('mermaid-diagram')).not.toBeInTheDocument()

    vi.useRealTimers()
    rerender(<MarkdownRenderer>{DIAGRAM}</MarkdownRenderer>)
    expect(await screen.findByTestId('mermaid-diagram')).toBeInTheDocument()
  })

  it('parses once when the source changes rapidly', async () => {
    const { rerender } = render(<MarkdownRenderer>{DIAGRAM}</MarkdownRenderer>)
    rerender(<MarkdownRenderer>{DIAGRAM.replace('B', 'C')}</MarkdownRenderer>)
    rerender(<MarkdownRenderer>{DIAGRAM.replace('B', 'D')}</MarkdownRenderer>)

    await screen.findByTestId('mermaid-diagram')
    expect(mermaidMock.parse).toHaveBeenCalledTimes(1)
    expect(mermaidMock.parse).toHaveBeenCalledWith('graph TD\n  A --> D', expect.anything())
  })

  // StreamingResponse passes `components` inline, so React.memo never skips these
  // re-renders: every parent render hands MarkdownRenderer a new object.
  const InlineComponentsParent = ({ tick, text }: { tick: number; text: string }) => (
    <div data-tick={tick}>
      <MarkdownRenderer components={{ a: ({ children }) => <span>{children}</span> }}>{text}</MarkdownRenderer>
    </div>
  )

  it('keeps the diagram when the parent re-renders with the same text', async () => {
    const { rerender } = render(<InlineComponentsParent tick={0} text={DIAGRAM} />)
    await screen.findByTestId('mermaid-diagram')
    expect(mermaidMock.render).toHaveBeenCalledTimes(1)

    rerender(<InlineComponentsParent tick={1} text={DIAGRAM} />)
    rerender(<InlineComponentsParent tick={2} text={DIAGRAM} />)

    // No flash back to the code block, and no second Mermaid render.
    expect(screen.getByTestId('mermaid-diagram')).toBeInTheDocument()
    await act(() => new Promise((resolve) => setTimeout(resolve, SETTLE_DELAY_MS + 50)))
    expect(mermaidMock.render).toHaveBeenCalledTimes(1)
    expect(mermaidMock.parse).toHaveBeenCalledTimes(1)
  })

  it('keeps Show code selected when the parent re-renders', async () => {
    const { rerender } = render(<InlineComponentsParent tick={0} text={DIAGRAM} />)
    await screen.findByTestId('mermaid-diagram')
    fireEvent.click(screen.getByRole('button', { name: 'common.showCode' }))
    expect(screen.queryByTestId('mermaid-diagram')).not.toBeInTheDocument()

    rerender(<InlineComponentsParent tick={1} text={DIAGRAM} />)

    expect(screen.queryByTestId('mermaid-diagram')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'common.showDiagram' })).toBeInTheDocument()
  })

  it('keeps the diagram when more text streams in after a closed block', async () => {
    const { rerender } = render(<InlineComponentsParent tick={0} text={DIAGRAM} />)
    await screen.findByTestId('mermaid-diagram')

    rerender(<InlineComponentsParent tick={1} text={`${DIAGRAM}\n\nThat is the`} />)
    rerender(<InlineComponentsParent tick={2} text={`${DIAGRAM}\n\nThat is the flow.`} />)

    expect(screen.getByTestId('mermaid-diagram')).toBeInTheDocument()
    expect(screen.getByText(/That is the flow\./)).toBeInTheDocument()
    expect(mermaidMock.render).toHaveBeenCalledTimes(1)
  })

  it('re-renders with the matching theme when the app theme changes', async () => {
    act(() => useThemeStore.getState().setTheme('light'))
    render(<MarkdownRenderer>{DIAGRAM}</MarkdownRenderer>)
    await screen.findByTestId('mermaid-diagram')
    expect(mermaidMock.initialize).toHaveBeenLastCalledWith(expect.objectContaining({ theme: 'default' }))

    act(() => useThemeStore.getState().setTheme('dark'))
    await waitFor(() =>
      expect(mermaidMock.initialize).toHaveBeenLastCalledWith(expect.objectContaining({ theme: 'dark' }))
    )
  })
})

describe('MarkdownRenderer citations', () => {
  it('renders [source:id] / [note:id] as clickable citations and reports the target', () => {
    const onReferenceClick = vi.fn()
    const { container } = render(
      <MarkdownRenderer onReferenceClick={onReferenceClick}>
        {'Taken from [source:abc123] and [note:xyz].'}
      </MarkdownRenderer>
    )

    const buttons = [...container.querySelectorAll('button')]
    expect(buttons.map((button) => button.textContent)).toEqual(['[Quelle]', '[Notiz]'])

    fireEvent.click(buttons[1])
    expect(onReferenceClick).toHaveBeenCalledWith('note', 'xyz')
  })

  it('renders tokens like source:Wikipedia verbatim in the source full text (no handler)', () => {
    const { container } = render(
      <MarkdownRenderer>
        {'Read more at source:Wikipedia and note:important.'}
      </MarkdownRenderer>
    )

    expect(container.querySelector('a')).toBeNull()
    expect(container.querySelector('button:not([data-testid="copy-code-btn"])')).toBeNull()
    expect(container.textContent).toContain('source:Wikipedia')
    expect(container.textContent).toContain('note:important')
  })

  it('keeps a bracketed citation literal (no dead #ref anchor) without a handler', () => {
    const { container } = render(<MarkdownRenderer>{'Taken from [source:abc123].'}</MarkdownRenderer>)

    expect(container.querySelector('a')).toBeNull()
    // Verbatim rendering: the full text is the user's own document, not model
    // output, so nothing in it is consumed or rewritten.
    expect(container.textContent).toContain('[source:abc123]')
  })

  it('leaves citation markers inside code spans and code blocks untouched', () => {
    const { container } = render(
      <MarkdownRenderer onReferenceClick={vi.fn()}>
        {'`[source:abc123]`\n\n```\n[source:abc123]\n```'}
      </MarkdownRenderer>
    )

    expect(container.querySelector('button:not([data-testid="copy-code-btn"])')).toBeNull()
    expect(container.textContent?.match(/\[source:abc123\]/g)).toHaveLength(2)
  })

  it('keeps a caller-supplied link component (the chat numbers its own citations)', () => {
    const customLink = ({ children }: { children?: React.ReactNode }) => (
      <a data-testid="custom-link">{children}</a>
    )
    const { container } = render(
      <MarkdownRenderer onReferenceClick={vi.fn()} components={{ a: customLink }}>{'[source:abc123]'}</MarkdownRenderer>
    )

    expect(container.querySelector('[data-testid="custom-link"]')?.textContent).toBe('[source]')
  })

  it('renders the localized label through the real link component', () => {
    const { container } = render(
      <MarkdownRenderer onReferenceClick={vi.fn()}>
        {'Taken from [source:abc123], [note:xyz] and [source_insight:q1].'}
      </MarkdownRenderer>
    )

    expect([...container.querySelectorAll('button')].map((button) => button.textContent)).toEqual([
      '[Quelle]',
      '[Notiz]',
      '[Erkenntnis]',
    ])
    // The marker that carries the type is consumed, not leaked into the DOM.
    expect(container.querySelector('[data-citation]')).toBeNull()
  })

  it('keeps the numbered label the chat builds (only plugin citations are localized)', () => {
    const { container } = render(
      <MarkdownRenderer onReferenceClick={vi.fn()}>{'[1](#ref-source-abc123)'}</MarkdownRenderer>
    )

    expect(container.querySelector('button')?.textContent).toBe('1')
  })

  it('still renders ordinary links as links', () => {
    const { container } = render(
      <MarkdownRenderer onReferenceClick={vi.fn()}>{'[docs](https://example.com)'}</MarkdownRenderer>
    )

    const link = container.querySelector('a')
    expect(link?.getAttribute('href')).toBe('https://example.com')
    // Default anchor behaviour is preserved: no forced new tab on surfaces
    // that never had one.
    expect(link?.getAttribute('target')).toBeNull()
    expect(link?.getAttribute('rel')).toBeNull()
  })
})

describe('MarkdownRenderer STAB-25 (linguagens, SSR, segurança e limites)', () => {
  const LANGUAGE_SAMPLES: Array<[string, string]> = [
    ['bash', 'echo "ok" && ls -la'],
    ['sh', 'export PORT=3010'],
    ['shell', 'echo $HOME'],
    ['c', 'int main(void) { return 0; }'],
    ['cpp', 'std::vector<int> v{1, 2};'],
    ['c++', 'auto x = 42;'],
    ['csharp', 'public class Foo { public int X => 1; }'],
    ['c#', 'var items = new[] { 1, 2 };'],
    ['css', '.card { color: #2563eb; }'],
    ['diff', '--- a/file\n+++ b/file\n+added'],
    ['docker', 'FROM node:22-slim\nRUN npm ci'],
    ['dockerfile', 'USER 10001:10001'],
    ['go', 'func main() { println("ok") }'],
    ['java', 'public static void main(String[] args) {}'],
    ['javascript', 'const fn = (a) => a + 1;'],
    ['js', 'const total = 10;'],
    ['json', '{"status": "ok", "count": 1}'],
    ['jsx', 'const el = <div className="a">ok</div>'],
    ['kotlin', 'fun main() { val x = 1 }'],
    ['markdown', '# Titulo\n**negrito**'],
    ['html', '<div class="box">BucketOWS</div>'],
    ['xml', '<doc><item>ok</item></doc>'],
    ['php', '<?php echo "BucketOWS"; ?>'],
    ['python', 'def soma(a, b):\n    return a + b'],
    ['py', 'x = [i for i in range(3)]'],
    ['r', 'df <- data.frame(x = 1:3)'],
    ['ruby', 'def hello; puts "ok"; end'],
    ['rust', 'fn main() { let x: i32 = 1; }'],
    ['sql', 'SELECT id, name FROM library WHERE active = true;'],
    ['swift', 'let greeting = "Olá"'],
    ['tsx', 'export const App = (): JSX.Element => <main />'],
    ['typescript', 'interface User { id: string }'],
    ['ts', 'type Role = "admin" | "reader"'],
    ['yaml', 'services:\n  api:\n    port: 5055'],
    ['yml', 'enabled: true'],
  ]

  it.each(LANGUAGE_SAMPLES)(
    'destaca sintaxe para linguagem/alias suportado: %s',
    (lang, sample) => {
      const resolved = resolvePrismLanguage(lang)
      expect(resolved).not.toBe('text')
      const { container } = render(
        <MarkdownRenderer>{`\`\`\`${lang}\n${sample}\n\`\`\``}</MarkdownRenderer>
      )
      expect(container.querySelector('pre code')).not.toBeNull()
      expect(container.querySelectorAll('span[class*="token"]').length).toBeGreaterThan(0)
    }
  )

  it('renderiza em SSR sem erros, preserva indentação, overflow horizontal, temas e botão Copiar', async () => {
    const sample = '```python\ndef fn():\n    return "olá áéíóú"\n```'
    const htmlSsr = renderToString(<MarkdownRenderer>{sample}</MarkdownRenderer>)
    expect(htmlSsr).toContain('whitespace-pre')
    expect(htmlSsr).toContain('return')

    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.assign(navigator, { clipboard: { writeText } })

    act(() => useThemeStore.getState().setTheme('dark'))
    const { container } = render(<MarkdownRenderer>{sample}</MarkdownRenderer>)
    const pre = container.querySelector('pre')
    expect(pre?.className).toContain('whitespace-pre')
    expect(pre?.className).toContain('overflow-x-auto')
    expect(pre?.textContent).toContain('    return')

    const copyBtn = screen.getByRole('button', { name: 'Copiar código' })
    fireEvent.click(copyBtn)
    await waitFor(() => expect(writeText).toHaveBeenCalledWith('def fn():\n    return "olá áéíóú"'))
    expect(screen.getByRole('button', { name: 'Código copiado' })).toBeInTheDocument()

    act(() => useThemeStore.getState().setTheme('light'))
    expect(container.querySelector('pre')).not.toBeNull()
  })

  it('renderiza blocos sem linguagem, listas, tabelas, citações, KaTeX, streaming incompleto e blocos gigantes sem travamento', () => {
    const huge = 'x\n'.repeat(Math.ceil((MAX_SYNTAX_HIGHLIGHT_CHARS + 500) / 2))
    const md = [
      '| Col | Val |',
      '| --- | --- |',
      '| A | 1 |',
      '',
      '- item 1',
      '> citação',
      '',
      'Fórmula: $E = mc^2$',
      '',
      '```',
      'texto sem linguagem',
      '```',
      '',
      '```python',
      'def streaming_incompleto():',
      '    return 1',
    ].join('\n')

    const { container } = render(<MarkdownRenderer>{md}</MarkdownRenderer>)
    expect(container.querySelector('table')).not.toBeNull()
    expect(container.querySelector('blockquote')).not.toBeNull()
    expect(container.querySelector('.katex')).not.toBeNull()
    expect(container.textContent).toContain('texto sem linguagem')
    expect(container.textContent).toContain('streaming_incompleto')

    const start = performance.now()
    const { container: hugeContainer } = render(
      <MarkdownRenderer>{`\`\`\`python\n${huge}\n\`\`\``}</MarkdownRenderer>
    )
    const elapsedMs = performance.now() - start
    expect(elapsedMs).toBeLessThan(2000)
    // Acima de MAX_SYNTAX_HIGHLIGHT_CHARS evita tokenização síncrona Prism
    expect(hugeContainer.querySelectorAll('span[class*="token"]').length).toBe(0)
    expect(hugeContainer.querySelector('pre code')).not.toBeNull()
  })

  it('bloqueia scripts, URLs perigosas e imagens externas não autorizadas em Markdown', () => {
    const dirty = [
      '<script>window.__xss = 1</script>',
      '<iframe src="https://evil.invalid"></iframe>',
      '<img src="x" onerror="window.__xss = 2">',
      '[x](javascript:alert(1))',
      '[v](vbscript:msgbox(1))',
      '[d](data:text/html,<script>alert(1)</script>)',
      '![ext](https://evil.invalid/pixel.png)',
      '![svg](data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=)',
      '![local](/branding/logo.svg)',
    ].join('\n\n')

    const { container } = render(<MarkdownRenderer>{dirty}</MarkdownRenderer>)
    expect(container.querySelector('script')).toBeNull()
    expect(container.querySelector('iframe')).toBeNull()
    const anchors = Array.from(container.querySelectorAll('a'))
    for (const a of anchors) {
      const href = (a.getAttribute('href') || '').toLowerCase()
      expect(href).not.toContain('javascript:')
      expect(href).not.toContain('vbscript:')
      expect(href).not.toContain('data:')
    }
    const imgs = Array.from(container.querySelectorAll('img'))
    expect(imgs).toHaveLength(1)
    expect(imgs[0].getAttribute('src')).toBe('/branding/logo.svg')
    expect(container.textContent).toContain('[Imagem não autorizada bloqueada: ext]')
  })
})
