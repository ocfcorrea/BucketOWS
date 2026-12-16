import { describe, expect, it } from 'vitest'
import { sanitizeMermaidSvg } from './mermaid-block'

describe('sanitizeMermaidSvg (RG05-013)', () => {
  it('remove tags perigosas e event handlers em SVG gerado pelo Mermaid', () => {
    const dirty =
      '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><g onclick="steal()"><script>alert(2)</script><rect width="10" height="10" /><a href="javascript:alert(3)"><text>ok</text></a></g></svg>'
    const clean = sanitizeMermaidSvg(dirty)
    expect(clean.toLowerCase()).not.toContain('<script')
    expect(clean.toLowerCase()).not.toContain('onload=')
    expect(clean.toLowerCase()).not.toContain('onclick=')
    expect(clean.toLowerCase()).not.toContain('javascript:')
  })

  it('rejeita foreignObject potencialmente inseguro', () => {
    const dirty =
      '<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><div>html</div></foreignObject></svg>'
    const clean = sanitizeMermaidSvg(dirty)
    expect(clean.toLowerCase()).not.toContain('<foreignobject')
  })

  it('remove atributos com esquemas data: e vbscript:', () => {
    const dirty =
      '<svg xmlns="http://www.w3.org/2000/svg"><a href="data:text/html,<script>alert(1)</script>"><text>x</text></a><a href="vbscript:msgbox(1)"><text>y</text></a></svg>'
    const clean = sanitizeMermaidSvg(dirty)
    expect(clean.toLowerCase()).not.toContain('data:')
    expect(clean.toLowerCase()).not.toContain('vbscript:')
  })
})
