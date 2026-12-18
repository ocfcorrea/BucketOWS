import { createRequire } from 'node:module'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const require = createRequire(import.meta.url)
const playwrightPath = process.env.PLAYWRIGHT_MODULE || 'playwright'
const { chromium } = require(playwrightPath)

const BASE_URL = (process.env.BUCKETOWS_WEB_URL || 'http://127.0.0.1:23000').replace(/\/+$/, '')
const ADMIN_USER = process.env.E2E_ADMIN_USER || 'super.persistencia'
const ADMIN_PASS = process.env.E2E_ADMIN_PASS || 'frase-secreta-super-persistencia-2026'
const BOOTSTRAP_TOKEN = process.env.E2E_BOOTSTRAP_TOKEN || 'e2e-bootstrap-token-secure-2026'

function resolveChromiumExecutable() {
  if (process.env.PLAYWRIGHT_EXECUTABLE_PATH && fs.existsSync(process.env.PLAYWRIGHT_EXECUTABLE_PATH)) {
    return process.env.PLAYWRIGHT_EXECUTABLE_PATH
  }
  const defaultPath = chromium.executablePath()
  if (defaultPath && fs.existsSync(defaultPath)) {
    return defaultPath
  }
  const cacheRoot = path.join(os.homedir(), 'AppData', 'Local', 'ms-playwright')
  if (fs.existsSync(cacheRoot)) {
    const dirs = fs.readdirSync(cacheRoot).filter((d) => d.startsWith('chromium_headless_shell-')).sort().reverse()
    for (const d of dirs) {
      const candidate = path.join(cacheRoot, d, 'chrome-headless-shell-win64', 'chrome-headless-shell.exe')
      if (fs.existsSync(candidate)) return candidate
    }
  }
  return undefined
}

async function main() {
  const execPath = resolveChromiumExecutable()
  const browser = await chromium.launch({ headless: true, ...(execPath ? { executablePath: execPath } : {}) })
  const consoleErrors = []
  const pageErrors = []
  let cspTestActive = false

  const context = await browser.newContext({ acceptDownloads: true })
  const page = await context.newPage()
  if (process.env.PLAYWRIGHT_DEBUG_404 === '1') {
    page.on('response', (resp) => {
      if (resp.status() === 404) console.error('PW_404', resp.url())
    })
  }

  let expectHttpError = true
  page.on('console', (msg) => {
    if (msg.type() === 'error' && !cspTestActive) {
      const txt = msg.text()
      if (expectHttpError && (txt.includes('401 (Unauthorized)') || txt.includes('403 (Forbidden)'))) {
        return
      }
      consoleErrors.push(txt)
    }
  })
  page.on('pageerror', (err) => {
    pageErrors.push(String(err))
  })

  try {
    // 1. Verificar cabeçalhos de segurança, CSP com nonce e redirecionamento anônimo
    const libResp = await page.goto(`${BASE_URL}/library`, { waitUntil: 'domcontentloaded' })
    assert(libResp, 'Resposta da página /library não pode ser nula')
    const headers = libResp.headers()
    const csp = headers['content-security-policy'] || ''
    assert(csp.includes("script-src 'self' 'nonce-"), `CSP sem nonce em script-src: ${csp}`)
    assert(!csp.includes("'unsafe-inline'") || !csp.split('script-src')[1].split(';')[0].includes("'unsafe-inline'"), `CSP script-src não deve permitir unsafe-inline: ${csp}`)
    assert(!csp.includes("'unsafe-eval'"), `CSP não deve permitir unsafe-eval: ${csp}`)
    assert.equal(headers['x-frame-options'], 'DENY')
    assert.equal(headers['x-content-type-options'], 'nosniff')

    // Redirecionamento / tela de login para usuário não autenticado
    await page.waitForURL(/\/login/, { timeout: 15000 })
    await page.waitForSelector('input[placeholder="Nome de usuário"]', { timeout: 15000 })

    // 2. Validar bloqueio real do navegador para script inline sem nonce (CSP)
    const cspViolations = []
    cspTestActive = true
    await page.exposeFunction('__recordCspViolation', (directive) => {
      cspViolations.push(directive)
    })
    await page.evaluate(() => {
      document.addEventListener('securitypolicyviolation', (ev) => {
        window.__recordCspViolation(ev.violatedDirective || ev.effectiveDirective || 'csp')
      })
      const badScript = document.createElement('script')
      badScript.textContent = 'window.__cspBypassExecuted = true;'
      document.head.appendChild(badScript)
    })
    await page.waitForTimeout(300)
    const bypassExecuted = await page.evaluate(() => Boolean(window.__cspBypassExecuted))
    assert.equal(bypassExecuted, false, 'Script inline sem nonce executou — CSP falhou!')
    assert(cspViolations.length >= 1, 'Evento securitypolicyviolation não disparado para script sem nonce')
    cspTestActive = false

    // 3. Proxy público bloqueia /api/v1/internal/* (RG05-011/013)
    const internalProbeStatus = await page.evaluate(async () => {
      const res = await fetch('/api/v1/internal/backup/quiesce', { method: 'POST' })
      return res.status
    })
    assert.equal(internalProbeStatus, 403, `Esperado 403 em /api/v1/internal/*, obtido ${internalProbeStatus}`)

    // 4. Bootstrap (se necessário) ou Login real no formulário React
    const authStatusRes = await page.evaluate(async () => {
      const res = await fetch('/api/v1/auth/status')
      return res.json()
    })
    await page.fill('input[placeholder="Nome de usuário"]', ADMIN_USER)
    if (authStatusRes.bootstrap_required) {
      await page.fill('input[placeholder="Nome completo"]', 'Superadmin Playwright')
      if (authStatusRes.bootstrap_token_required) {
        await page.fill('input[placeholder="Token de Bootstrap (BOOTSTRAP_TOKEN)"]', BOOTSTRAP_TOKEN)
      }
    }
    await page.fill('input[type="password"][autocomplete]', ADMIN_PASS)
    await page.click('button[type="submit"]')

    await page.waitForURL((url) => !url.pathname.startsWith('/login'), { timeout: 20000 })
    expectHttpError = false

    // 5. Navegar para /library, criar biblioteca privada, enviar TXT válido e aguardar indexação real
    await page.goto(`${BASE_URL}/library`, { waitUntil: 'domcontentloaded' })
    await page.waitForSelector('input[placeholder="Nova biblioteca..."]', { timeout: 15000 })

    const tag = `PW-${Date.now()}`
    const libName = `BibBrowser ${tag}`
    await page.fill('input[placeholder="Nova biblioteca..."]', libName)
    await page.click('button[aria-label="Criar biblioteca"]')
    await page.getByRole('button', { name: new RegExp(libName) }).click()

    const tmpStem = `bucketows-pw-${Date.now()}`
    const tmpBaseName = `${tmpStem}.txt`
    const tmpTxtPath = path.join(os.tmpdir(), tmpBaseName)
    const docKeyword = `SafiraBrowser${Date.now()}`
    fs.writeFileSync(
      tmpTxtPath,
      `Relatorio operacional BucketOWS sobre ${docKeyword} aprovado pela seguranca local.\n`,
      'utf8'
    )
    try {
      const fileInput = page.locator('input[type="file"]')
      await fileInput.setInputFiles(tmpTxtPath)
      await page.waitForSelector('[data-testid="library-status"]', { timeout: 20000 })
      await page.waitForFunction(
        () => {
          const el = document.querySelector('[data-testid="library-status"]')
          const text = el ? el.innerText || '' : ''
          return text.includes('approved') || text.includes('rejeitado') || text.includes('quarentena') || text.includes('Falha')
        },
        null,
        { timeout: 25000 }
      )
      const statusText = await page.locator('[data-testid="library-status"]').innerText()
      assert(statusText.includes('approved'), `Esperado status approved na UI, obtido: ${statusText}`)
    } finally {
      // No Windows o navegador pode manter o arquivo temporário aberto por alguns ms após o upload.
      for (let attempt = 0; attempt < 10; attempt += 1) {
        try {
          if (fs.existsSync(tmpTxtPath)) fs.unlinkSync(tmpTxtPath)
          break
        } catch (err) {
          if (err && err.code !== 'EBUSY' && err.code !== 'EPERM') throw err
          await new Promise((resolve) => setTimeout(resolve, 150))
        }
      }
    }

    // Recarrega /library até o documento específico desta biblioteca aparecer como ready no worker
    let readyVisible = false
    for (let i = 0; i < 30; i += 1) {
      await page.waitForSelector('[data-libraries-loaded="true"]', { timeout: 15000 })
      await page.getByRole('button', { name: new RegExp(libName) }).click()
      const found = await page
        .waitForFunction(
          (stem) =>
            document.body.innerText.includes(stem) &&
            document.body.innerText.includes('Estado: ready'),
          tmpStem,
          { timeout: 1500 }
        )
        .then(() => true)
        .catch(() => false)
      if (found) {
        readyVisible = true
        break
      }
      await page.reload({ waitUntil: 'domcontentloaded' })
    }
    assert(readyVisible, 'Documento enviado pela UI não ficou ready no worker dentro de 30s')

    // 6. Testar Download seguro via UI (Content-Type octet-stream + nosniff)
    const [download] = await Promise.all([
      page.waitForEvent('download', { timeout: 15000 }),
      page.getByRole('button', { name: 'Download' }).first().click(),
    ])
    const dlFile = await download.path()
    assert(dlFile && fs.readFileSync(dlFile, 'utf8').includes(docKeyword), 'Conteúdo do download difere do original')

    // 7. Testar Pesquisa Semântica/Híbrida na UI
    await page.fill('input[placeholder="Pesquisar na biblioteca selecionada..."]', docKeyword)
    await page.getByRole('button', { name: 'Pesquisar' }).click()
    await page.waitForFunction(
      (kw) => document.body.innerText.includes(kw) && document.body.innerText.includes('Ref: ['),
      docKeyword,
      { timeout: 15000 }
    )

    // 8. Testar Chat IA com Streaming SSE (/api/v1/chats/execute/stream) pela UI criando sessão explícita para a nova biblioteca
    const newSessionBtn = page.getByRole('button', { name: 'Nova conversa' })
    await newSessionBtn.waitFor({ state: 'visible', timeout: 10000 })
    await Promise.all([
      page.waitForResponse(
        (resp) => resp.url().includes('/api/v1/chats') && resp.request().method() === 'POST' && resp.status() === 201,
        { timeout: 15000 }
      ),
      newSessionBtn.click(),
    ])
    // Em compose.e2e.yml (sem Ollama ativo), pergunta sem sobreposição lexical exercita o fluxo SSE completo
    // (metadata -> token -> done -> persistência SurrealDB) exclusivamente na sessão recém-criada
    const noEvQuestion = `termoinexistentepw${Date.now()}`
    await page.fill('input[placeholder="Pergunte sobre os documentos autorizados..."]', noEvQuestion)
    await page.getByRole('button', { name: 'Enviar' }).click()
    await page.waitForFunction(
      (q) =>
        document.body.innerText.includes(q) &&
        document.body.innerText.includes('Você') &&
        document.body.innerText.includes('BucketOWS IA') &&
        document.body.innerText.includes('evidências suficientes'),
      noEvQuestion,
      { timeout: 25000 }
    )

    // 9. Verificar rotas administrativas /admin/security e /transcripts sem erros de renderização
    await page.goto(`${BASE_URL}/admin/security`, { waitUntil: 'domcontentloaded' })
    await page.waitForFunction(
      () => document.body.innerText.includes('Central de Segurança e Governança'),
      { timeout: 15000 }
    )
    await page.goto(`${BASE_URL}/transcripts`, { waitUntil: 'domcontentloaded' })
    await page.waitForSelector('body', { timeout: 10000 })

    // 10. Criar usuário leitor isolado, encerrar sessão via API/browser e validar isolamento em novo contexto
    const readerUser = `pw.leitor.${Date.now()}`
    const readerPass = 'frase-leitor-playwright-segura-2026'
    const createStatus = await page.evaluate(
      async ({ username, password }) => {
        const csrfMatch = document.cookie.match(/(?:^|;\s*)bucketows_csrf=([^;]+)/)
        const csrf = csrfMatch ? decodeURIComponent(csrfMatch[1]) : ''
        const res = await fetch('/api/v1/admin/users', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': csrf,
          },
          body: JSON.stringify({
            username,
            full_name: 'Leitor Playwright',
            password,
            role_ids: ['role:reader'],
          }),
        })
        return res.status
      },
      { username: readerUser, password: readerPass }
    )
    assert(createStatus === 200 || createStatus === 201, `Falha ao criar leitor de teste: ${createStatus}`)

    const readerContext = await browser.newContext()
    const readerPage = await readerContext.newPage()
    readerPage.on('pageerror', (err) => pageErrors.push(`reader:${String(err)}`))
    try {
      await readerPage.goto(`${BASE_URL}/login`, { waitUntil: 'domcontentloaded' })
      await readerPage.fill('input[placeholder="Nome de usuário"]', readerUser)
      await readerPage.fill('input[type="password"][autocomplete]', readerPass)
      await readerPage.click('button[type="submit"]')
      await readerPage.waitForURL((url) => !url.pathname.startsWith('/login'), { timeout: 15000 })

      const readerLibrariesResp = readerPage.waitForResponse(
        (resp) => resp.url().includes('/api/v1/libraries') && resp.request().method() === 'GET' && resp.status() === 200,
        { timeout: 15000 }
      )
      await readerPage.goto(`${BASE_URL}/library`, { waitUntil: 'domcontentloaded' })
      await readerLibrariesResp
      await readerPage.waitForSelector('[data-libraries-loaded="true"]', { timeout: 15000 })
      const readerLibBody = await readerPage.locator('body').innerText()
      assert(!readerLibBody.includes(libName), 'Vazamento: leitor viu biblioteca privada de outro usuário!')

      await readerPage.goto(`${BASE_URL}/admin/security`, { waitUntil: 'domcontentloaded' })
      await readerPage.waitForFunction(
        () => document.body.innerText.includes('Acesso restrito'),
        { timeout: 10000 }
      )
    } finally {
      await readerContext.close()
    }

    assert.deepEqual(consoleErrors, [], `Erros inesperados no console do navegador: ${consoleErrors.join(' | ')}`)
    assert.deepEqual(pageErrors, [], `Exceções não tratadas no navegador: ${pageErrors.join(' | ')}`)
    console.log('PLAYWRIGHT_RG05_E2E_OK')
  } finally {
    await browser.close()
  }
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
