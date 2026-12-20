/* eslint-disable @typescript-eslint/no-explicit-any */
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'

vi.mock('@/lib/api/client', () => {
  const get = vi.fn()
  const post = vi.fn()
  const put = vi.fn()
  const patch = vi.fn()
  const del = vi.fn()
  return { default: { get, post, put, patch, delete: del } }
})

const authState = vi.hoisted(() => ({
  permissions: [
    'system.security.read',
    'system.health.read',
    'users.read',
    'roles.read',
    'roles.create',
    'audit.read',
    'backup.read',
    'ai.providers.read',
    'system.settings.read',
    'system.maintenance.execute',
  ],
}))

vi.mock('@/lib/hooks/use-auth', () => ({
  useAuth: () => ({
    user: { id: 'user:1', username: 'sup', full_name: 'Super Admin', email: 'sup@example.com', mfa_enabled: false },
    permissions: authState.permissions,
    logout: vi.fn(),
    isLoading: false,
  }),
}))

import apiClient from '@/lib/api/client'
import AdminOverviewPage from './page'
import AdminUsersPage from './users/page'
import AdminGroupsPage from './groups/page'
import AdminRolesPage from './roles/page'
import AdminAuditPage, { isNewerChainVerification } from './audit/page'
import AdminEgressPage from './egress/page'
import AdminCredentialsPage from './credentials/page'
import AdminJobsPage from './jobs/page'
import AdminHealthPage from './health/page'
import AdminBackupPage from './backup/page'
import AdminSecurityCenterPage from './security/page'
import AccountPage from '../account/page'
import DashboardPage from '../dashboard/page'
import TranscriptsPage from '../transcripts/page'
import SettingsPage from '../settings/page'

function mockGets(byUrl: Record<string, any>) {
  ;(apiClient.get as any).mockImplementation((url: string) => {
    if (url in byUrl) return Promise.resolve({ data: byUrl[url] })
    return Promise.resolve({ data: [] })
  })
}

const DEFAULT_AUTH_PERMISSIONS = [
  'system.security.read',
  'system.health.read',
  'users.read',
  'roles.read',
  'roles.create',
  'audit.read',
  'backup.read',
  'ai.providers.read',
  'system.settings.read',
  'system.maintenance.execute',
]

describe('páginas do console administrativo e conta (render real com API v1 mockada)', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    authState.permissions = [...DEFAULT_AUTH_PERMISSIONS]
  })

  it('renderiza /dashboard com dados da API e ações rápidas', async () => {
    mockGets({
      '/v1/libraries': [{ id: 'library:1', name: 'Geral', kind: 'private', classification: 'internal' }],
      '/v1/documents': [
        { id: 'document:1', title: 'Doc 1', format: 'txt', status: 'ready', quarantine_status: 'approved' },
      ],
      '/v1/chats': [{ id: 'chat:1', title: 'Conversa' }],
    })
    render(<DashboardPage />)
    expect(screen.getByTestId('dashboard-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('Doc 1')).toBeDefined())
  })

  it('renderiza /account com perfil, sessões e troca de senha', async () => {
    mockGets({
      '/v1/auth/sessions': [
        {
          id: 'session:1',
          created_at: '2026-01-01T00:00:00Z',
          last_activity_at: '2026-01-01T00:00:00Z',
          expires_at: '2026-01-02T00:00:00Z',
          current: true,
        },
      ],
    })
    render(<AccountPage />)
    expect(screen.getByTestId('account-page')).toBeDefined()
    expect(screen.getAllByText('Alterar senha').length).toBeGreaterThan(0)
    await waitFor(() => expect(screen.getByText('sessão atual')).toBeDefined())
  })

  it('renderiza /admin com visão geral e cartões por permissão', async () => {
    mockGets({
      '/v1/admin/security-center': {
        auth_mode: 'local',
        public_registration: false,
        active_users_count: 2,
        active_sessions_count: 1,
        quarantined_documents: 0,
        external_ai_enabled: false,
        emergency_kill_switch: false,
        uploads_blocked: false,
        maintenance_mode: false,
        audit_chain_valid: true,
        disk: { used_percent: 12, level: 'ok' },
      },
      '/v1/admin/system/health': {
        status: 'healthy',
        libraries_count: 1,
        documents_count: 2,
        jobs_pending: 0,
        disk_used_percent: 12,
        disk_level: 'ok',
      },
    })
    render(<AdminOverviewPage />)
    expect(screen.getByTestId('admin-overview-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('Íntegra')).toBeDefined())
  })

  it('renderiza /admin/users e lista usuários', async () => {
    mockGets({
      '/v1/admin/users': [
        { id: 'user:1', username: 'sup', full_name: 'Super Admin', status: 'active', mfa_enabled: true },
      ],
      '/v1/admin/roles': [{ id: 'role:admin', name: 'Administrador' }],
    })
    render(<AdminUsersPage />)
    expect(screen.getByTestId('admin-users-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('Super Admin')).toBeDefined())
  })

  it('renderiza /admin/groups com grupos persistidos', async () => {
    mockGets({
      '/v1/admin/users': [],
      '/v1/admin/groups': [{ id: 'group:1', name: 'Leitores', description: 'Leitura', member_user_ids: [] }],
    })
    render(<AdminGroupsPage />)
    expect(screen.getByTestId('admin-groups-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('Leitores')).toBeDefined())
  })

  it('renderiza /admin/roles com papéis e permissões', async () => {
    mockGets({
      '/v1/admin/roles': [
        { id: 'role:admin', name: 'Administrador', is_system_role: true, is_protected: true, permissions: ['users.read'] },
      ],
      '/v1/admin/users': [],
    })
    render(<AdminRolesPage />)
    expect(screen.getByTestId('admin-roles-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('Administrador')).toBeDefined())
  })

  it('renderiza /admin/audit com cadeia válida e eventos', async () => {
    mockGets({
      '/v1/admin/audit': {
        chain_verification: {
          valid: true,
          checked_at: '2026-01-01T00:00:00Z',
          events_checked: 1,
          events_total: 1,
        },
        total: 1,
        limit: 50,
        offset: 0,
        events: [
          {
            id: 'audit:1',
            seq: 1,
            timestamp_utc: '2026-01-01T00:00:00Z',
            action: 'documents.upload',
            resource_type: 'document',
            outcome: 'success',
          },
        ],
      },
    })
    render(<AdminAuditPage />)
    expect(screen.getByTestId('admin-audit-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('Cadeia íntegra')).toBeDefined())
    expect(screen.getByText('documents.upload')).toBeDefined()
  })

  it('renderiza /admin/egress com política bloqueada por padrão', async () => {
    mockGets({
      '/v1/admin/egress': {
        allow_external_ai: false,
        emergency_kill_switch: false,
        require_explicit_approval: true,
        dlp_mode: 'block',
        authorized_providers: [],
        authorized_models: [],
        authorized_user_ids: [],
        authorized_library_ids: [],
        allowed_classifications: [],
      },
    })
    render(<AdminEgressPage />)
    expect(screen.getByTestId('admin-egress-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('IA externa bloqueada')).toBeDefined())
  })

  it('renderiza /admin/credentials sem expor segredo', async () => {
    mockGets({
      '/v1/admin/providers/credentials': [
        { id: 'cred:1', name: 'Ollama Local', provider: 'ollama', is_local: true, has_api_key: false, enabled: true, models: ['llama3'] },
      ],
    })
    render(<AdminCredentialsPage />)
    expect(screen.getByTestId('admin-credentials-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('Ollama Local')).toBeDefined())
  })

  it('mantém papéis e catálogo quando a consulta de atribuições falha (erro isolado na seção)', async () => {
    ;(apiClient.get as any).mockImplementation((url: string) => {
      if (url === '/v1/admin/roles') {
        return Promise.resolve({
          data: [
            { id: 'role:r1', name: 'Papel Visivel', description: 'teste', is_system_role: false, is_protected: false, permissions: [], version: 1 },
          ],
        })
      }
      if (url === '/v1/admin/permissions/catalog') {
        const permission = {
          permission: 'libraries.read',
          category: 'libraries',
          category_label: 'Bibliotecas',
          description: 'Ler bibliotecas',
        }
        return Promise.resolve({
          data: {
            permissions: [permission],
            categories: [{ key: 'libraries', label: 'Bibliotecas', permissions: [permission] }],
            total: 1,
          },
        })
      }
      if (url === '/v1/admin/roles/assignments') {
        return Promise.reject(new Error('Falha ao carregar atribuições.'))
      }
      return Promise.resolve({ data: [] })
    })
    render(<AdminRolesPage />)
    await waitFor(() => expect(screen.getByText('Papel Visivel')).toBeDefined())
    expect(await screen.findByText(/Falha ao carregar atribui/i)).toBeDefined()
    // Catálogo continua disponível mesmo com falha isolada de atribuições
    expect(screen.getByText('libraries.read')).toBeDefined()
    expect(screen.getByTestId('assignments-count').textContent).toContain('indisponíveis')
  })

  it('exibe estado de integridade atual (verificação necessária) sem declarar cadeia íntegra', async () => {
    mockGets({
      '/v1/admin/audit': {
        chain_verification: null,
        chain_status: 'verification_required',
        integrity_state: 'verification_required',
        total: 0,
        limit: 50,
        offset: 0,
        events: [],
        outbox: { available: true, pending_count: 0 },
      },
    })
    render(<AdminAuditPage />)
    expect(screen.getByTestId('admin-audit-page')).toBeDefined()
    await waitFor(() =>
      expect(screen.getByTestId('audit-integrity-badge').textContent).toBe('Verificação necessária'),
    )
    expect(screen.queryByText('Cadeia íntegra')).toBeNull()
    expect(screen.getByTestId('audit-verification-required')).toBeDefined()
    // Usuário só com audit.read não pode disparar POST mutante de verificação.
    expect(screen.getByRole('button', { name: 'Verificar cadeia' })).toBeDisabled()
  })

  it('não promove verificação local com persisted=false a evidência durável', async () => {
    mockGets({
      '/v1/admin/audit': {
        chain_verification: null,
        chain_status: 'verification_required',
        integrity_state: 'verification_required',
        total: 0,
        limit: 50,
        offset: 0,
        events: [],
        outbox: { available: true, pending_count: 0 },
      },
    })
    ;(apiClient.post as any).mockResolvedValue({
      data: {
        valid: true,
        persisted: false,
        checked_at: '2026-06-01T12:00:00.000000+00:00',
        events_checked: 2,
        events_total: 2,
        last_seq: 2,
        tail_hash: 'hash-nao-persistido',
        chain_status: 'intact',
        integrity_state: 'intact',
      },
    })
    authState.permissions = [...DEFAULT_AUTH_PERMISSIONS, 'audit.export']
    render(<AdminAuditPage />)
    await waitFor(() =>
      expect(screen.getByTestId('audit-integrity-badge').textContent).toBe('Verificação necessária'),
    )
    fireEvent.click(screen.getByRole('button', { name: 'Verificar cadeia' }))
    await waitFor(() => expect(screen.getByText(/NÃO foi persistida/)).toBeDefined())
    expect(screen.getByTestId('audit-integrity-badge').textContent).toBe('Verificação necessária')
    expect(screen.queryByTestId('audit-last-manual-verification')).toBeNull()
    expect(screen.queryByText('Cadeia íntegra')).toBeNull()
  })

  it('compara verificações preservando microssegundos canônicos UTC', () => {
    expect(
      isNewerChainVerification(
        { valid: true, checked_at: '2026-06-01T10:00:00.123999+00:00', events_checked: 1, events_total: 1 },
        { valid: true, checked_at: '2026-06-01T10:00:00.123001+00:00', events_checked: 1, events_total: 1 },
      ),
    ).toBe(true)
    expect(
      isNewerChainVerification(
        { valid: true, checked_at: '2026-06-01T10:00:00.123001+00:00', events_checked: 1, events_total: 1 },
        { valid: true, checked_at: '2026-06-01T10:00:00.123999+00:00', events_checked: 1, events_total: 1 },
      ),
    ).toBe(false)
    expect(
      isNewerChainVerification(
        { valid: true, checked_at: '2026-06-01T10:00:00.123999+00:00', events_checked: 1, events_total: 1 },
        { valid: true, checked_at: '2026-06-01T10:00:00.123999+00:00', events_checked: 1, events_total: 1 },
      ),
    ).toBe(false)
  })

  it('renderiza /admin/jobs (contrato paginado /jobs/page) e exibe fila', async () => {
    mockGets({
      '/v1/admin/jobs/page': {
        items: [
          { id: 'job:1', job_type: 'transcribe', document_id: 'document:1', actor_id: 'user:1', priority: 1, status: 'running', progress_pct: 40, attempts: 1, max_attempts: 3 },
        ],
        total: 1,
        counts: { running: 1, pending: 0 },
        limit: 25,
        offset: 0,
        order: 'created_desc',
      },
      '/v1/admin/jobs': [
        { id: 'job:1', job_type: 'transcribe', document_id: 'document:1', actor_id: 'user:1', priority: 1, status: 'running', progress_pct: 40, attempts: 1, max_attempts: 3 },
      ],
    })
    render(<AdminJobsPage />)
    expect(screen.getByTestId('admin-jobs-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('transcribe')).toBeDefined())
    const calledUrls = (apiClient.get as any).mock.calls.map((call: any[]) => call[0])
    expect(calledUrls).toContain('/v1/admin/jobs/page')
    expect(calledUrls).not.toContain('/v1/admin/jobs')
  })

  it('usa o contrato legado /jobs quando /jobs/page responde 404', async () => {
    ;(apiClient.get as any).mockImplementation((url: string) => {
      if (url === '/v1/admin/jobs/page') {
        return Promise.reject({ response: { status: 404 } })
      }
      if (url === '/v1/admin/jobs') {
        return Promise.resolve({
          data: [
            { id: 'job:legacy', job_type: 'ingest', document_id: 'document:1', actor_id: 'user:1', priority: 1, status: 'running', progress_pct: 10, attempts: 1, max_attempts: 3 },
          ],
        })
      }
      return Promise.resolve({ data: [] })
    })
    render(<AdminJobsPage />)
    expect(screen.getByTestId('admin-jobs-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('ingest')).toBeDefined())
    const calledUrls = (apiClient.get as any).mock.calls.map((call: any[]) => call[0])
    expect(calledUrls).toContain('/v1/admin/jobs/page')
    expect(calledUrls).toContain('/v1/admin/jobs')
  })

  it('renderiza /admin/health com indicadores reais', async () => {
    mockGets({
      '/v1/admin/system/health': { status: 'healthy', libraries_count: 1, documents_count: 3, jobs_pending: 0, disk_used_percent: 10, disk_level: 'ok' },
      '/v1/admin/security-center': { audit_chain_valid: true, active_users_count: 1, active_sessions_count: 1, quarantined_documents: 0 },
    })
    render(<AdminHealthPage />)
    expect(screen.getByTestId('admin-health-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('healthy')).toBeDefined())
  })

  it('renderiza /admin/backup com manifestos e procedimento controlado', async () => {
    mockGets({
      '/v1/admin/backup/status': {
        manifests: [{ timestamp_utc: '2026-01-01T00:00:00Z', consistent: true, quiesce_coordinated: true, restic_snapshot_confirmed: true, integrity_verified: true }],
        restores: [],
        backup_quiesce_active: false,
        operational_health: {},
        last_tested_restore_at: null,
      },
    })
    render(<AdminBackupPage />)
    expect(screen.getByTestId('admin-backup-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('consistente')).toBeDefined())
  })

  it('exibe readiness não pronta e motivo sem falso saudável em /admin/health', async () => {
    mockGets({
      '/v1/admin/system/health': {
        status: 'healthy',
        ready: false,
        readiness: {
          ready: false,
          status: 'not_ready',
          maintenance_state: 'draining',
          migration_state: 'validating',
          reason: 'Drenagem de operações em andamento (draining).',
        },
        libraries_count: 1,
        documents_count: 3,
        jobs_pending: 0,
        disk_used_percent: 10,
        disk_level: 'ok',
      },
      '/v1/admin/security-center': { audit_chain_valid: true, active_users_count: 1, active_sessions_count: 1, quarantined_documents: 0 },
    })
    render(<AdminHealthPage />)
    expect(screen.getByTestId('admin-health-page')).toBeDefined()
    await waitFor(() =>
      expect(screen.getByTestId('health-readiness').textContent).toContain('não pronta'),
    )
    const alert = screen.getByRole('alert')
    expect(alert.textContent).toContain('draining')
    expect(alert.textContent).toContain('validating')
    expect(alert.textContent).toContain('Drenagem de operações')
  })

  it('não exibe consistente para manifesto sem quiesce e mostra saúde degradada em /admin/backup', async () => {
    mockGets({
      '/v1/admin/backup/status': {
        manifests: [
          {
            timestamp_utc: '2026-01-01T00:00:00Z',
            consistent: true,
            quiesce_coordinated: false,
            restic_snapshot_confirmed: true,
            integrity_verified: true,
          },
        ],
        restores: [],
        backup_quiesce_active: false,
        operational_health: {
          backup_stale: true,
          repository_available: false,
          unquiesced_manifest_count: 1,
        },
        last_tested_restore_at: null,
      },
    })
    render(<AdminBackupPage />)
    expect(screen.getByTestId('admin-backup-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('não consistente')).toBeDefined())
    const alerts = screen.getAllByRole('alert')
    expect(alerts.some((el) => el.textContent?.includes('Saúde de backup degradada/indisponível'))).toBe(true)
    expect(alerts.some((el) => el.textContent?.includes('sem quiesce'))).toBe(true)
  })

  it('exibe estado persistente draining/prontidão e envia reason no controle emergencial', async () => {
    mockGets({
      '/v1/admin/security-center': {
        auth_mode: 'local',
        public_registration: false,
        active_users_count: 1,
        active_sessions_count: 1,
        quarantined_documents: 0,
        external_ai_enabled: false,
        emergency_kill_switch: false,
        uploads_blocked: false,
        maintenance_mode: false,
        maintenance_state: 'draining',
        migration_state: 'idle',
        operational_ready: false,
        mutations_allowed: false,
        readiness_reason: 'Drenagem de operações em andamento (draining).',
        audit_chain_valid: true,
        disk: { used_percent: 10, level: 'ok' },
        security_events: [],
      },
      '/v1/admin/users': [],
      '/v1/libraries': [],
      '/v1/documents': [],
      '/v1/admin/permissions/catalog': { total: 0, permissions: [], categories: [] },
    })
    ;(apiClient.post as any).mockResolvedValue({ data: { maintenance_state: 'maintenance' } })
    render(<AdminSecurityCenterPage />)
    expect(screen.getByTestId('admin-security-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('Drenando')).toBeDefined())
    expect(screen.getByText('Não pronta')).toBeDefined()
    expect(screen.getAllByText(/Drenagem de operações/).length).toBeGreaterThan(0)

    const reason = screen.getByLabelText('Motivo do controle emergencial')
    fireEvent.change(reason, { target: { value: 'Incidente simulado FINAL-02' } })
    fireEvent.click(screen.getByLabelText('Confirmar impacto'))
    fireEvent.click(screen.getByRole('button', { name: 'Ativar Modo Manutenção' }))
    await waitFor(() => expect(apiClient.post).toHaveBeenCalled())
    expect((apiClient.post as any).mock.calls[0][0]).toBe('/v1/admin/security-center/emergency')
    expect((apiClient.post as any).mock.calls[0][1]).toMatchObject({
      maintenance_mode: true,
      reason: 'Incidente simulado FINAL-02',
    })
  })

  it('exibe motivo/pause_reason e autoridade do job em /admin/jobs', async () => {
    mockGets({
      '/v1/admin/jobs/page': {
        items: [
          {
            id: 'job:interrompido',
            job_type: 'ingest_document',
            document_id: 'document:1',
            actor_id: 'user:1',
            priority: 1,
            status: 'pending',
            progress_pct: 0,
            attempts: 1,
            max_attempts: 3,
            operation_revision: 11,
            restore_epoch: 2,
            pause_reason: 'drain_deadline_exceeded',
          },
        ],
        total: 1,
        counts: { pending: 1 },
        limit: 25,
        offset: 0,
        order: 'created_desc',
      },
    })
    render(<AdminJobsPage />)
    await waitFor(() => expect(screen.getByText('ingest_document')).toBeDefined())
    expect(screen.getByText(/interrompido: drain_deadline_exceeded/)).toBeDefined()
    expect(screen.getByText(/revisão operacional 11 · restore epoch 2/)).toBeDefined()
  })

  it('renderiza /admin/security com central e simulador', async () => {
    mockGets({
      '/v1/admin/security-center': {
        auth_mode: 'local',
        public_registration: false,
        active_users_count: 1,
        active_sessions_count: 1,
        quarantined_documents: 0,
        external_ai_enabled: false,
        emergency_kill_switch: false,
        uploads_blocked: false,
        maintenance_mode: false,
        audit_chain_valid: true,
        disk: { used_percent: 10, level: 'ok' },
        security_events: [],
      },
      '/v1/admin/users': [{ id: 'user:1', username: 'sup' }],
      '/v1/libraries': [],
    })
    render(<AdminSecurityCenterPage />)
    expect(screen.getByTestId('admin-security-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('Simulador de Permissões Efetivas')).toBeDefined())
  })

  it('renderiza /settings com valores efetivos A/B/C', async () => {
    mockGets({
      '/config': { version: '0.1.1-alpha', dbStatus: 'online', maxUploadMb: 2000, maxUploadBytes: 2097152000 },
      '/v1/auth/policy': {
        password_min_length: 15,
        password_max_length: 256,
        bootstrap_token_ttl_hours: 24,
        session_idle_timeout_seconds: 1800,
        legacy_unscoped_routers_enabled: false,
        mfa_totp_enabled: true,
      },
      '/v1/admin/system/health': { status: 'healthy' },
      '/v1/admin/egress': { allow_external_ai: false, emergency_kill_switch: false },
    })
    render(<SettingsPage />)
    expect(screen.getByTestId('settings-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('2000 MiB')).toBeDefined())
    expect(screen.getByText('desabilitados')).toBeDefined()
  })

  it('renderiza /transcripts listando mídias da biblioteca sem exigir ID manual', async () => {
    mockGets({
      '/v1/documents': [
        { id: 'document:10', library_id: 'library:1', title: 'Fala PT-BR', original_filename: 'fala.wav', format: 'wav', status: 'ready', quarantine_status: 'approved' },
      ],
      '/v1/libraries': [{ id: 'library:1', name: 'Geral' }],
    })
    render(<TranscriptsPage />)
    expect(screen.getByTestId('transcripts-page')).toBeDefined()
    await waitFor(() => expect(screen.getByText('Fala PT-BR')).toBeDefined())
    expect(screen.getByText(/Geral/)).toBeDefined()
  })
})
