import type { LucideIcon } from 'lucide-react'
import {
  Activity,
  Book,
  Bot,
  Captions,
  Database,
  FileText,
  FolderOpen,
  Gauge,
  KeyRound,
  LayoutDashboard,
  ListChecks,
  Mic,
  ScrollText,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  Shuffle,
  User,
  UserCog,
  Users,
  Wrench,
} from 'lucide-react'

export function legacyModulesVisible(policyFlag?: boolean): boolean {
  if (policyFlag === true) return true
  return process.env.NEXT_PUBLIC_SHOW_LEGACY_NAV === 'true'
}

export interface NavItem {
  id: string
  label: string
  href: string
  icon: LucideIcon
  anyPermissions?: string[]
  keywords?: string[]
  status: 'v1' | 'legacy'
  description?: string
  legacy?: boolean
}

export interface NavSection {
  id: string
  title: string
  items: NavItem[]
}

const ADMIN_ACCESS = ['system.security.read', 'users.read', 'roles.read', 'audit.read']
const AI_MANAGE = ['ai.models.read', 'ai.providers.read', 'ai.models.manage']
const SETTINGS_ACCESS = ['system.settings.read', 'system.security.read']

export function canAccessNavItem(
  item: NavItem,
  permissions: string[],
  legacyVisible = false,
): boolean {
  if (item.legacy && !legacyVisible) return false
  const perms = Array.isArray(permissions) ? permissions : []
  if (item.anyPermissions && item.anyPermissions.length > 0) {
    // Sem permissões explicitamente carregadas, nada sensível aparece no menu.
    return item.anyPermissions.some((p) => perms.includes(p))
  }
  return true
}

export const NAVIGATION_SECTIONS: NavSection[] = [
  {
    id: 'home',
    title: 'Início',
    items: [
      {
        id: 'dashboard',
        label: 'Visão Geral',
        href: '/dashboard',
        icon: LayoutDashboard,
        keywords: ['inicio', 'resumo', 'dashboard', 'home'],
        status: 'v1',
      },
    ],
  },
  {
    id: 'knowledge',
    title: 'Conhecimento',
    items: [
      {
        id: 'library',
        label: 'Bibliotecas',
        href: '/library',
        icon: FolderOpen,
        keywords: ['biblioteca', 'documentos', 'upload', 'quarentena', 'library'],
        status: 'v1',
      },
      {
        id: 'transcripts',
        label: 'Transcrições',
        href: '/transcripts',
        icon: Captions,
        keywords: ['audio', 'video', 'fala', 'whisper', 'transcricao'],
        status: 'v1',
      },
      {
        id: 'notebooks',
        label: 'Cadernos (legado)',
        href: '/notebooks',
        icon: Book,
        keywords: ['notebooks', 'cadernos', 'notas'],
        status: 'legacy',
        legacy: true,
      },
      {
        id: 'sources',
        label: 'Fontes (legado)',
        href: '/sources',
        icon: FileText,
        keywords: ['fontes', 'legado', 'sources'],
        status: 'legacy',
        legacy: true,
      },
    ],
  },
  {
    id: 'ai',
    title: 'Inteligência Artificial',
    items: [
      {
        id: 'search',
        label: 'Pesquisa Semântica',
        href: '/search',
        icon: Search,
        anyPermissions: ['ai.search'],
        keywords: ['pesquisa', 'busca', 'rag', 'semantica'],
        status: 'v1',
      },
      {
        id: 'model-settings',
        label: 'Modelos (legado)',
        href: '/settings/models',
        icon: Bot,
        anyPermissions: AI_MANAGE,
        keywords: ['modelo', 'llm', 'ollama', 'embeddings'],
        status: 'legacy',
        legacy: true,
      },
      {
        id: 'transformations',
        label: 'Transformações (legado)',
        href: '/transformations',
        icon: Shuffle,
        keywords: ['transformacoes', 'prompts', 'templates'],
        status: 'legacy',
        legacy: true,
      },
      {
        id: 'podcasts',
        label: 'Podcasts (legado)',
        href: '/podcasts',
        icon: Mic,
        keywords: ['podcast', 'audio', 'tts'],
        status: 'legacy',
        legacy: true,
      },
    ],
  },
  {
    id: 'account',
    title: 'Minha Conta',
    items: [
      {
        id: 'account',
        label: 'Perfil e Segurança',
        href: '/account',
        icon: User,
        keywords: ['perfil', 'senha', 'seguranca', 'sessoes', 'mfa', 'conta'],
        status: 'v1',
      },
    ],
  },
  {
    id: 'admin',
    title: 'Administração',
    items: [
      {
        id: 'admin-overview',
        label: 'Visão Geral Admin',
        href: '/admin',
        icon: Gauge,
        anyPermissions: ADMIN_ACCESS,
        keywords: ['admin', 'painel', 'gestao'],
        status: 'v1',
      },
      {
        id: 'admin-users',
        label: 'Usuários',
        href: '/admin/users',
        icon: Users,
        anyPermissions: ['users.read'],
        keywords: ['usuarios', 'users', 'contas'],
        status: 'v1',
      },
      {
        id: 'admin-groups',
        label: 'Grupos',
        href: '/admin/groups',
        icon: Users,
        anyPermissions: ['users.read'],
        keywords: ['grupos', 'groups', 'equipes'],
        status: 'v1',
      },
      {
        id: 'admin-roles',
        label: 'Papéis',
        href: '/admin/roles',
        icon: UserCog,
        anyPermissions: ['roles.read'],
        keywords: ['papeis', 'roles', 'rbac'],
        status: 'v1',
      },
      {
        id: 'admin-security',
        label: 'Central de Segurança',
        href: '/admin/security',
        icon: Shield,
        anyPermissions: ['system.security.read'],
        keywords: ['seguranca', 'security', 'quarentena', 'auditoria', 'emergencia'],
        status: 'v1',
      },
      {
        id: 'admin-audit',
        label: 'Auditoria',
        href: '/admin/audit',
        icon: ScrollText,
        anyPermissions: ['audit.read'],
        keywords: ['auditoria', 'logs', 'trilha'],
        status: 'v1',
      },
      {
        id: 'admin-egress',
        label: 'Comunicação Externa',
        href: '/admin/egress',
        icon: ShieldAlert,
        anyPermissions: ['system.security.read'],
        keywords: ['egress', 'externa', 'provedores'],
        status: 'v1',
      },
      {
        id: 'admin-credentials',
        label: 'Credenciais de Provedores',
        href: '/admin/credentials',
        icon: KeyRound,
        anyPermissions: ['ai.providers.read'],
        keywords: ['credenciais', 'chaves', 'api', 'providers'],
        status: 'v1',
      },
      {
        id: 'admin-service-accounts',
        label: 'Contas de Serviço',
        href: '/admin/service-accounts',
        icon: KeyRound,
        anyPermissions: ['api.tokens.read'],
        keywords: ['tokens', 'contas de servico', 'service accounts', 'api'],
        status: 'v1',
      },
      {
        id: 'admin-jobs',
        label: 'Fila de Processamento',
        href: '/admin/jobs',
        icon: ListChecks,
        anyPermissions: ['system.health.read'],
        keywords: ['fila', 'jobs', 'processamento', 'worker'],
        status: 'v1',
      },
      {
        id: 'admin-health',
        label: 'Saúde dos Serviços',
        href: '/admin/health',
        icon: Activity,
        anyPermissions: ['system.health.read'],
        keywords: ['saude', 'health', 'sistema', 'metricas'],
        status: 'v1',
      },
      {
        id: 'admin-backup',
        label: 'Backup e Restauração',
        href: '/admin/backup',
        icon: Database,
        anyPermissions: ['backup.read'],
        keywords: ['backup', 'restic', 'restaurar'],
        status: 'v1',
      },
      {
        id: 'admin-settings',
        label: 'Configurações do Sistema',
        href: '/settings',
        icon: Settings,
        anyPermissions: SETTINGS_ACCESS,
        keywords: ['configuracoes', 'settings', 'sistema'],
        status: 'v1',
      },
      {
        id: 'admin-advanced',
        label: 'Avançado (legado)',
        href: '/advanced',
        icon: Wrench,
        anyPermissions: ['system.health.read'],
        keywords: ['avancado', 'diagnostico', 'system'],
        status: 'legacy',
        legacy: true,
      },
    ],
  },
]

export function flattenNavigationItems(): NavItem[] {
  return NAVIGATION_SECTIONS.flatMap((section) => section.items)
}

export function getVisibleNavigation(permissions: string[], legacyVisible = false): NavSection[] {
  return NAVIGATION_SECTIONS.map((section) => ({
    ...section,
    items: section.items.filter((item) => canAccessNavItem(item, permissions, legacyVisible)),
  })).filter((section) => section.items.length > 0)
}

export function findNavItemForPath(pathname: string | null): NavItem | undefined {
  if (!pathname) return undefined
  return flattenNavigationItems()
    .filter((item) => pathname === item.href || pathname.startsWith(`${item.href}/`))
    .sort((a, b) => b.href.length - a.href.length)[0]
}

export function buildBreadcrumbs(pathname: string | null): Array<{ label: string; href?: string }> {
  if (!pathname) return []
  const crumbs: Array<{ label: string; href?: string }> = []
  const segments = pathname.split('/').filter(Boolean)
  let current = ''
  for (let idx = 0; idx < segments.length; idx += 1) {
    const segment = segments[idx]
    current += `/${segment}`
    const item = findNavItemForPath(current)
    const sectionTitle =
      idx === 0
        ? NAVIGATION_SECTIONS.find((section) =>
            section.items.some((navItem) => navItem.href === current || navItem.href.startsWith(`${current}/`)),
          )?.title
        : undefined
    const label =
      sectionTitle ||
      item?.label ||
      decodeURIComponent(segment)
        .replace(/-/g, ' ')
        .replace(/^\w/, (c) => c.toUpperCase())
    crumbs.push({ label, href: current })
  }
  return crumbs
}

export function isSafeInternalRedirect(value: string | null | undefined): value is string {
  if (!value) return false
  if (!value.startsWith('/') || value.startsWith('//')) return false
  if (value.includes('\\') || /[\r\n]/.test(value)) return false
  try {
    const parsed = new URL(value, 'https://bucketows.invalid')
    return parsed.origin === 'https://bucketows.invalid'
  } catch {
    return false
  }
}
