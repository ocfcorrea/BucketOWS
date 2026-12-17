'use client'

import { usePathname, useRouter } from 'next/navigation'
import Link from 'next/link'
import { useEffect, useState } from 'react'
import { AppSidebar } from './AppSidebar'
import { useAuth } from '@/lib/hooks/use-auth'
import { useSidebarStore } from '@/lib/stores/sidebar-store'
import { Button } from '@/components/ui/button'
import { buildBreadcrumbs } from '@/lib/navigation/registry'
import { Menu, X, LogOut, UserRound } from 'lucide-react'

interface AppShellProps {
  children: React.ReactNode
}

export function AppShell({ children }: AppShellProps) {
  const pathname = usePathname()
  const router = useRouter()
  const { user, logout } = useAuth()
  const { isCollapsed } = useSidebarStore()
  const [mobileOpen, setMobileOpen] = useState(false)
  const breadcrumbs = buildBreadcrumbs(pathname)

  useEffect(() => {
    setMobileOpen(false)
  }, [pathname])

  return (
    <div className="flex h-screen overflow-hidden bg-background">
      <div className="hidden md:flex">
        <AppSidebar />
      </div>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex md:hidden" role="dialog" aria-modal="true" aria-label="Menu de navegação">
          <button
            type="button"
            className="absolute inset-0 bg-black/50"
            aria-label="Fechar menu"
            onClick={() => setMobileOpen(false)}
          />
          <div className="relative h-full">
            <AppSidebar />
          </div>
          <Button
            type="button"
            variant="secondary"
            size="icon"
            className="absolute right-3 top-3"
            aria-label="Fechar menu"
            onClick={() => setMobileOpen(false)}
          >
            <X className="h-4 w-4" />
          </Button>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center justify-between gap-3 border-b bg-background px-3 sm:px-4">
          <div className="flex min-w-0 items-center gap-2">
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="md:hidden"
              aria-label="Abrir menu"
              onClick={() => setMobileOpen(true)}
            >
              <Menu className="h-5 w-5" />
            </Button>
            <nav aria-label="Breadcrumbs" className="flex min-w-0 items-center gap-1 text-sm">
              {breadcrumbs.length === 0 ? (
                <span className="font-medium">Início</span>
              ) : (
                breadcrumbs.map((crumb, idx) => (
                  <span key={`${crumb.href}-${idx}`} className="flex min-w-0 items-center gap-1">
                    {idx > 0 && <span className="text-muted-foreground">/</span>}
                    {idx === breadcrumbs.length - 1 ? (
                      <span className="truncate font-medium">{crumb.label}</span>
                    ) : crumb.href ? (
                      <Link href={crumb.href} className="truncate text-muted-foreground hover:text-foreground">
                        {crumb.label}
                      </Link>
                    ) : (
                      <span className="truncate text-muted-foreground">{crumb.label}</span>
                    )}
                  </span>
                ))
              )}
            </nav>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <Link
              href="/account"
              className="hidden items-center gap-2 rounded-md px-2 py-1 text-xs text-muted-foreground hover:bg-muted sm:flex"
              data-testid="user-menu"
            >
              <UserRound className="h-4 w-4" />
              <span className="max-w-[160px] truncate">{user?.full_name || user?.username || 'Minha conta'}</span>
            </Link>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-label="Sair"
              title="Sair"
              onClick={() => {
                void logout().then(() => router.push('/login'))
              }}
            >
              <LogOut className="h-4 w-4" />
            </Button>
          </div>
        </header>

        <main className="min-h-0 flex-1 overflow-hidden">
          {/* O banner legado de credenciais consultava /api/credentials/* (routers legados desabilitados). */}
          <div className={`h-full overflow-hidden ${isCollapsed ? '' : ''}`}>{children}</div>
        </main>
      </div>
    </div>
  )
}
