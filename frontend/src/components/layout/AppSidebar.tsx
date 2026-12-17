'use client'

import { useMemo } from 'react'
import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { useAuth } from '@/lib/hooks/use-auth'
import { useSidebarStore } from '@/lib/stores/sidebar-store'
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip'
import { ThemeToggle } from '@/components/common/ThemeToggle'
import { LanguageToggle } from '@/components/common/LanguageToggle'
import { useTranslation } from '@/lib/hooks/use-translation'
import { Separator } from '@/components/ui/separator'
import { LogOut, ChevronLeft, Menu } from 'lucide-react'
import { getVisibleNavigation, legacyModulesVisible } from '@/lib/navigation/registry'

function LogoPebbles({ className }: { className?: string }) {
  return (
    <span className={cn('flex items-center gap-[3px]', className)} aria-hidden="true">
      <span className="size-[9px] rounded-[3px] bg-fern" />
      <span className="size-[9px] rounded-[3px] bg-gold" />
      <span className="size-[9px] rounded-[3px] bg-teal" />
    </span>
  )
}

export function AppSidebar() {
  const { t } = useTranslation()
  const { logout, permissions } = useAuth()
  const pathname = usePathname()
  const { isCollapsed, toggleCollapse } = useSidebarStore()

  const legacyEnabled = legacyModulesVisible(false)
  const navigation = useMemo(
    () => getVisibleNavigation(permissions, legacyEnabled),
    [permissions, legacyEnabled]
  )

  const activeHref = navigation
    .flatMap((section) => section.items)
    .filter((item) => pathname === item.href || pathname?.startsWith(`${item.href}/`))
    .sort((a, b) => b.href.length - a.href.length)[0]?.href

  return (
    <TooltipProvider delayDuration={0}>
      <aside
        className={cn(
          'app-sidebar flex h-full shrink-0 flex-col border-r border-sidebar-border bg-sidebar transition-all duration-300',
          isCollapsed ? 'w-16' : 'w-64'
        )}
        data-testid="app-sidebar"
      >
        <div
          className={cn(
            'flex h-14 items-center border-b border-sidebar-border',
            isCollapsed ? 'justify-center px-2' : 'justify-between px-4'
          )}
        >
          {isCollapsed ? (
            <div className="flex w-full flex-col items-center gap-1">
              <LogoPebbles className="flex-col gap-[3px]" />
              <Button
                variant="ghost"
                size="sm"
                onClick={toggleCollapse}
                aria-label={t('common.expandSidebar') || 'Expandir menu'}
                title={t('common.expandSidebar') || 'Expandir menu'}
              >
                <Menu className="h-4 w-4" />
              </Button>
            </div>
          ) : (
            <>
              <Link href="/dashboard" className="flex items-center gap-2.5" aria-label="BucketOWS">
                <LogoPebbles />
                <span className="font-display text-[15px] font-bold tracking-tight text-sidebar-foreground">
                  BucketOWS
                </span>
              </Link>
              <Button
                variant="ghost"
                size="sm"
                onClick={toggleCollapse}
                className="text-sidebar-foreground hover:bg-sidebar-accent"
                data-testid="sidebar-toggle"
                aria-label={t('common.collapseSidebar') || 'Recolher menu'}
              >
                <ChevronLeft className="h-4 w-4" />
              </Button>
            </>
          )}
        </div>

        <nav
          aria-label="Navegação principal"
          className="flex-1 overflow-y-auto px-2 py-3"
        >
          {navigation.map((section, index) => (
            <div key={section.id} className={index > 0 ? 'mt-3' : ''}>
              {index > 0 && <Separator className="mb-2" />}
              {!isCollapsed && (
                <h3 className="mb-1.5 px-2 text-[10.5px] font-bold uppercase tracking-[0.14em] text-sidebar-foreground/50">
                  {section.title}
                </h3>
              )}
              <div className="space-y-0.5">
                {section.items.map((item) => {
                  const isActive = item.href === activeHref
                  const content = (
                    <Button
                      variant="ghost"
                      className={cn(
                        'w-full gap-2.5 text-[13px] font-medium text-sidebar-foreground/80 relative',
                        isActive &&
                          'bg-popover font-semibold text-sidebar-foreground ring-1 ring-inset ring-border before:absolute before:-left-1 before:top-[7px] before:bottom-[7px] before:w-[3px] before:rounded-[2px] before:bg-fern',
                        isCollapsed ? 'justify-center px-2' : 'justify-start'
                      )}
                      aria-current={isActive ? 'page' : undefined}
                    >
                      <item.icon className="h-4 w-4 opacity-80" />
                      {!isCollapsed && <span className="truncate">{item.label}</span>}
                    </Button>
                  )
                  if (isCollapsed) {
                    return (
                      <Tooltip key={item.id}>
                        <TooltipTrigger asChild>
                          <Link href={item.href} aria-label={item.label}>
                            {content}
                          </Link>
                        </TooltipTrigger>
                        <TooltipContent side="right">{item.label}</TooltipContent>
                      </Tooltip>
                    )
                  }
                  return (
                    <Link key={item.id} href={item.href}>
                      {content}
                    </Link>
                  )
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className={cn('border-t border-sidebar-border p-3 space-y-2', isCollapsed && 'px-2')}>
          {isCollapsed ? (
            <>
              <Tooltip>
                <TooltipTrigger asChild>
                  <div>
                    <ThemeToggle iconOnly />
                  </div>
                </TooltipTrigger>
                <TooltipContent side="right">{t('common.theme')}</TooltipContent>
              </Tooltip>
              <Tooltip>
                <TooltipTrigger asChild>
                  <div>
                    <LanguageToggle iconOnly />
                  </div>
                </TooltipTrigger>
                <TooltipContent side="right">{t('common.language')}</TooltipContent>
              </Tooltip>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant="outline"
                    className="w-full justify-center"
                    onClick={logout}
                    aria-label={t('common.signOut')}
                  >
                    <LogOut className="h-4 w-4" />
                  </Button>
                </TooltipTrigger>
                <TooltipContent side="right">{t('common.signOut')}</TooltipContent>
              </Tooltip>
            </>
          ) : (
            <>
              <ThemeToggle />
              <LanguageToggle />
              <Button
                variant="outline"
                className="w-full justify-start gap-2"
                onClick={logout}
                aria-label={t('common.signOut')}
              >
                <LogOut className="h-4 w-4" />
                {t('common.signOut')}
              </Button>
            </>
          )}
        </div>
      </aside>
    </TooltipProvider>
  )
}
