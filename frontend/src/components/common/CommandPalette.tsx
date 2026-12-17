'use client'

import { useEffect, useState, useCallback, useMemo, useId } from 'react'
import { useRouter } from 'next/navigation'
import { useTheme } from '@/lib/stores/theme-store'
import { useAuth } from '@/lib/hooks/use-auth'
import { getVisibleNavigation, legacyModulesVisible } from '@/lib/navigation/registry'
import {
  CommandDialog,
  CommandInput,
  CommandList,
  CommandGroup,
  CommandItem,
  CommandSeparator,
} from '@/components/ui/command'
import {
  Search,
  MessageCircleQuestion,
  Sun,
  Moon,
  Monitor,
  Plus,
  FileText,
  FolderOpen,
  Captions,
} from 'lucide-react'
import { useTranslation } from '@/lib/hooks/use-translation'
import type { TFunction } from 'i18next'

const getCreateItems = (t: TFunction) => [
  { name: t('common.newSource'), href: '/library', icon: FileText },
  { name: t('common.newNotebook'), href: '/notebooks', icon: FolderOpen },
  { name: t('common.newPodcast'), href: '/podcasts', icon: Captions },
]

const getThemeItems = (t: TFunction) => [
  { name: t('common.light'), value: 'light' as const, icon: Sun, keywords: ['bright', 'day', 'claro'] },
  { name: t('common.dark'), value: 'dark' as const, icon: Moon, keywords: ['night', 'escuro'] },
  { name: t('common.system'), value: 'system' as const, icon: Monitor, keywords: ['auto', 'default', 'sistema'] },
]

export function CommandPalette() {
  const { t } = useTranslation()
  const commandInputId = useId()
  const router = useRouter()
  const { setTheme } = useTheme()
  const { permissions } = useAuth()
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')

  // Paleta centralizada: a mesma definição de rotas/permissões do AppSidebar.
  const navigationSections = useMemo(
    () => getVisibleNavigation(permissions || [], legacyModulesVisible(false)),
    [permissions],
  )
  const navigationItems = useMemo(
    () => navigationSections.flatMap((section) => section.items),
    [navigationSections],
  )
  const createItems = useMemo(() => getCreateItems(t), [t])
  const themeItems = useMemo(() => getThemeItems(t), [t])

  // Global keyboard listener for ⌘K / Ctrl+K
  useEffect(() => {
    const down = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null
      if (
        target &&
        (target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName))
      ) {
        return
      }
      if (e.key === 'k' && (e.metaKey || e.ctrlKey)) {
        e.preventDefault()
        e.stopPropagation()
        setOpen((open) => !open)
      }
    }
    document.addEventListener('keydown', down, true)
    return () => document.removeEventListener('keydown', down, true)
  }, [])

  useEffect(() => {
    if (!open) setQuery('')
  }, [open])

  const handleSelect = useCallback((callback: () => void) => {
    setOpen(false)
    setQuery('')
    setTimeout(callback, 0)
  }, [])

  const handleNavigate = useCallback(
    (href: string) => handleSelect(() => router.push(href)),
    [handleSelect, router],
  )
  const handleSearch = useCallback(() => {
    if (!query.trim()) return
    handleSelect(() => router.push(`/search?q=${encodeURIComponent(query)}&mode=search`))
  }, [handleSelect, router, query])
  const handleAsk = useCallback(() => {
    if (!query.trim()) return
    handleSelect(() => router.push(`/search?q=${encodeURIComponent(query)}&mode=ask`))
  }, [handleSelect, router, query])
  const handleTheme = useCallback(
    (theme: 'light' | 'dark' | 'system') => handleSelect(() => setTheme(theme)),
    [handleSelect, setTheme],
  )

  const queryLower = query.toLowerCase().trim()
  const hasCommandMatch = useMemo(() => {
    if (!queryLower) return false
    return (
      navigationItems.some(
        (item) =>
          item.label.toLowerCase().includes(queryLower) ||
          (item.keywords || []).some((k) => k.includes(queryLower)),
      ) ||
      createItems.some((item) => item.name.toLowerCase().includes(queryLower)) ||
      themeItems.some(
        (item) =>
          item.name.toLowerCase().includes(queryLower) ||
          item.keywords.some((k) => k.includes(queryLower)),
      )
    )
  }, [queryLower, navigationItems, createItems, themeItems])

  const showSearchFirst = Boolean(query.trim()) && !hasCommandMatch

  return (
    <CommandDialog
      open={open}
      onOpenChange={setOpen}
      title={t('common.quickActions')}
      description={t('common.quickActionsDesc')}
      className="sm:max-w-lg"
    >
      <CommandInput
        id={commandInputId}
        name="command-search"
        placeholder={t('searchPage.enterSearchPlaceholder')}
        value={query}
        onValueChange={setQuery}
        aria-label={t('common.search')}
        autoComplete="off"
      />
      <CommandList>
        {showSearchFirst && (
          <CommandGroup heading={t('searchPage.searchAndAsk')} forceMount>
            <CommandItem value={`__search__ ${query}`} onSelect={handleSearch} forceMount>
              <Search className="h-4 w-4" />
              <span>{t('searchPage.searchResultsFor', { query })}</span>
            </CommandItem>
            <CommandItem value={`__ask__ ${query}`} onSelect={handleAsk} forceMount>
              <MessageCircleQuestion className="h-4 w-4" />
              <span>{t('searchPage.askAbout', { query })}</span>
            </CommandItem>
          </CommandGroup>
        )}

        <CommandGroup heading={t('navigation.nav')}>
          {navigationItems.map((item) => (
            <CommandItem
              key={item.id}
              value={`${item.label} ${(item.keywords || []).join(' ')}`}
              onSelect={() => handleNavigate(item.href)}
            >
              <item.icon className="h-4 w-4" />
              <span>{item.label}</span>
            </CommandItem>
          ))}
          <CommandItem
            value={`${t('navigation.askAndSearch')} search`}
            onSelect={() => handleNavigate('/search')}
          >
            <Search className="h-4 w-4" />
            <span>{t('navigation.askAndSearch')}</span>
          </CommandItem>
        </CommandGroup>

        <CommandGroup heading={t('navigation.collect')}>
          {createItems.map((item) => (
            <CommandItem
              key={item.href}
              value={`create ${item.name}`}
              onSelect={() => handleNavigate(item.href)}
              data-group={t('navigation.manage')}
              data-ask={t('navigation.ask')}
            >
              <Plus className="h-4 w-4" />
              <span>{item.name}</span>
            </CommandItem>
          ))}
          <CommandItem
            value={`${t('navigation.podcasts')} ${t('common.podcast')} audio`}
            onSelect={() => handleNavigate('/podcasts')}
          >
            <Captions className="h-4 w-4" />
            <span>{t('navigation.podcasts')} · {t('common.podcast')}</span>
          </CommandItem>
        </CommandGroup>

        <CommandGroup heading={t('navigation.create')}>
          {createItems.map((item) => (
            <CommandItem
              key={`create-${item.href}`}
              value={`new ${item.name}`}
              onSelect={() => handleNavigate(item.href)}
            >
              <Plus className="h-4 w-4" />
              <span>{item.name}</span>
            </CommandItem>
          ))}
        </CommandGroup>

        <CommandGroup heading={t('navigation.theme')}>
          {themeItems.map((item) => (
            <CommandItem
              key={item.value}
              value={`theme ${item.name} ${item.keywords.join(' ')}`}
              onSelect={() => handleTheme(item.value)}
            >
              <item.icon className="h-4 w-4" />
              <span>{item.name}</span>
            </CommandItem>
          ))}
        </CommandGroup>

        {query.trim() && hasCommandMatch && (
          <>
            <CommandSeparator />
            <CommandGroup heading={t('searchPage.orSearchKb')} forceMount>
              <CommandItem value={`__search__ ${query}`} onSelect={handleSearch} forceMount>
                <Search className="h-4 w-4" />
                <span>{t('searchPage.searchResultsFor', { query })}</span>
              </CommandItem>
              <CommandItem value={`__ask__ ${query}`} onSelect={handleAsk} forceMount>
                <MessageCircleQuestion className="h-4 w-4" />
                <span>{t('searchPage.askAbout', { query })}</span>
              </CommandItem>
            </CommandGroup>
          </>
        )}
      </CommandList>
    </CommandDialog>
  )
}
