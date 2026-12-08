import { ChevronsLeft, ChevronsRight, KeyRound, type LucideIcon, X } from 'lucide-react';
import type { ReactNode } from 'react';
import { NavLink, useLocation } from 'react-router';
import { BrandLockup, PRODUCT_NAME, VeraxSymbol } from '@/components/brand/logo';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/cn';
import type { NavGroup } from './navigation';

interface SidebarProps {
  groups: NavGroup[];
  adminMasterUrl: string | null;
  /** Recolhido: no computador, só os ícones (o nome vira dica e continua para o leitor de tela). */
  collapsed: boolean;
  onCollapsedChange: (collapsed: boolean) => void;
  /** Fecha a gaveta do celular. */
  onClose: () => void;
  /** No celular, embaixo do menu: a conta, o tema e "Sair" (E-02). */
  footer?: ReactNode;
}

/**
 * Classe de um item: ícone e nome, em pílula; o da página atual na pílula clara (a ação principal sobre o grafite). No
 * trilho recolhido, cada item é um círculo só com o ícone.
 */
function itemClass(collapsed: boolean, active: boolean, hasBadge: boolean) {
  return cn(
    'flex items-center gap-3 rounded-full px-3 py-2 text-sm transition-colors max-md:min-h-11',
    'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring',
    active
      ? 'bg-primary font-semibold text-primary-foreground'
      : 'text-muted-foreground hover:bg-foreground/10 hover:text-foreground',
    hasBadge && 'pr-16',
    collapsed && 'md:mx-auto md:size-11 md:justify-center md:p-0',
  );
}

function ItemContent({
  icon: Icon,
  label,
  collapsed,
}: {
  icon: LucideIcon;
  label: string;
  collapsed: boolean;
}) {
  return (
    <>
      <Icon aria-hidden strokeWidth={1.6} className="size-[18px] shrink-0" />
      <span className={cn('truncate', collapsed && 'md:sr-only')}>{label}</span>
    </>
  );
}

/**
 * Etiqueta ao lado do nome ("Novo"). Fica fora do link e escondida do leitor de tela: o nome do link continua só o da
 * página, e quem navega pelo teclado ou leitor de tela não ouve a etiqueta a cada item. No trilho recolhido, vira um
 * ponto no canto do ícone.
 */
function Badge({ text, collapsed }: { text: string; collapsed: boolean }) {
  return (
    <span
      aria-hidden
      className={cn(
        'pointer-events-none absolute top-1/2 right-2.5 -translate-y-1/2 rounded-full border border-foreground/30 px-2 py-0.5',
        'text-[10px] font-semibold leading-none tracking-wider text-foreground uppercase',
        collapsed &&
          'md:top-1 md:right-3 md:size-2.5 md:translate-y-0 md:overflow-hidden md:border-0 md:bg-foreground md:p-0 md:text-[0px]',
      )}
    >
      {text}
    </span>
  );
}

function GroupLabel({ children, collapsed }: { children: string; collapsed: boolean }) {
  return (
    <p
      className={cn(
        'px-3 pb-1.5 text-[11px] font-medium tracking-[0.08em] text-subtle-foreground uppercase',
        collapsed && 'md:sr-only',
      )}
    >
      {children}
    </p>
  );
}

/**
 * O trilho do menu, em grafite fosco: seções com o título pequeno (só com o trilho aberto), itens com ícone de traço
 * fino e, no topo, a marca com o botão de abrir ou recolher.
 */
export function Sidebar({
  groups,
  adminMasterUrl,
  collapsed,
  onCollapsedChange,
  onClose,
  footer,
}: SidebarProps) {
  const { pathname } = useLocation();
  const sections: { label: string; content: ReactNode }[] = groups.map((group) => ({
    label: group.label,
    content: group.items.map(({ to, label, icon, badge, match }) => (
      <li key={to} className="relative">
        <NavLink
          to={to}
          end={to === '/'}
          title={collapsed ? label : undefined}
          // "Fontes" fica marcada em qualquer aba dela.
          className={({ isActive }) =>
            itemClass(collapsed, isActive || (match?.includes(pathname) ?? false), badge !== undefined)
          }
        >
          <ItemContent icon={icon} label={label} collapsed={collapsed} />
        </NavLink>
        {badge !== undefined && <Badge text={badge} collapsed={collapsed} />}
      </li>
    )),
  }));
  if (adminMasterUrl !== null) {
    sections.push({
      label: 'Console',
      content: (
        <li>
          <a
            href={adminMasterUrl}
            rel="noreferrer"
            title={collapsed ? 'Admin master' : undefined}
            className={itemClass(collapsed, false, false)}
          >
            <ItemContent icon={KeyRound} label="Admin master" collapsed={collapsed} />
          </a>
        </li>
      ),
    });
  }

  return (
    <>
      <div
        className={cn(
          'flex items-center justify-between gap-2 px-5 pt-5 pb-5',
          collapsed && 'md:flex-col md:justify-start md:gap-3 md:px-0',
        )}
      >
        <BrandLockup className={cn(collapsed && 'md:hidden')} />
        {collapsed && <VeraxSymbol label={PRODUCT_NAME} className="hidden h-6 md:block" />}
        <Button
          variant="ghost"
          size="icon"
          className="hidden size-8 text-muted-foreground hover:text-foreground md:inline-flex"
          aria-label={collapsed ? 'Expandir menu' : 'Recolher menu'}
          aria-controls="menu-principal"
          aria-expanded={!collapsed}
          title={collapsed ? 'Expandir menu' : 'Recolher menu'}
          onClick={() => onCollapsedChange(!collapsed)}
        >
          {collapsed ? <ChevronsRight aria-hidden /> : <ChevronsLeft aria-hidden />}
        </Button>
        <Button
          variant="ghost"
          size="icon"
          className="size-11 md:hidden"
          aria-label="Fechar menu"
          onClick={onClose}
        >
          <X aria-hidden />
        </Button>
      </div>
      <nav
        aria-label="Menu principal"
        className={cn('flex-1 space-y-5 overflow-y-auto px-3 pb-5', collapsed && 'md:space-y-0 md:px-1.5')}
      >
        {sections.map((section, index) => (
          <div
            key={section.label}
            className={cn(
              collapsed && index > 0 && 'md:mt-2.5 md:border-t md:border-foreground/10 md:pt-2.5',
            )}
          >
            <GroupLabel collapsed={collapsed}>{section.label}</GroupLabel>
            <ul className="space-y-1">{section.content}</ul>
          </div>
        ))}
      </nav>
      {footer}
    </>
  );
}
