import type { Permission, Role } from '@verax/shared';
import {
  BellOff,
  BellRing,
  Boxes,
  Building2,
  ClipboardCheck,
  Cloud,
  FileText,
  Gauge,
  Grid3x3,
  Inbox,
  KeyRound,
  ListChecks,
  type LucideIcon,
  Radar,
  ScrollText,
  Server,
  ShieldBan,
  ShieldCheck,
  ShieldPlus,
  Users,
} from 'lucide-react';

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  /** Sem a permissão, o item nem aparece (a API recusaria os dados de qualquer forma). */
  permission: Permission;
  /** Etiqueta curta ao lado do nome, como "Novo". Só visual: tire quando deixar de valer. */
  badge?: string;
  /**
   * Outras telas da mesma entrada (as abas de "Fontes"): a entrada aparece para quem pode ver qualquer uma delas, leva à
   * primeira que a pessoa pode ver e fica marcada em todas.
   */
  alternates?: readonly { to: string; permission: Permission }[];
  /** Os endereços em que a entrada fica marcada (preenchido por `visibleNavigation`). */
  match?: readonly string[];
  /** Tela com rota própria que não tem entrada no menu: aparece como aba de outra (`alternates`). */
  menu?: false;
  /**
   * Só estes papéis veem a entrada (além da permissão): a tela que não tem permissão própria, porque uma permissão nova
   * iria no `/v1/me`, que o painel de antes recusaria inteiro. A API confere o papel do mesmo jeito.
   */
  roles?: readonly Role[];
}

export interface NavGroup {
  label: string;
  items: NavItem[];
}

/** Menu lateral. Cada página do E7 entra aqui com a permissão que a API exige para os seus dados. */
export const NAVIGATION: NavGroup[] = [
  {
    label: 'Operação',
    items: [
      // Detecções (16/11/2026): no lugar da Torre, de Incidentes, de Achados e de Relatórios. "Novo" até o fim de 2026.
      { to: '/', label: 'Detecções', icon: Radar, permission: 'findings:read', badge: 'Novo' },
      // Bloqueios (03/12/2026): o que o WAF do cliente já barra (só leitura). A permissão é a dos alertas: uma nova iria no
      // `/v1/me`, que o painel de antes recusaria.
      { to: '/bloqueios', label: 'Bloqueios', icon: ShieldBan, permission: 'findings:read', badge: 'Novo' },
      { to: '/postura', label: 'Postura cloud', icon: ShieldCheck, permission: 'posture:read' },
      { to: '/ativos', label: 'Ativos e identidades', icon: Boxes, permission: 'assets:read' },
    ],
  },
  // Gestão (08/12/2026): o acompanhamento da Verax com o cliente, a "gestão" do playbook comercial. O relatório executivo
  // (a semana ou o mês em poucos números e o PDF da reunião) vale para todos os papéis.
  {
    label: 'Gestão',
    items: [
      {
        to: '/relatorio-executivo',
        label: 'Relatório executivo',
        icon: FileText,
        permission: 'reports:read',
      },
      // Riscos: o mapa de riscos (com a revisão trimestral) e a maturidade do vCISO. A permissão é a da postura (todos os
      // papéis leem): uma nova iria no `/v1/me`, que o painel de antes recusaria. Quem escreve, a API confere.
      // Riscos e Correções fora do menu por ora (pedido de 08/12/2026): as rotas seguem no ar (os links do relatório
      // executivo e dos alertas continuam abrindo as telas). Para voltar, tire o `menu: false` dos dois.
      {
        to: '/riscos',
        label: 'Riscos',
        icon: Grid3x3,
        permission: 'posture:read',
        badge: 'Novo',
        menu: false,
      },
      // Correções: o plano de correções com responsável e prazo, os 12 meses e os riscos aceitos. A permissão é a da
      // postura (todos os papéis leem); quem muda o quê, a API confere pelo papel (`REMEDIATION_ROLES`).
      {
        to: '/correcoes',
        label: 'Correções',
        icon: ClipboardCheck,
        permission: 'posture:read',
        badge: 'Novo',
        menu: false,
      },
      // Acessos (08/12/2026): a revisão trimestral dos acessos privilegiados, a outra promessa da gestão no playbook. A
      // permissão é a dos usuários (quem administra; a equipe da Verax acompanha): uma nova iria no `/v1/me`, que o painel
      // de antes recusaria.
      { to: '/acessos', label: 'Acessos', icon: KeyRound, permission: 'users:read', badge: 'Novo' },
    ],
  },
  // R-09: grupos curtos no lugar de "Administração" (nenhum endereço muda). Quem só lê deixa de ver "Administração".
  // "Fontes" (26/11/2026) junta Contas cloud e Agentes numa entrada só, com uma aba para cada (`sources-tabs.tsx`).
  {
    label: 'Fontes e regras',
    items: [
      {
        to: '/cadastros/contas',
        label: 'Fontes',
        icon: Cloud,
        permission: 'cloud_accounts:read',
        alternates: [{ to: '/cadastros/agentes', permission: 'agents:read' }],
      },
      // A rota dos agentes continua (os links de antes valem), como aba de "Fontes", sem entrada própria no menu.
      { to: '/cadastros/agentes', label: 'Agentes', icon: Server, permission: 'agents:read', menu: false },
      {
        to: '/cadastros/protecao',
        label: 'Lista de proteção',
        icon: ShieldPlus,
        permission: 'protected_resources:read',
      },
      { to: '/cadastros/excecoes', label: 'Exceções', icon: BellOff, permission: 'alert_exceptions:read' },
      // Casos de uso (04/12/2026): o padrão da Verax, as regras exclusivas do cliente e as sugestões (a equipe da Verax
      // cadastra; os administradores leem e pedem). O endereço é o das antigas "Regras de detecção".
      {
        to: '/cadastros/regras',
        label: 'Casos de uso',
        icon: ListChecks,
        permission: 'cloud_accounts:read',
        roles: ['admin_verax', 'admin_cliente'],
      },
    ],
  },
  {
    label: 'Conta',
    items: [
      { to: '/cadastros/usuarios', label: 'Usuários', icon: Users, permission: 'users:read' },
      { to: '/cadastros/plano', label: 'Plano e uso', icon: Gauge, permission: 'plan:read' },
      {
        to: '/cadastros/escalonamento',
        label: 'Escalonamento',
        icon: BellRing,
        permission: 'escalation_contact:read',
      },
      { to: '/auditoria', label: 'Auditoria', icon: ScrollText, permission: 'audit:read' },
    ],
  },
  {
    label: 'Verax',
    items: [
      { to: '/cadastros/clientes', label: 'Clientes', icon: Building2, permission: 'tenants:read' },
      { to: '/alertas-sem-dono', label: 'Alertas sem dono', icon: Inbox, permission: 'unowned_alerts:read' },
    ],
  },
];

export function visibleNavigation(permissions: readonly Permission[], role?: Role): NavGroup[] {
  return NAVIGATION.map((group) => ({
    ...group,
    items: group.items.flatMap((item) => {
      if (item.menu === false) return [];
      if (item.roles !== undefined && (role === undefined || !item.roles.includes(role))) return [];
      const routes = [{ to: item.to, permission: item.permission }, ...(item.alternates ?? [])];
      const allowed = routes.filter((route) => permissions.includes(route.permission));
      const first = allowed[0];
      if (first === undefined) return [];
      return [
        { ...item, to: first.to, permission: first.permission, match: allowed.map((route) => route.to) },
      ];
    }),
  })).filter((group) => group.items.length > 0);
}
