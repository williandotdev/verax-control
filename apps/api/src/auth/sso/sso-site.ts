import type { AppConfig } from '../../common/config/config.module.js';
import { belongsToHost, type HostTenant } from '../host-tenant.js';

/**
 * Onde a entrada única pelo console existe nesta requisição (`docs/ARQUITETURA.md`, "Entrada única"), só com a entrada
 * única configurada (`config.sso`):
 * - na célula, no endereço da equipe (`api-<CELL_STAFF_SLUG>`): o pedido fica preso ao cliente da equipe, e a sessão,
 *   ao endereço, como qualquer outra sessão da célula;
 * - num nó dedicado (o da própria Verax, `PLAN=interno`, decisão de 16/11/2026; e o de um cliente, decisão de
 *   02/12/2026): o nó inteiro (um nó, um endereço, `API_ORIGIN`), sem cliente do endereço; o painel é o `WEB_ORIGIN`.
 *   No nó de um cliente, `supportAccount` diz que quem entra é a conta de suporte da Verax do nó (`admin_verax`, sem
 *   cliente), nunca uma conta do cliente.
 *
 * Em qualquer outro caso (o endereço de um cliente da célula, um desconhecido ou a entrada única sem configuração),
 * `undefined`, e as rotas respondem 404.
 */
export interface SsoSite {
  sso: NonNullable<AppConfig['sso']>;
  /** O cliente da equipe, na célula (o pedido e o retorno precisam bater); `null` no nó dedicado da Verax. */
  tenantId: string | null;
  /** A origem do painel para onde o navegador volta (a sessão aberta, ou a recusa). */
  panelOrigin: string;
  /** Na célula, o endereço da equipe; `undefined` no nó dedicado. */
  host: HostTenant | undefined;
  /**
   * O nó dedicado de um cliente: o responsável do console entra com a conta de suporte da Verax do nó quando não há um
   * `admin_verax` com o e-mail dele (`sso-plugin.ts`). Desde 04/12/2026, essa conta é "só pelo console"
   * (`consoleOnlyAccount`): a sessão vale com a senha e o MFA do console (`Session.consoleMfa`), sem cadastro local.
   */
  supportAccount: boolean;
}

export function ssoSiteOf(
  config: Pick<AppConfig, 'sso' | 'cell' | 'PLAN' | 'WEB_ORIGIN'>,
  host: HostTenant | undefined,
): SsoSite | undefined {
  const sso = config.sso;
  if (sso === null) return undefined;
  if (config.cell === null) {
    return {
      sso,
      tenantId: null,
      panelOrigin: config.WEB_ORIGIN,
      host: undefined,
      supportAccount: config.PLAN !== 'interno',
    };
  }
  if (host === undefined || !host.staff) return undefined;
  return { sso, tenantId: host.tenantId, panelOrigin: host.panelOrigin, host, supportAccount: false };
}

/**
 * Quem a entrada única pode ser neste lugar: o `admin_verax` sem cliente (o papel já foi conferido por quem chama). Na
 * célula, a mesma regra do endereço de sempre (`belongsToHost`); no nó dedicado da Verax, sem cliente também.
 */
export function belongsToSsoSite(user: { role: string; tenantId?: string | null }, site: SsoSite): boolean {
  if (site.host !== undefined) return belongsToHost(user, site.host);
  return user.role === 'admin_verax' && (user.tenantId ?? null) === null;
}

/**
 * A conta da Verax no nó dedicado de um cliente com a entrada única configurada (decisão de 04/12/2026: "o master tem
 * de conseguir entrar em qualquer tenant", sem cadastro local no nó do cliente). O `admin_verax` sem cliente desse nó
 * (a conta de suporte que o primeiro acesso cria) entra só pelo "Entrar com o Admin master", com a senha e o MFA do
 * console: o login com e-mail e senha do painel recusa dizendo por onde entrar (`auth.factory.ts`), e a sessão aberta
 * pelo console não pede troca de senha nem o MFA do painel (`resolveSession`).
 *
 * No nó da Verax (`PLAN=interno`) e na célula, sempre `false`: cada pessoa da equipe tem a própria conta, com a senha e o
 * MFA do painel, e nada muda. Sem a entrada única configurada no nó do cliente, também `false` (não há outra porta): é
 * o caminho de emergência com o console fora do ar (tirar as linhas `SSO_*`; `docs/runbooks/onboarding-cliente.md`).
 */
export function consoleOnlyAccount(
  config: Pick<AppConfig, 'sso' | 'cell' | 'PLAN' | 'WEB_ORIGIN'>,
  user: { role: string; tenantId?: string | null },
): boolean {
  return consoleOnlyNode(config) && user.role === 'admin_verax' && (user.tenantId ?? null) === null;
}

/** O nó em que a conta da Verax é "só pelo console" (`consoleOnlyAccount`): o dedicado de um cliente, com a entrada única. */
export function consoleOnlyNode(config: Pick<AppConfig, 'sso' | 'cell' | 'PLAN' | 'WEB_ORIGIN'>): boolean {
  return config.cell === null && ssoSiteOf(config, undefined)?.supportAccount === true;
}
