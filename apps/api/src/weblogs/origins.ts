import { WEB_SUSPECT_ORIGINS_PER_HOUR } from '@verax/shared';
import { MINUTE_MS } from './limits.js';
import type { ToolFamily } from './user-agent.js';

/**
 * As origens suspeitas de um objeto (a lista do mapa): quem sondou caminho sensível, usou ferramenta de ataque ou falhou no
 * login, por país, com as contagens, a primeira e a última vez e as rotas mais tocadas, já mascaradas. Puro, sem banco
 * (`store/web-traffic-store.ts` é quem grava, na transação do objeto).
 *
 * **Só o agregado, nunca a linha** (regra de 04/12/2026: a Verax não guarda o log bruto do cliente). A origem é a chave do
 * motor: o IPv4 ou o /64 do IPv6. A rota é a forma mascarada (`path.ts`), a mesma da evidência do alerta; a ferramenta,
 * um nome da lista do produto.
 *
 * **Cada linha tem um motivo só.** A linha que é ataque e falha de login ao mesmo tempo (a força bruta com User-Agent de
 * ferramenta) conta como ataque: `lines` é sempre `attacks + loginFailures`, como no mapa (`tally.ts`).
 *
 * **Os tetos olham os dois motivos.** O atacante pode espalhar a sondagem por milhares de endereços, e a lista não pode
 * perder quem só sondou para quem só errou a senha (nem o contrário). Cada teto guarda as maiores por ataques **e** as
 * maiores por falhas de login (a união): com `MAX_OBJECT_ORIGINS` origens na memória, sai a metade que está mais para o
 * fim nas duas ordens (e o objeto fica com `truncated`); por objeto e país, vão para o banco as `OBJECT_ORIGINS_PER_COUNTRY`
 * maiores de cada motivo; por hora e país, a tarefa `web-logs` deixa as `SUSPECT_ORIGINS_PER_HOUR` maiores de cada motivo.
 * Quem volta depois de sair recomeça do zero: as contagens de cada origem são piso.
 *
 * **Bloqueio sem como saber.** Na linha ambígua (`alb-line.ts`: uma aspa ou barra invertida no texto que o visitante manda),
 * o motor não usa o `actions_executed`, e ela nunca conta como barrada. Ela conta em `ambiguous`, para a lista dizer
 * "sem como saber" em vez de "nenhuma barrada pelo WAF".
 */

export const MAX_OBJECT_ORIGINS = 2_048;
/** Por objeto e país, as maiores de cada motivo (ataque e falha de login). */
export const OBJECT_ORIGINS_PER_COUNTRY = 50;
/** As maiores de cada motivo, de cada país em cada hora: o resto sai na passagem de hora em hora. */
export const SUSPECT_ORIGINS_PER_HOUR = WEB_SUSPECT_ORIGINS_PER_HOUR;
/** Rotas guardadas por origem; na memória, um pouco mais, para a soma escolher as maiores. */
export const ORIGIN_ROUTES = 5;
const HELD_ROUTES = 12;
export const ORIGIN_TOOLS = 3;
export const MAX_ORIGIN_ROUTE_CHARS = 200;
const HOUR_MS = 60 * MINUTE_MS;

/** Uma linha que contou como suspeita ou falha de login, já com o que a lista guarda. */
export interface SuspectLine {
  /** A chave do motor: o IPv4 ou o /64 do IPv6 (`ip.ts`, `clientKeyOf`). */
  key: string;
  /** O índice do país do endereço (`traffic.ts`). */
  country: number;
  probe: boolean;
  tool: ToolFamily | null;
  /** Falha de login que não é ataque (a que é ataque conta como ataque). */
  loginFailure: boolean;
  blocked: boolean;
  /** A cauda da linha tinha mais de uma leitura: não dá para saber se o WAF barrou. */
  ambiguous: boolean;
  timeMs: number;
  /** O caminho mascarado; null sem caminho. */
  route: string | null;
}

/**
 * As contagens de uma origem. `attacks` é a linha com sonda ou ferramenta: uma vez, mesmo com as duas. `loginFailures`, a
 * falha de login que não é ataque. `blocked`, a barrada pelo WAF; `ambiguous`, a que não dá para saber (nunca é `blocked`).
 */
export interface OriginCounts {
  lines: number;
  attacks: number;
  probes: number;
  tools: number;
  loginFailures: number;
  blocked: number;
  ambiguous: number;
}

export interface OriginRoute {
  /** O caminho mascarado. */
  p: string;
  /** Quantas linhas. */
  n: number;
}

/** Uma linha a somar no banco: a origem numa hora, num país, de um balanceador. */
export interface SuspectOriginRow extends OriginCounts {
  tenantId: string;
  sourceId: string;
  hourStart: Date;
  /** ISO 3166-1 alfa-2 ou `ZZ`. */
  country: string;
  origin: string;
  firstSeenAt: Date;
  lastSeenAt: Date;
  routes: OriginRoute[];
  toolNames: string[];
}

interface Cell extends OriginCounts {
  key: string;
  country: number;
  firstMs: number;
  lastMs: number;
  routes: Map<string, number>;
  toolNames: Set<string>;
}

const byCount = (a: [string, number], b: [string, number]): number => b[1] - a[1] || (a[0] < b[0] ? -1 : 1);

/** Os dois motivos que os tetos protegem, cada um com a sua ordem. */
const REASONS = [(cell: OriginCounts) => cell.attacks, (cell: OriginCounts) => cell.loginFailures] as const;

/**
 * A posição de cada origem na melhor das duas ordens (por ataques e por falhas de login; no empate, mais linhas, depois a
 * vista por último, depois a chave). A origem sem nenhum dos dois não tem posição (`Infinity`).
 */
function bestRanks<T extends OriginCounts & { key: string; lastMs: number }>(
  cells: readonly T[],
): Map<T, number> {
  const ranks = new Map<T, number>();
  for (const pick of REASONS) {
    const order = cells
      .filter((cell) => pick(cell) > 0)
      .sort(
        (a, b) => pick(b) - pick(a) || b.lines - a.lines || b.lastMs - a.lastMs || (a.key < b.key ? -1 : 1),
      );
    order.forEach((cell, index) => ranks.set(cell, Math.min(ranks.get(cell) ?? Infinity, index)));
  }
  return ranks;
}

export class SuspectOrigins {
  /** Alguma origem saiu pelo teto: as contagens são piso. */
  truncated = false;
  private readonly cells = new Map<string, Cell>();

  get size(): number {
    return this.cells.size;
  }

  see(line: SuspectLine): void {
    const id = `${line.country}|${line.key}`;
    let cell = this.cells.get(id);
    if (cell === undefined) {
      if (this.cells.size >= MAX_OBJECT_ORIGINS) this.shed();
      cell = {
        key: line.key,
        country: line.country,
        lines: 0,
        attacks: 0,
        probes: 0,
        tools: 0,
        loginFailures: 0,
        blocked: 0,
        ambiguous: 0,
        firstMs: line.timeMs,
        lastMs: line.timeMs,
        routes: new Map(),
        toolNames: new Set(),
      };
      this.cells.set(id, cell);
    }
    cell.lines += 1;
    if (line.probe || line.tool !== null) cell.attacks += 1;
    if (line.probe) cell.probes += 1;
    if (line.tool !== null) {
      cell.tools += 1;
      if (cell.toolNames.size < ORIGIN_TOOLS) cell.toolNames.add(line.tool);
    }
    if (line.loginFailure) cell.loginFailures += 1;
    if (line.blocked) cell.blocked += 1;
    if (line.ambiguous) cell.ambiguous += 1;
    if (line.timeMs < cell.firstMs) cell.firstMs = line.timeMs;
    if (line.timeMs > cell.lastMs) cell.lastMs = line.timeMs;
    if (line.route !== null) {
      const route = line.route.slice(0, MAX_ORIGIN_ROUTE_CHARS);
      const held = cell.routes.get(route);
      if (held !== undefined) cell.routes.set(route, held + 1);
      else if (cell.routes.size < HELD_ROUTES) cell.routes.set(route, 1);
    }
  }

  /**
   * Sai a metade que está mais para o fim nas duas ordens (por ataques e por falhas de login): quem só sondou não sai para
   * dar lugar a quem só errou a senha, nem o contrário.
   */
  private shed(): void {
    const ids = new Map<Cell, string>();
    for (const [id, cell] of this.cells) ids.set(cell, id);
    const ranks = bestRanks([...ids.keys()]);
    const order = [...ids.keys()].sort(
      (a, b) => (ranks.get(a) ?? Infinity) - (ranks.get(b) ?? Infinity) || b.lastMs - a.lastMs,
    );
    for (const cell of order.slice(Math.floor(order.length / 2))) this.cells.delete(ids.get(cell) ?? '');
    this.truncated = true;
  }

  /**
   * As linhas a somar no banco, na hora do intervalo: por país, as `OBJECT_ORIGINS_PER_COUNTRY` maiores por ataques e as
   * maiores por falhas de login (até o dobro, se não se repetem).
   */
  rows(
    source: { tenantId: string; sourceId: string },
    slotStart: Date,
    codeOf: (country: number) => string,
  ): SuspectOriginRow[] {
    const hourStart = new Date(Math.floor(slotStart.getTime() / HOUR_MS) * HOUR_MS);
    const byCountry = new Map<number, Cell[]>();
    for (const cell of this.cells.values()) {
      const list = byCountry.get(cell.country);
      if (list === undefined) byCountry.set(cell.country, [cell]);
      else list.push(cell);
    }
    const out: SuspectOriginRow[] = [];
    for (const [country, cells] of byCountry) {
      const ranks = bestRanks(cells);
      const kept = cells
        .filter((cell) => (ranks.get(cell) ?? Infinity) < OBJECT_ORIGINS_PER_COUNTRY)
        .sort((a, b) => b.lines - a.lines || (a.key < b.key ? -1 : 1));
      for (const cell of kept) {
        out.push({
          tenantId: source.tenantId,
          sourceId: source.sourceId,
          hourStart,
          country: codeOf(country),
          origin: cell.key,
          lines: cell.lines,
          attacks: cell.attacks,
          probes: cell.probes,
          tools: cell.tools,
          loginFailures: cell.loginFailures,
          blocked: cell.blocked,
          ambiguous: cell.ambiguous,
          firstSeenAt: new Date(cell.firstMs),
          lastSeenAt: new Date(cell.lastMs),
          routes: [...cell.routes]
            .sort(byCount)
            .slice(0, ORIGIN_ROUTES)
            .map(([p, n]) => ({ p, n })),
          toolNames: [...cell.toolNames].sort(),
        });
      }
    }
    return out;
  }
}
