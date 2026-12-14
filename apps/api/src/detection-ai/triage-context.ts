import { Injectable } from '@nestjs/common';
import {
  type CaseQueueName,
  type CaseSummary,
  caseListQuerySchema,
  type FindingSeverity,
  type Incident,
  MAX_PAGE_SIZE,
  TRIAGE_AI_CONTEXT_LIMITS,
  type TriageAiCase,
  type TriageAiContext,
  type TriageAiIncident,
  type TriageAiShownCase,
  triageRefs,
} from '@verax/shared';
import { CasesService } from '../cases/cases.service.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import { incidentSelect, toIncident } from '../incidents/incidents.service.js';

const LIMITS = TRIAGE_AI_CONTEXT_LIMITS;
/** As filas que a triagem lê: a de vulnerabilidades é risco, não alerta, e fica de fora. */
export const TRIAGE_QUEUES = ['detection', 'posture'] as const satisfies readonly CaseQueueName[];
/** Os incidentes que ainda recebem alertas (o anexar recusa o resolvido). */
const OPEN_INCIDENTS = ['open', 'investigating'] as const;
/** Um teto de contagem que o contrato aceita (nenhuma conta real chega perto). */
const MAX_COUNT = 100_000_000;

/** Caractere de controle (a tabulação, a quebra e o retorno viram espaço em `oneLine`). */
// eslint-disable-next-line no-control-regex -- tirar os caracteres de controle é o objetivo
const CONTROL = /[\u0000-\u001f\u007f]/g;

/** Corta no teto sem deixar meio caractere (conta pontos de código, como a pessoa lê). */
export function cut(value: string, max: number): string {
  if (value.length <= max) return value;
  let out = '';
  for (const char of value) {
    if (out.length + char.length > max) break;
    out += char;
  }
  return out;
}

/** Uma linha só, sem caracteres de controle e cortada no teto (vazia quando não sobra nada). */
export const oneLine = (value: string, max: number): string =>
  cut(value.replace(CONTROL, ' ').replace(/\s+/g, ' ').trim(), max);

const clamp = (value: number): number => Math.max(0, Math.min(MAX_COUNT, Math.trunc(value)));

/** A família como identificador (minúsculas, dígitos, ponto, traço e sublinhado), para o contrato. */
export function familyOf(family: string): string {
  const clean = cut(family.toLowerCase().replace(/[^a-z0-9._-]+/g, '-'), 64).replace(/^[^a-z0-9]+/, '');
  return clean.length > 0 ? clean : 'outra';
}

/** O nome de uma parte da chave como identificador; null quando não sobra nada. */
export function partNameOf(name: string): string | null {
  const clean = cut(name.replace(/[^A-Za-z0-9_]+/g, '_').replace(/^[^A-Za-z]+/, ''), 32);
  return clean.length > 0 ? clean : null;
}

const texts = (values: readonly string[], take: number, max: number): string[] =>
  values
    .slice(0, take)
    .map((value) => oneLine(value, max))
    .filter((value) => value.length > 0);

/** Um caso da lista como vai à IA: o resumo que a lista já mostra, com teto em tudo. */
export function triageCaseOf(summary: CaseSummary, ref: string): TriageAiCase {
  return {
    ref,
    queue: summary.queue,
    family: familyOf(summary.family),
    title: oneLine(summary.title, 200) || 'Caso',
    keyParts: summary.keyParts.slice(0, LIMITS.keyParts).flatMap((part) => {
      const name = partNameOf(part.name);
      return name === null ? [] : [{ name, value: oneLine(part.value, LIMITS.keyValue) }];
    }),
    sources: [...summary.sources],
    severity: summary.severity,
    protected: summary.protected,
    pending: {
      critical: clamp(summary.pending.critical),
      high: clamp(summary.pending.high),
      medium: clamp(summary.pending.medium),
      low: clamp(summary.pending.low),
    },
    investigating: clamp(summary.counts.investigating),
    total: clamp(summary.counts.total),
    inIncident: clamp(summary.counts.incident),
    recurrence: clamp(summary.recurrence),
    recurrenceTreated: clamp(summary.recurrenceTreated ?? 0),
    firstSeenAt: summary.firstSeenAt,
    lastSeenAt: summary.lastSeenAt,
    sealed: summary.sealedAt !== null,
    accounts: texts(summary.preview.accounts, LIMITS.previews, LIMITS.previewValue),
    actors: texts(summary.preview.actors, LIMITS.previews, LIMITS.previewValue),
    ips: texts(summary.preview.ips, LIMITS.previews, LIMITS.previewValue),
    resources: texts(summary.preview.resources, LIMITS.previews, LIMITS.previewValue),
    mitreTactics: texts(summary.mitreTactics, LIMITS.tactics, 60),
  };
}

/** O caso como o cartão da proposta mostra (e a triagem em massa recebe), do que o nó leu agora. */
export function shownCaseOf(summary: CaseSummary, ref: string): TriageAiShownCase {
  const item = triageCaseOf(summary, ref);
  return {
    id: summary.id,
    ref,
    title: item.title,
    severity: item.severity,
    pending: item.pending,
    investigating: item.investigating,
    protected: item.protected,
  };
}

/** Um incidente aberto como vai à IA: a severidade, os números, as primeiras chaves e as táticas. */
export function triageIncidentOf(incident: Incident, ref: string): TriageAiIncident {
  return {
    ref,
    severity: incident.severity,
    status: incident.status,
    alerts: clamp(incident.findingCount),
    firstSeenAt: incident.firstSeenAt,
    lastSeenAt: incident.lastSeenAt,
    keys: texts(incident.keys, LIMITS.incidentKeys, LIMITS.keyValue),
    mitreTactics: texts(incident.mitreTactics, LIMITS.tactics, 60),
  };
}

const SEVERITY_RANK: Readonly<Record<FindingSeverity, number>> = { critical: 4, high: 3, medium: 2, low: 1 };

/**
 * A ordem de prioridade da lista de casos (`caseListPage`): a pior severidade pendente, os que tocam a lista de proteção,
 * o alerta mais recente e o id. Junta as filas como se fossem uma lista só.
 */
export function byPriority(a: CaseSummary, b: CaseSummary): number {
  const rank = (row: CaseSummary) => (row.severity === null ? 0 : SEVERITY_RANK[row.severity]);
  return (
    rank(b) - rank(a) ||
    Number(b.protected) - Number(a.protected) ||
    b.lastAlertAt.localeCompare(a.lastAlertAt) ||
    b.id.localeCompare(a.id)
  );
}

/** O que o nó sabe do contexto que foi à IA, para conferir as propostas e mandar as referências ao painel. */
export interface TriageState {
  /** Pela referência, na ordem do contexto. */
  cases: ReadonlyMap<string, TriageAiShownCase>;
  incidents: ReadonlyMap<string, { id: string; ref: string }>;
}

/** O estado só com o que ficou no contexto (o corte do pedido tira casos e incidentes do fim). */
export function narrowState(state: TriageState, context: TriageAiContext): TriageState {
  const pick = <T>(from: ReadonlyMap<string, T>, refs: readonly string[]) =>
    new Map(
      refs.flatMap((ref) => {
        const value = from.get(ref);
        return value === undefined ? [] : [[ref, value] as const];
      }),
    );
  return {
    cases: pick(
      state.cases,
      context.cases.map((item) => item.ref),
    ),
    incidents: pick(
      state.incidents,
      context.incidents.map((item) => item.ref),
    ),
  };
}

/** Monta o contexto e o estado, com as referências curtas (`triageRefs`), dos casos e incidentes já lidos. */
export function triageContextOf(
  cases: readonly CaseSummary[],
  activeCases: number,
  incidents: readonly Incident[],
  now: Date,
): { context: TriageAiContext; state: TriageState } {
  const caseRefs = triageRefs(
    'c',
    cases.map((item) => item.id),
  );
  const incidentRefs = triageRefs(
    'i',
    incidents.map((item) => item.id),
  );
  const refOf = (refs: ReadonlyMap<string, string>, id: string): string => {
    const ref = refs.get(id);
    if (ref === undefined) throw new Error('referência da triagem não encontrada');
    return ref;
  };
  return {
    context: {
      generatedAt: now.toISOString(),
      activeCases: clamp(activeCases),
      cases: cases.map((item) => triageCaseOf(item, refOf(caseRefs, item.id))),
      incidents: incidents.map((item) => triageIncidentOf(item, refOf(incidentRefs, item.id))),
    },
    state: {
      cases: new Map(
        cases.map((item) => {
          const ref = refOf(caseRefs, item.id);
          return [ref, shownCaseOf(item, ref)] as const;
        }),
      ),
      incidents: new Map(
        incidents.map((item) => {
          const ref = refOf(incidentRefs, item.id);
          return [ref, { id: item.id, ref }] as const;
        }),
      ),
    },
  };
}

/**
 * O contexto da triagem com IA (`triageAiContextSchema`): os casos ativos das filas de detecção e de postura (com alerta
 * pendente: fora de incidente, novo ou em análise), pela ordem de prioridade da lista e no período padrão dela, até 150;
 * e os incidentes abertos ou em análise, pela ordem da lista deles, até 30. Só o resumo que a lista já mostra, nada de
 * log bruto. Só leitura, no cliente da sessão (a lista dos casos e `prisma.scoped()`).
 */
@Injectable()
export class TriageAiContextBuilder {
  constructor(
    private readonly prisma: PrismaService,
    private readonly cases: CasesService,
  ) {}

  async build(now: Date): Promise<{ context: TriageAiContext; state: TriageState }> {
    const [queues, incidentRows] = await Promise.all([
      Promise.all(TRIAGE_QUEUES.map((queue) => this.queue(queue, now))),
      this.prisma.scoped().incident.findMany({
        where: { status: { in: [...OPEN_INCIDENTS] } },
        select: incidentSelect,
        orderBy: [{ riskScore: 'desc' }, { lastSeenAt: 'desc' }, { id: 'asc' }],
        take: LIMITS.incidents,
      }),
    ]);
    const cases = queues
      .flatMap((queue) => queue.items)
      .sort(byPriority)
      .slice(0, LIMITS.cases);
    const activeCases = queues.reduce((sum, queue) => sum + queue.total, 0);
    return triageContextOf(cases, activeCases, incidentRows.map(toIncident), now);
  }

  /** Os casos ativos de uma fila, os de maior prioridade primeiro, até o teto do contexto. */
  private async queue(queue: CaseQueueName, now: Date): Promise<{ total: number; items: CaseSummary[] }> {
    const items: CaseSummary[] = [];
    let total = 0;
    for (let page = 1; items.length < LIMITS.cases; page += 1) {
      const result = await this.cases.list(
        caseListQuerySchema.parse({
          queue,
          state: 'pending',
          sort: 'priority',
          page,
          pageSize: MAX_PAGE_SIZE,
        }),
        now,
      );
      total = result.total;
      items.push(...result.items);
      if (result.items.length < MAX_PAGE_SIZE || items.length >= total) break;
    }
    return { total, items: items.slice(0, LIMITS.cases) };
  }
}
