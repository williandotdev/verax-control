/**
 * Os degraus automáticos do bloqueio no WAF (3: desafio; 4: bloqueio), só o motor, puro e desligado: nenhuma tarefa o
 * chama ainda (o desenho está em `docs/ARQUITETURA.md`, "Degraus automáticos (3 e 4)"). A decisão por regra de detecção,
 * o disjuntor, o canário e a promoção de degrau, cada um testado sozinho.
 */

export const WAF_AUTOMATION_MODES = ['off', 'shadow', 'challenge', 'block'] as const;
export type WafAutomationMode = (typeof WAF_AUTOMATION_MODES)[number];

/**
 * As regras de detecção que podem sair da sombra: alta confiança e um IP único por trás. Hoje, só a força bruta por IP
 * numa rota de login (`990405`). Uma regra nova entra por PR, com o motivo.
 */
export const AUTOMATION_ELIGIBLE_RULES: ReadonlySet<string> = new Set(['990405']);

/** O limiar do automático: o dobro do limiar do alerta (a contagem da evidência dividida pelo limiar da regra). */
export const AUTOMATION_THRESHOLD_FACTOR = 2;

export const WAF_AUTOMATION_DEFAULTS = {
  /** Ações automáticas por hora por cliente acima das quais o disjuntor abre. */
  maxPerHour: 20,
  /** Queda das respostas 2xx (em fração) que desfaz a leva e abre o disjuntor. */
  canaryDrop: 0.3,
  /** Requisições mínimas na janela anterior para o canário valer. */
  canaryMinRequests: 200,
  /** Dias no degrau anterior sem falso positivo para a promoção poder ser pedida. */
  promotionDays: 7,
  /** O prazo máximo de uma entrada automática. */
  maxMinutes: 60,
} as const;

export type AutomationVerdict =
  | { action: 'none'; reason: 'off' }
  | {
      action: 'shadow';
      reason: 'shadow' | 'not_eligible' | 'below_threshold' | 'shared' | 'no_canary' | 'guards';
    }
  | { action: 'refused'; reason: 'breaker_open' | 'breaker_tripped' }
  | { action: 'challenge' | 'block'; reason: 'automatic' };

export interface AutomationInput {
  mode: WafAutomationMode;
  ruleId: string;
  /** A contagem da evidência (tentativas de login) e o limiar do alerta da regra. */
  attempts: number;
  threshold: number;
  /** O cliente é direto (não CDN, não proxy): o IP é o de quem ataca. */
  directClient: boolean;
  /** As travas do degrau 2 passaram (sem o sinal de compartilhado). */
  guardsPass: boolean;
  sharedSuspected: boolean;
  /** Há dados do ALB do cliente para o canário. */
  canaryAvailable: boolean;
}

/**
 * O que o automático faria com um alerta. A ordem das recusas: desligado; sombra pedida; não elegível, abaixo do
 * limiar, IP compartilhado, travas ou sem canário (tudo isso vira sombra, "teria bloqueado"); o disjuntor por último
 * (quem chama passa o disjuntor, que conta a ação).
 */
export function decideAutomation(
  input: AutomationInput,
  breaker: CircuitBreaker,
  now: Date,
): AutomationVerdict {
  if (input.mode === 'off') return { action: 'none', reason: 'off' };
  if (input.mode === 'shadow') return { action: 'shadow', reason: 'shadow' };
  if (!AUTOMATION_ELIGIBLE_RULES.has(input.ruleId) || !input.directClient) {
    return { action: 'shadow', reason: 'not_eligible' };
  }
  if (input.threshold <= 0 || input.attempts < input.threshold * AUTOMATION_THRESHOLD_FACTOR) {
    return { action: 'shadow', reason: 'below_threshold' };
  }
  if (input.sharedSuspected) return { action: 'shadow', reason: 'shared' };
  if (!input.guardsPass) return { action: 'shadow', reason: 'guards' };
  if (!input.canaryAvailable) return { action: 'shadow', reason: 'no_canary' };
  const admitted = breaker.admit(now);
  if (admitted === 'open') return { action: 'refused', reason: 'breaker_open' };
  if (admitted === 'tripped') return { action: 'refused', reason: 'breaker_tripped' };
  return { action: input.mode, reason: 'automatic' };
}

/**
 * O disjuntor por cliente: no máximo `maxPerHour` ações automáticas numa janela deslizante de 1 h. A que passaria do
 * teto abre o disjuntor (`tripped`), e daí em diante tudo é recusado (`open`) até `reset`, que é ação humana.
 */
export class CircuitBreaker {
  #actions: number[] = [];
  #openedAt: Date | null;

  constructor(
    private readonly maxPerHour: number = WAF_AUTOMATION_DEFAULTS.maxPerHour,
    { openedAt = null, recent = [] }: { openedAt?: Date | null; recent?: readonly Date[] } = {},
  ) {
    if (!Number.isInteger(maxPerHour) || maxPerHour < 1) throw new RangeError('teto do disjuntor inválido');
    this.#openedAt = openedAt;
    this.#actions = recent.map((date) => date.getTime());
  }

  get openedAt(): Date | null {
    return this.#openedAt;
  }

  admit(now: Date): 'admitted' | 'tripped' | 'open' {
    if (this.#openedAt !== null) return 'open';
    const since = now.getTime() - 60 * 60 * 1000;
    this.#actions = this.#actions.filter((at) => at > since);
    if (this.#actions.length >= this.maxPerHour) {
      this.#openedAt = now;
      return 'tripped';
    }
    this.#actions.push(now.getTime());
    return 'admitted';
  }

  /** Só por ação humana (quem aprova bloqueios), registrada na auditoria por quem chama. */
  reset(): void {
    this.#openedAt = null;
    this.#actions = [];
  }

  /** Abre por fora (o canário). */
  trip(now: Date): void {
    this.#openedAt ??= now;
  }
}

export interface TrafficWindow {
  requests: number;
  /** Respostas 2xx (requisições menos 4xx e 5xx; o ALB conta o 3xx junto). */
  ok: number;
}

/**
 * O canário de uma leva automática: as respostas 2xx da janela depois da leva contra as da janela anterior do mesmo
 * tamanho. Sem volume na janela anterior, não decide (`insufficient`): o automático volta para a sombra.
 */
export function canaryVerdict(
  before: TrafficWindow,
  after: TrafficWindow,
  {
    maxDrop = WAF_AUTOMATION_DEFAULTS.canaryDrop,
    minRequests = WAF_AUTOMATION_DEFAULTS.canaryMinRequests,
  } = {},
): { verdict: 'healthy' | 'rollback' | 'insufficient'; drop: number } {
  if (before.requests < minRequests || before.ok <= 0) return { verdict: 'insufficient', drop: 0 };
  const drop = Math.max(0, (before.ok - after.ok) / before.ok);
  return { verdict: drop > maxDrop ? 'rollback' : 'healthy', drop };
}

export interface StepHistory {
  /** Desde quando a regra está no degrau atual. */
  since: Date;
  /** Entradas do degrau desfeitas por pessoa como falso positivo. */
  falsePositives: number;
  /** Levas desfeitas pelo canário. */
  canaryRollbacks: number;
  /** Aberturas do disjuntor. */
  breakerTrips: number;
}

/**
 * Se a regra pode ser promovida ao degrau seguinte: `promotionDays` dias no atual sem falso positivo, sem canário e
 * sem disjuntor. A promoção em si é sempre ação humana; isto só diz se o botão aparece e mostra a métrica.
 */
export function promotionStatus(
  history: StepHistory,
  now: Date,
  days: number = WAF_AUTOMATION_DEFAULTS.promotionDays,
): { eligible: boolean; daysInStep: number; blockers: string[] } {
  const daysInStep = Math.floor((now.getTime() - history.since.getTime()) / (24 * 60 * 60 * 1000));
  const blockers: string[] = [];
  if (daysInStep < days) blockers.push(`${daysInStep} de ${days} dias no degrau`);
  if (history.falsePositives > 0) blockers.push(`${history.falsePositives} falso(s) positivo(s)`);
  if (history.canaryRollbacks > 0)
    blockers.push(`${history.canaryRollbacks} leva(s) desfeita(s) pelo canário`);
  if (history.breakerTrips > 0) blockers.push(`${history.breakerTrips} abertura(s) do disjuntor`);
  return { eligible: blockers.length === 0, daysInStep, blockers };
}

/** O degrau seguinte de um modo (a ordem da promoção). */
export function nextMode(mode: WafAutomationMode): WafAutomationMode | null {
  const index = WAF_AUTOMATION_MODES.indexOf(mode);
  return WAF_AUTOMATION_MODES[index + 1] ?? null;
}
