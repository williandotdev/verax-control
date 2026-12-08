import {
  compareSeverity,
  type FindingSeverity,
  type FindingSource,
  MAX_SEVERITY_REASON_TEXT,
  MAX_SEVERITY_REASONS,
  type SeverityReason,
  type SeveritySignalCode,
  type SeveritySignalDirection,
} from '@verax/shared';
import type { FindingDraft } from './finding-draft.js';

/**
 * Severidade ajustada pelo desfecho (03/12/2026). A regra diz o que aconteceu; o desfecho diz se deu certo: o WAF que barrou
 * a requisição, o grupo de segurança que rejeitou as conexões e a aplicação que respondeu 403 a tudo rebaixam; o login que
 * deu certo depois de muitas falhas eleva. A severidade da regra continua gravada (`Finding.baseSeverity`), e cada ajuste leva
 * o motivo legível.
 *
 * **Regras do ajuste** (`adjustSeverity`):
 * - no máximo um degrau para baixo e um para cima; os dois juntos se anulam (os motivos ficam);
 * - sinal **forte** é o que o próprio evento prova (a ação do WAF no registro, o `REJECT` do flow log, os status da evidência);
 *   **fraco** é o que vem de fora do evento (o IP que já está numa lista de bloqueio);
 * - crítico só é rebaixado por sinal forte; o crítico do GuardDuty nunca, e o alto do GuardDuty só por sinal forte (a AWS
 *   já pesou o achado);
 * - sinal fraco não leva a crítico: eleva no máximo até alto;
 * - alerta que está num incidente nunca é rebaixado (uma pessoa já confirmou que é ameaça);
 * - o sinal que não pôde rebaixar fica como informação ("info"), com o mesmo texto: é fato, e a pessoa vê.
 *
 * Nada do que o atacante escolhe (caminho, User-Agent, host) entra no texto: só números, status HTTP e a ação do WAF.
 */

export interface SeveritySignal {
  code: SeveritySignalCode;
  direction: SeveritySignalDirection;
  /** Forte: o próprio evento prova. Fraco: vem de fora do evento. */
  strength: 'strong' | 'weak';
  text: string;
}

export interface AdjustContext {
  logSource: FindingSource;
  /** O alerta já está num incidente: nunca rebaixa. */
  inIncident?: boolean;
}

export interface AdjustedSeverity {
  severity: FindingSeverity;
  /** A da regra. Igual a `severity` quando nada a mudou. */
  baseSeverity: FindingSeverity;
  /** Vazio quando não há sinal nenhum. */
  reasons: SeverityReason[];
}

const ORDER: readonly FindingSeverity[] = ['low', 'medium', 'high', 'critical'];

function step(severity: FindingSeverity, delta: number): FindingSeverity {
  const index = Math.min(ORDER.length - 1, Math.max(0, ORDER.indexOf(severity) + delta));
  return ORDER[index] ?? severity;
}

/** O sinal de baixa pode rebaixar esta severidade? */
function canLower(base: FindingSeverity, signal: SeveritySignal, context: AdjustContext): boolean {
  if (context.inIncident === true) return false;
  if (base === 'low') return false;
  if (context.logSource === 'guardduty') {
    if (base === 'critical') return false;
    if (base === 'high' && signal.strength !== 'strong') return false;
  }
  return base !== 'critical' || signal.strength === 'strong';
}

/** O sinal de alta pode elevar esta severidade? */
function canRaise(base: FindingSeverity, signal: SeveritySignal): boolean {
  if (base === 'critical') return false;
  return signal.strength === 'strong' || compareSeverity(step(base, 1), 'high') <= 0;
}

const clip = (text: string): string => text.slice(0, MAX_SEVERITY_REASON_TEXT);

export function adjustSeverity(
  base: FindingSeverity,
  signals: readonly SeveritySignal[],
  context: AdjustContext,
): AdjustedSeverity {
  const reasons: SeverityReason[] = [];
  let lowered = false;
  let raised = false;
  const seen = new Set<SeveritySignalCode>();
  for (const signal of signals) {
    // Um motivo por código: o primeiro vale (os sinais chegam do mais forte para o mais fraco).
    if (seen.has(signal.code)) continue;
    seen.add(signal.code);
    let direction: SeveritySignalDirection = 'info';
    if (signal.direction === 'down' && canLower(base, signal, context)) {
      direction = 'down';
      lowered = true;
    } else if (signal.direction === 'up' && canRaise(base, signal)) {
      direction = 'up';
      raised = true;
    }
    reasons.push({ code: signal.code, direction, text: clip(signal.text) });
  }
  const delta = (raised ? 1 : 0) - (lowered ? 1 : 0);
  return {
    severity: step(base, delta),
    baseSeverity: base,
    // Os que mudaram a severidade primeiro.
    reasons: reasons
      .map((reason, index) => ({ reason, index }))
      .sort((a, b) => rank(a.reason) - rank(b.reason) || a.index - b.index)
      .map(({ reason }) => reason)
      .slice(0, MAX_SEVERITY_REASONS),
  };
}

const rank = (reason: SeverityReason): number => (reason.direction === 'info' ? 1 : 0);

// ---------------------------------------------------------------------------------------------------
// Os sinais que saem do próprio alerta, sem consulta nenhuma
// ---------------------------------------------------------------------------------------------------

/** As regras dos ataques web de um endereço só, em que "nada respondido com sucesso" é contenção. */
const WEB_CLIENT_RULES: ReadonlySet<string> = new Set(['990401', '990402', '990404']);
/** As regras de força bruta numa rota de login (de um endereço ou distribuída). */
const WEB_BRUTE_RULES: ReadonlySet<string> = new Set(['990405', '990407']);
/** As regras do Cloudflare sobre requisições já barradas ou desafiadas na borda. */
const EDGE_MITIGATED_RULES: ReadonlySet<string> = new Set(['990330', '990331', '990332', '990333']);
/** Desafios resolvidos em massa: um robô que passa pelo desafio. */
const EDGE_SOLVED_RULE = '990335';

const plural = (count: number, one: string, many: string): string =>
  `${count.toLocaleString('pt-BR')} ${count === 1 ? one : many}`;

/** A ação do WAF no evento, pelo `eventName` do alerta (`AÇÃO:regra` ou só `AÇÃO`). */
function wafAction(eventName: string | null): string | null {
  if (eventName === null) return null;
  const action = eventName.split(':', 1)[0] ?? '';
  return /^[A-Z_]{1,16}$/.test(action) ? action : null;
}

function wafSignals(draft: FindingDraft): SeveritySignal[] {
  const action = wafAction(draft.eventName);
  if (action === 'BLOCK') {
    return [
      {
        code: 'waf_blocked',
        direction: 'down',
        strength: 'strong',
        text: 'O WAF barrou a requisição (BLOCK): ela não chegou à aplicação.',
      },
    ];
  }
  if (action === 'COUNT' || action === 'ALLOW') {
    return [
      {
        code: 'waf_counted',
        direction: 'up',
        strength: 'weak',
        text: `O WAF não barrou a requisição (${action}): ela chegou à aplicação.`,
      },
    ];
  }
  return [];
}

function flowSignals(draft: FindingDraft): SeveritySignal[] {
  if (draft.eventName !== 'REJECT') return [];
  return [
    {
      code: 'network_rejected',
      direction: 'down',
      strength: 'strong',
      text: 'O grupo de segurança ou a ACL da rede rejeitou as conexões (REJECT).',
    },
  ];
}

/** Os status mais frequentes da evidência, para o texto: "403: 120, 404: 30". */
function statusText(statuses: readonly { status: string; count: number }[]): string {
  return [...statuses]
    .sort((a, b) => b.count - a.count || a.status.localeCompare(b.status))
    .slice(0, 3)
    .map(({ status, count }) => `${status}: ${count.toLocaleString('pt-BR')}`)
    .join(', ');
}

function webSignals(draft: FindingDraft): SeveritySignal[] {
  const evidence = draft.evidence;
  // Só a evidência do ALB (versão 1) tem as respostas da aplicação; a do log do WAF não.
  if (evidence === undefined || evidence.version !== 1) return [];
  const signals: SeveritySignal[] = [];
  const { counters, statuses } = evidence;
  const ok = statuses.find((entry) => entry.status === '2xx')?.count ?? 0;
  const limited = statuses.find((entry) => entry.status === '429')?.count ?? 0;
  if (WEB_CLIENT_RULES.has(draft.ruleId) && counters.requests > 0 && statuses.length > 0 && ok === 0) {
    signals.push({
      code: 'http_contained',
      direction: 'down',
      strength: 'strong',
      text: `Nenhuma das ${plural(counters.requests, 'requisição', 'requisições')} teve resposta de sucesso (${statusText(statuses)}).`,
    });
  }
  if (WEB_BRUTE_RULES.has(draft.ruleId)) {
    const attempts = Math.max(counters.attempts, 1);
    if (limited * 2 >= attempts && limited > 0) {
      signals.push({
        code: 'http_contained',
        direction: 'down',
        strength: 'strong',
        text: `A aplicação limitou as tentativas: ${plural(limited, 'resposta 429', 'respostas 429')} em ${plural(counters.attempts, 'tentativa', 'tentativas')}.`,
      });
    } else if (counters.successes > 0) {
      signals.push({
        code: 'http_answered_sensitive',
        direction: 'up',
        strength: 'weak',
        text: `${plural(counters.successes, 'tentativa teve', 'tentativas tiveram')} sucesso na rota de login durante o ataque.`,
      });
    }
  }
  if (evidence.notes.includes('held_by_waf')) {
    signals.push({
      code: 'waf_blocked',
      direction: 'info',
      strength: 'strong',
      text: 'O WAF barrou 95% ou mais das requisições; a regra já levou isso em conta no nível.',
    });
  }
  return signals;
}

function edgeSignals(draft: FindingDraft): SeveritySignal[] {
  if (EDGE_MITIGATED_RULES.has(draft.ruleId)) {
    return [
      {
        code: 'edge_mitigated',
        direction: 'down',
        strength: 'strong',
        text: 'O Cloudflare barrou ou limitou as requisições na borda: elas não chegaram à origem.',
      },
    ];
  }
  if (draft.ruleId === EDGE_SOLVED_RULE) {
    return [
      {
        code: 'edge_mitigated',
        direction: 'up',
        strength: 'weak',
        text: 'O mesmo IP resolveu os desafios do Cloudflare em massa: as requisições passaram da borda.',
      },
    ];
  }
  return [];
}

/** Os sinais de desfecho que o próprio alerta traz (a ação do WAF, o `REJECT`, os status da evidência, a borda). */
export function outcomeSignals(draft: FindingDraft): SeveritySignal[] {
  switch (draft.logSource) {
    case 'waf':
      return wafSignals(draft);
    case 'vpc_flow':
      return flowSignals(draft);
    case 'alb':
      return webSignals(draft);
    case 'cloudflare_waf':
      return edgeSignals(draft);
    default:
      return [];
  }
}

// ---------------------------------------------------------------------------------------------------
// Login depois de falhas (consulta ao banco, na gravação)
// ---------------------------------------------------------------------------------------------------

/** O login no console que vira alerta (root, root sem MFA, sem MFA): é o sucesso. */
export const CONSOLE_LOGIN_SUCCESS_RULES: readonly string[] = ['100300', '100301', '100302'];
/** O login no console com falha (80254) e a rajada deles (80255, 6 em 6 min). */
export const CONSOLE_LOGIN_FAILURE_RULE = '80254';
export const CONSOLE_LOGIN_BURST_RULE = '80255';
/** Até quanto tempo antes do sucesso as falhas contam, e a partir de quantas o sucesso eleva. */
export const LOGIN_FAILURE_WINDOW_MS = 60 * 60 * 1000;
export const LOGIN_FAILURES_TO_RAISE = 3;

/** O alerta é um login no console com sucesso, com IP, que pode ter vindo depois de falhas? */
export function isConsoleLoginSuccess(
  draft: Pick<FindingDraft, 'ruleId' | 'sourceIp' | 'logSource'>,
): boolean {
  return (
    draft.logSource === 'cloudtrail' &&
    draft.sourceIp !== null &&
    CONSOLE_LOGIN_SUCCESS_RULES.includes(draft.ruleId)
  );
}

/** O sinal do login depois de falhas, pelas contagens lidas do banco; null se não chega ao limite. */
export function loginAfterFailuresSignal(failures: number, bursts: number): SeveritySignal | null {
  if (failures < LOGIN_FAILURES_TO_RAISE && bursts === 0) return null;
  const text =
    failures >= LOGIN_FAILURES_TO_RAISE
      ? `Login no console depois de ${plural(failures, 'falha', 'falhas')} do mesmo IP na última hora.`
      : 'Login no console depois de uma rajada de falhas do mesmo IP na última hora.';
  return { code: 'login_after_failures', direction: 'up', strength: 'strong', text };
}
