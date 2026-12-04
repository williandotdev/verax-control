import { createHash } from 'node:crypto';
import { BlockList, isIP } from 'node:net';
import type { FindingDraft } from '../alerts/finding-draft.js';
import { isConsoleLoginSuccess, type SeveritySignal } from '../alerts/severity-adjust.js';
import type { IpNetworkLookup } from './ip-network.js';

/**
 * Histórico do cliente, a linha de base (03/12/2026, parte 3 de 3 da triagem mais certeira): o que já foi visto nos alertas
 * de cada cliente, por tipo, para a severidade ajustada dizer "novo para este cliente". Puro, sem banco: os tipos, o que
 * cada alerta observa (já normalizado), os tetos e a janela de aprendizado. Quem lê e grava é `tenant-baseline.ts`.
 *
 * **O que se aprende é o que vira alerta.** O nó não guarda os eventos que não casam com regra nenhuma; a linha de base é
 * feita dos alertas que chegam ao `FindingStore`. "Novo" quer dizer "nunca tinha aparecido nos alertas deste cliente desde
 * que o tipo começou a aprender (e nos últimos 90 dias)", e o texto diz isso.
 *
 * | Tipo             | De onde                                                                 | Valor guardado            | Sinal                                            |
 * | ---------------- | ----------------------------------------------------------------------- | ------------------------- | ------------------------------------------------ |
 * | `login_country`  | Login no console com sucesso (CloudTrail, 100300 a 100302)              | O país do IP (`BR`)       | `first_seen_country`, fraco, eleva até alto      |
 * | `login_asn`      | O mesmo login, com a rede do IP (só com `ipNetwork`, a reputação de IP) | `AS64500`                 | `first_seen_asn`: só informa; eleva se hospedagem |
 * | `external_actor` | Alerta do CloudTrail com usuário e IP externo                           | Resumo do usuário (32 hex) | `first_seen_user`, fraco, eleva até alto         |
 * | `login_agent`    | Ataques às rotas de login pelos logs do ALB (990405 a 990407)          | Resumo do User-Agent      | `first_seen_agent`: só informa                   |
 *
 * | `waf_ja4`        | O log do WAF lido de passagem (`waf-insights/`), não os alertas           | Resumo da impressão JA4   | As regras 990702 e 990703 (não é sinal daqui)    |
 *
 * O `waf_ja4` é o único tipo que não sai dos alertas: as consultas agregadas do log do WAF trazem as impressões JA4 de
 * cada janela (só a contagem por impressão, nenhuma linha), e é a tarefa delas quem lê e grava este tipo
 * (`waf-insights/ja4-baseline.ts`), com o próprio aprendizado de 7 dias.
 *
 * **Por que fraco e no máximo até alto.** "Novo" não prova nada sozinho (viagem, troca de operadora, usuário recém-criado);
 * é contexto que pesa a favor do ataque. O User-Agent é escolhido por quem pede e nunca muda a severidade, e a rede só pesa
 * quando é de nuvem ou hospedagem (de onde vêm os logins roubados), que a reputação de IP diz.
 */

/** Os tipos aprendidos dos alertas (`observationsOf`). */
export const ALERT_BASELINE_KINDS = ['login_country', 'login_asn', 'external_actor', 'login_agent'] as const;
/** Os tipos aprendidos do tráfego lido de passagem (as consultas agregadas do log do WAF). */
export const TRAFFIC_BASELINE_KINDS = ['waf_ja4'] as const;
export const BASELINE_KINDS = [...ALERT_BASELINE_KINDS, ...TRAFFIC_BASELINE_KINDS] as const;
export type BaselineKind = (typeof BASELINE_KINDS)[number];

/** Até quantos valores um cliente guarda de cada tipo. Cheio, o valor desconhecido não é gravado nem dito novo. */
export const BASELINE_CAPS: Readonly<Record<BaselineKind, number>> = {
  // Os países são uns 250.
  login_country: 300,
  login_asn: 2_000,
  external_actor: 5_000,
  login_agent: 2_000,
  // Os navegadores mudam de impressão a cada versão, e quem ataca troca de impressão em minutos.
  waf_ja4: 20_000,
};

/** Nada de um tipo é "novo" antes de tantos dias da primeira observação dele no cliente (pelo relógio do servidor). */
export const BASELINE_LEARNING_DAYS = 14;
/**
 * O valor que não é visto há tanto tempo sai no expurgo, e o tipo parado há tanto tempo também (e recomeça a aprender). É o
 * menor prazo de histórico de um plano: a linha de base nunca lembra mais do que os alertas de onde ela saiu.
 */
export const BASELINE_RETENTION_DAYS = 90;
/** A última vez visto (do valor e do tipo) é gravada no máximo uma vez por este intervalo. */
export const BASELINE_TOUCH_MS = 60 * 60 * 1000;

const DAY_MS = 24 * 60 * 60 * 1000;

/** O tipo já passou do aprendizado? */
export function learned(startedAt: Date, now: Date): boolean {
  return now.getTime() - startedAt.getTime() >= BASELINE_LEARNING_DAYS * DAY_MS;
}

/** O que um alerta observa: o tipo, o valor normalizado (o que vai para o banco) e o sinal, se o valor for novo. */
export interface Observation {
  kind: BaselineKind;
  value: string;
  signal: SeveritySignal;
}

/** O país do IP (ISO 3166-1 alfa-2) ou null; a tabela embutida (`geo/ip-country.ts`). */
export type CountryOf = (ip: string) => string | null;

export interface ObserveLookups {
  countryOf?: CountryOf | null;
  ipNetwork?: IpNetworkLookup | undefined;
}

/** O valor que cabe no banco (CHECK): letras e algarismos, de 2 a 64. */
const VALUE = /^[A-Za-z0-9]{2,64}$/;

/** Resumo com o cliente e o tipo: o mesmo usuário em dois clientes dá dois valores, e nenhum dá para comparar. */
export function baselineDigest(tenantId: string, kind: BaselineKind, text: string): string {
  return createHash('sha256').update(`${tenantId}\n${kind}\n${text}`, 'utf8').digest('hex').slice(0, 32);
}

// ---------------------------------------------------------------------------------------------------
// IP externo
// ---------------------------------------------------------------------------------------------------

const SPECIAL = new BlockList();
for (const [base, bits] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
] as const) {
  SPECIAL.addSubnet(base, bits, 'ipv4');
}
for (const [base, bits] of [
  ['::', 127],
  ['fc00::', 7],
  ['fe80::', 10],
  ['ff00::', 8],
] as const) {
  SPECIAL.addSubnet(base, bits, 'ipv6');
}

/**
 * O IP é da internet (nem privado, nem de loopback, link-local, CGNAT ou multicast)? O `sourceIPAddress` do CloudTrail também
 * traz nomes de serviço (`ec2.amazonaws.com`) e `AWS Internal`: não são IP, e não são externos.
 */
export function isExternalIp(ip: string | null): ip is string {
  if (ip === null) return false;
  const family = isIP(ip);
  if (family === 0) return false;
  if (family === 4) return !SPECIAL.check(ip, 'ipv4');
  // O IPv4 mapeado (`::ffff:a.b.c.d`) vale pelo IPv4.
  const mapped = ip.toLowerCase().startsWith('::ffff:') ? ip.slice('::ffff:'.length) : '';
  if (isIP(mapped) === 4) return isExternalIp(mapped);
  return !SPECIAL.check(ip, 'ipv6');
}

// ---------------------------------------------------------------------------------------------------
// Normalização
// ---------------------------------------------------------------------------------------------------

/**
 * O usuário, sem o nome da sessão: `arn:aws:sts::<conta>:assumed-role/<papel>/<sessão>` vira o papel (cada sessão tem um
 * nome, e todo papel assumido seria "novo"). O resto fica como veio (o ARN do usuário, da raiz, o nome).
 */
export function normalizeActor(user: string): string {
  const trimmed = user.trim();
  const role = /^(arn:[a-z-]{1,16}:sts::\d{12}:assumed-role\/[^/\s]{1,128})\/.+$/.exec(trimmed);
  return role?.[1] ?? trimmed;
}

/**
 * O User-Agent sem as versões: minúsculo, cada sequência de algarismos vira `0` e os espaços se juntam (o navegador que se
 * atualiza não vira "novo" todo mês). Sem amostra, as famílias reconhecidas, em ordem.
 */
export function normalizeAgent(sample: string | null, families: readonly string[]): string | null {
  if (sample !== null) {
    const text = sample.toLowerCase().replace(/\d+/g, '0').replace(/\s+/g, ' ').trim();
    if (text.length > 0) return `ua:${text}`;
  }
  if (families.length === 0) return null;
  return `families:${[...families].sort().join(',')}`;
}

// ---------------------------------------------------------------------------------------------------
// O que cada alerta observa
// ---------------------------------------------------------------------------------------------------

/** As regras dos ataques às rotas de login pelos logs do ALB. */
export const LOGIN_ROUTE_RULES: ReadonlySet<string> = new Set(['990405', '990406', '990407']);
const COUNTRY = /^[A-Z]{2}$/;

/** A consulta que lança vale como "não sei". */
function safely<T>(lookup: () => T | null): T | null {
  try {
    return lookup();
  } catch {
    return null;
  }
}

function loginObservations(ip: string, lookups: ObserveLookups): Observation[] {
  const observations: Observation[] = [];
  const country = safely(() => lookups.countryOf?.(ip) ?? null);
  // `ZZ` é "sem país" na contagem do tráfego.
  if (country !== null && COUNTRY.test(country) && country !== 'ZZ') {
    observations.push({
      kind: 'login_country',
      value: country,
      signal: {
        code: 'first_seen_country',
        direction: 'up',
        strength: 'weak',
        text: `Primeiro login no console deste cliente vindo deste país (${country}).`,
      },
    });
  }
  const network = safely(() => lookups.ipNetwork?.(ip) ?? null);
  if (network !== null && Number.isSafeInteger(network.asn) && network.asn > 0 && network.asn < 2 ** 32) {
    const hosting = network.network === 'hosting';
    observations.push({
      kind: 'login_asn',
      value: `AS${network.asn}`,
      signal: {
        code: 'first_seen_asn',
        // Só a rede de nuvem ou hospedagem pesa: a residencial e a móvel mudam com a operadora.
        direction: hosting ? 'up' : 'info',
        strength: 'weak',
        text: hosting
          ? `Primeiro login no console deste cliente vindo desta rede de nuvem ou hospedagem (AS${network.asn}).`
          : `Primeiro login no console deste cliente vindo desta rede (AS${network.asn}).`,
      },
    });
  }
  return observations;
}

/**
 * O que o alerta observa, já normalizado e no formato do banco. Nunca lança: o que não dá para observar fica de fora.
 * Os textos só levam o país e o número da rede (que vêm das tabelas do nó, e não do evento).
 */
export function observationsOf(draft: FindingDraft, lookups: ObserveLookups = {}): Observation[] {
  const observations: Observation[] = [];
  const ip = draft.sourceIp;
  if (isConsoleLoginSuccess(draft) && isExternalIp(ip)) {
    observations.push(...loginObservations(ip, lookups));
  }
  if (
    draft.logSource === 'cloudtrail' &&
    draft.actorUser !== null &&
    draft.actorUser.trim().length > 0 &&
    draft.actorType !== 'AWSService' &&
    isExternalIp(ip)
  ) {
    observations.push({
      kind: 'external_actor',
      value: baselineDigest(draft.tenantId, 'external_actor', normalizeActor(draft.actorUser)),
      signal: {
        code: 'first_seen_user',
        direction: 'up',
        strength: 'weak',
        text: 'Primeira vez que este usuário aparece agindo de um IP externo nos alertas deste cliente.',
      },
    });
  }
  if (
    draft.logSource === 'alb' &&
    draft.evidence !== undefined &&
    draft.evidence.version === 1 &&
    LOGIN_ROUTE_RULES.has(draft.ruleId)
  ) {
    const { sample, families } = draft.evidence.userAgents;
    const agent = normalizeAgent(sample, families);
    if (agent !== null) {
      observations.push({
        kind: 'login_agent',
        value: baselineDigest(draft.tenantId, 'login_agent', agent),
        signal: {
          code: 'first_seen_agent',
          // O User-Agent é escolhido por quem pede: só informa.
          direction: 'info',
          strength: 'weak',
          text: 'Primeira vez que este User-Agent aparece numa rota de login deste cliente.',
        },
      });
    }
  }
  return observations.filter((observation) => VALUE.test(observation.value));
}
