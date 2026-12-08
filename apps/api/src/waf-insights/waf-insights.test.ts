import {
  GetLogEventsCommand,
  GetQueryResultsCommand,
  StartQueryCommand,
  StopQueryCommand,
} from '@aws-sdk/client-cloudwatch-logs';
import { findingEvidenceSchema, findingHasOwnEvidence, WAF_INSIGHTS_RULE_IDS } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { MAX_EVIDENCE_BYTES } from '../weblogs/evidence.js';
import { evidenceBytes } from '../alerts/finding-evidence.js';
import {
  detectWafWindow,
  type DetectionInput,
  isEstablished,
  isNewJa4,
  type Ja4Knowledge,
  type Ja4Seen,
  routeInfo,
  WAF_THRESHOLDS,
} from './detections.js';
import { toWafFindingDraft, wafFindingKey } from './draft.js';
import { wafEvidenceSchema } from './evidence.js';
import {
  assertInsightsCommand,
  InsightsCommandRefused,
  InsightsQueryError,
  insightsClient,
  type LogsSender,
  runInsightsQuery,
} from './insights-client.js';
import {
  ATTACK_LABEL,
  ja4Query,
  queryRange,
  REPUTATION_LABEL,
  RID_PATTERN,
  ROUTE_MASKS,
  routesQuery,
  WAF_WINDOW_MS,
} from './queries.js';
import {
  insightsTime,
  type Ja4Row,
  parseJa4Row,
  parseRouteRow,
  type ResultField,
  type RouteRow,
} from './rows.js';
import { WAF_INSIGHTS_RULES } from './rules.js';

const FROM = Date.parse('2026-12-04T15:00:00.000Z');
const TO = FROM + WAF_WINDOW_MS;
const NOW = TO + 10 * 60 * 1000;
const JA4_A = 't13d1516h2_8daaf6152771_02713d6af862';
const JA4_B = 't13d1517h2_8daaf6152771_b0da82dd1658';
const JA4_C = 't12i0909h1_76e208dd3e22_ed8a5a6b3e4f';
const at = (minute: number): number => FROM + minute * 60_000;

function ja4Row(overrides: Partial<Ja4Row> = {}): Ja4Row {
  return {
    ja4: JA4_A,
    requests: 10,
    allowed: 10,
    clients: 5,
    agents: 1,
    countries: 1,
    firstMs: at(0),
    lastMs: at(4),
    ipSample: '203.0.113.10',
    uaSample: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0',
    ...overrides,
  };
}

function routeRow(overrides: Partial<RouteRow> = {}): RouteRow {
  return {
    ja4: JA4_B,
    route: '/api/v1/orders',
    action: 'allow',
    agent: 'python-requests',
    managed: null,
    requests: 30,
    clients: 30,
    identifiers: 0,
    firstMs: at(1),
    lastMs: at(3),
    ipSample: '198.51.100.7',
    uaSample: 'python-requests/2.31.0',
    ...overrides,
  };
}

/** A linha de base: as impressões conhecidas e se ainda aprende. */
function knowledge(seen: Record<string, Ja4Seen> = {}, learning = false): Ja4Knowledge {
  return { learning, seen: (ja4) => seen[ja4] ?? null };
}

const ESTABLISHED: Ja4Seen = {
  firstSeenAt: new Date(NOW - 20 * 24 * 3_600_000),
  lastSeenAt: new Date(NOW - 3_600_000),
  seenHours: 400,
};

function input(overrides: Partial<DetectionInput> = {}): DetectionInput {
  return {
    window: { fromMs: FROM, toMs: TO },
    ja4Rows: [],
    ja4Truncated: false,
    routeRows: [],
    routesTruncated: false,
    knowledge: knowledge(),
    iocs: [],
    nowMs: NOW,
    ...overrides,
  };
}

const rulesOf = (data: DetectionInput) => detectWafWindow(data).hits.map((hit) => hit.rule);

describe('as consultas do log do WAF', () => {
  const window = { fromMs: FROM, toMs: TO };

  it('só agregam: stats com teto de linhas, a janela exata e nenhum campo de cabeçalho além do User-Agent', () => {
    for (const query of [ja4Query(window), routesQuery(window)]) {
      expect(query).toContain(`filter toMillis(@timestamp) >= ${FROM} and toMillis(@timestamp) < ${TO}`);
      expect(query).toMatch(/\| stats /);
      expect(query).toMatch(/\| limit \d+$/);
      // Nada que devolva a linha: nem o @message, nem a query, nem o corpo, nem os outros cabeçalhos.
      expect(query).not.toMatch(/display|@ptr|httpRequest\.args|requestBody|fields @message/);
      expect(query).not.toMatch(/[Cc]ookie|[Aa]uthorization/);
    }
    expect(ja4Query(window)).toContain('by ja4');
    expect(routesQuery(window)).toContain('by ja4, route, action, agent, rule');
  });

  it('a rota sai mascarada da própria consulta: o identificador vira 0', () => {
    expect(routesQuery(window)).toContain('regexReplace(');
    expect(routesQuery(window)).toContain('"/[0-9]+/", "/0/"');
    for (const [pattern] of ROUTE_MASKS) expect(routesQuery(window)).toContain(`"${pattern}"`);
  });

  /** Um padrão das consultas como regex do JavaScript, para conferir contra linhas de exemplo. */
  const compile = (pattern: string, flags?: string): RegExp =>
    // eslint-disable-next-line security/detect-non-literal-regexp -- os padrões fixos de `queries.ts`, não da requisição
    new RegExp(pattern, flags);
  /** A máscara da consulta, aplicada como o Insights (`regexReplace` troca todas as ocorrências). */
  const mask = (path: string): string =>
    ROUTE_MASKS.reduce(
      (text, [pattern, replacement]) => text.replace(compile(pattern, 'g'), replacement),
      path,
    );
  const rid = (path: string): string | null => compile(RID_PATTERN).exec(path)?.groups?.['rid'] ?? null;

  it('a máscara e o identificador contado andam juntos: número, UUID, ObjectId e ULID', () => {
    const objectId = '507f1f77bcf86cd799439011';
    const ulid = '01arz3ndektsv4rrffq69g5fav';
    const uuid = '3f2504e0-4f89-11d3-9a0c-0305e82c3301';
    for (const [path, id] of [
      [`/api/users/${objectId}/statement`, objectId],
      [`/api/orders/${ulid}`, ulid],
      [`/api/wallet/${uuid}/balance`, uuid],
      ['/api/v2/accounts/12345/balance', '12345'],
    ] as const) {
      expect(rid(path), path).toBe(id);
      expect(mask(path), path).not.toContain(id);
      expect(routeInfo(mask(path)).parametrized, path).toBe(true);
    }
    // O número só como segmento inteiro: a palavra que começa com algarismo fica.
    expect(mask('/api/2fa/verify')).toBe('/api/2fa/verify');
    expect(routeInfo(mask('/api/2fa/verify')).kind).toBe('auth');
    // A palavra longa da rota não é identificador contado (a máscara a troca, mas a enumeração não a conta).
    expect(rid('/api/notification-preferences-settings/list')).toBeNull();
    expect(rid('/api/v1/events')).toBeNull();
  });

  it('o rótulo de ataque vale mesmo depois de um rótulo ruidoso ou de reputação na mesma requisição', () => {
    const attack = compile(`"name":"awswaf:managed:aws:(?<attack>${ATTACK_LABEL})"`);
    const reputation = compile(`"name":"awswaf:managed:aws:(?<reputation>${REPUTATION_LABEL})"`);
    /** Os rótulos como o WAF os grava no log (exemplos da documentação da AWS). */
    const message = (...labels: string[]) =>
      `{"action":"ALLOW","labels":[${labels.map((name) => `{"name":"awswaf:managed:aws:${name}"}`).join(',')}]}`;
    const both = message(
      'amazon-ip-reputation-list:AWSManagedIPReputationList',
      'core-rule-set:NoUserAgent_Header',
      'core-rule-set:SizeRestrictions_Body',
      'sql-database:SQLi_Body',
    );
    expect(attack.exec(both)?.groups?.['attack']).toBe('sql-database:SQLi_Body');
    expect(reputation.exec(both)?.groups?.['reputation']).toBe(
      'amazon-ip-reputation-list:AWSManagedIPReputationList',
    );
    // As ruidosas do conjunto básico não são de ataque; as de ataque dele, sim.
    expect(attack.exec(message('core-rule-set:NoUserAgent_Header'))).toBeNull();
    expect(attack.exec(message('core-rule-set:SizeRestrictions_QueryString'))).toBeNull();
    expect(attack.exec(message('core-rule-set:CrossSiteScripting_QueryArguments'))?.groups?.['attack']).toBe(
      'core-rule-set:CrossSiteScripting_QueryArguments',
    );
    expect(routesQuery(window)).toContain('coalesce(attack, reputation, "-") as rule');
  });

  it('o intervalo da chamada cobre a janela inteira, em segundos; janela inválida é recusada', () => {
    expect(queryRange({ fromMs: FROM, toMs: TO })).toEqual({ startTime: FROM / 1000, endTime: TO / 1000 });
    expect(queryRange({ fromMs: FROM + 1, toMs: TO + 1 })).toEqual({
      startTime: FROM / 1000,
      endTime: TO / 1000 + 1,
    });
    expect(() => ja4Query({ fromMs: TO, toMs: FROM })).toThrow(RangeError);
    expect(() => ja4Query({ fromMs: Number.NaN, toMs: TO })).toThrow(RangeError);
  });
});

describe('as linhas do resultado', () => {
  const field = (pairs: Record<string, string>): ResultField[] =>
    Object.entries(pairs).map(([name, value]) => ({ field: name, value }));

  it('o horário do Insights, em UTC', () => {
    expect(insightsTime('2026-12-04 15:00:00.123')).toBe(Date.parse('2026-12-04T15:00:00.123Z'));
    expect(insightsTime('2026-12-04 15:00:00')).toBe(Date.parse('2026-12-04T15:00:00Z'));
    expect(insightsTime('2026-12-04 15:00:00123')).toBeNull();
    expect(insightsTime('ontem')).toBeNull();
    expect(insightsTime(undefined)).toBeNull();
  });

  it('a linha das impressões: o que está fora do formato sai', () => {
    const row = parseJa4Row(
      field({
        ja4: JA4_A.toUpperCase(),
        requests: '12',
        allowed_requests: '13.0',
        clients: '7',
        agents: 'x',
        first_at: '2026-12-04 15:01:00.000',
        last_at: '2026-12-04 15:02:00.000',
        ip_sample: '203.0.113.9',
        ua_sample: 'curl/8.4.0\u0000',
        '@ptr': 'abc',
      }),
    );
    expect(row).toMatchObject({ ja4: JA4_A, requests: 12, allowed: 12, clients: 7, agents: 0 });
    expect(row?.uaSample).toBe('curl/8.4.0');
    expect(
      parseJa4Row(
        field({
          ja4: 'não é ja4',
          requests: '1',
          first_at: '2026-12-04 15:01:00',
          last_at: '2026-12-04 15:01:00',
        }),
      ),
    ).toBeNull();
    expect(
      parseJa4Row(
        field({ ja4: JA4_A, requests: '0', first_at: '2026-12-04 15:01:00', last_at: '2026-12-04 15:01:00' }),
      ),
    ).toBeNull();
  });

  it('a linha das rotas: endereço que não é IP, ação e regra fora do formato', () => {
    const row = parseRouteRow(
      field({
        ja4: '-',
        route: '/api/users/0',
        action: 'ALLOW',
        agent: '-',
        rule: 'sql-database:SQLi_QueryArguments',
        requests: '3',
        clients: '1',
        identifiers: '3',
        first_at: '2026-12-04 15:01:00',
        last_at: '2026-12-04 15:00:00',
        ip_sample: '<script>',
      }),
    );
    expect(row).toMatchObject({
      ja4: null,
      action: 'allow',
      agent: null,
      managed: 'sql-database:SQLi_QueryArguments',
      ipSample: null,
      firstMs: Date.parse('2026-12-04T15:00:00Z'),
    });
    expect(
      parseRouteRow(
        field({
          route: 'api',
          requests: '1',
          first_at: '2026-12-04 15:00:00',
          last_at: '2026-12-04 15:00:00',
        }),
      ),
    ).toBeNull();
    expect(
      parseRouteRow(
        field({
          route: '/x',
          action: 'DROP',
          rule: 'x y',
          requests: '1',
          first_at: '2026-12-04 15:00:00',
          last_at: '2026-12-04 15:00:00',
        }),
      ),
    ).toMatchObject({ action: 'other', managed: null });
  });
});

/** A falha de uma consulta (o teste falha se ela der certo). */
async function failureOf(promise: Promise<unknown>): Promise<InsightsQueryError> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof InsightsQueryError) return error;
    throw error;
  }
  throw new Error('a consulta não falhou');
}

describe('o cliente das consultas', () => {
  /** Um CloudWatch Logs falso: as respostas em ordem, e os comandos que chegaram. */
  function fakeLogs(responses: ((command: unknown) => unknown)[]) {
    const sent: unknown[] = [];
    const client = {
      send: (command: unknown) => {
        sent.push(command);
        const next = responses.shift();
        if (next === undefined) return Promise.reject(new Error('sem resposta'));
        try {
          return Promise.resolve(next(command));
        } catch (error) {
          return Promise.reject(error instanceof Error ? error : new Error(String(error)));
        }
      },
    } as unknown as LogsSender;
    return { client, sent };
  }
  const awsError = (name: string) => Object.assign(new Error(name), { name });
  const noSleep = () => Promise.resolve();
  const request = { logGroup: 'aws-waf-logs-loja', startTime: 1, endTime: 2, queryString: 'stats count(*)' };

  it('a trava só deixa passar as chamadas das consultas', () => {
    expect(() =>
      assertInsightsCommand(new StartQueryCommand({ queryString: 'x', startTime: 1, endTime: 2 })),
    ).not.toThrow();
    expect(() => assertInsightsCommand(new GetQueryResultsCommand({ queryId: 'q' }))).not.toThrow();
    expect(() => assertInsightsCommand(new StopQueryCommand({ queryId: 'q' }))).not.toThrow();
    expect(() => assertInsightsCommand(new GetLogEventsCommand({ logStreamName: 's' }))).toThrow(
      InsightsCommandRefused,
    );
    const { client, sent } = fakeLogs([]);
    const guarded = insightsClient(client, new AbortController().signal);
    expect(() => guarded.send(new GetLogEventsCommand({ logStreamName: 's' }) as never)).toThrow(
      InsightsCommandRefused,
    );
    expect(sent).toHaveLength(0);
  });

  it('espera o resultado e devolve as linhas e o volume varrido', async () => {
    const { client, sent } = fakeLogs([
      () => ({ queryId: 'q-1' }),
      () => ({ status: 'Running', statistics: { bytesScanned: 10 } }),
      () => ({
        status: 'Complete',
        statistics: { bytesScanned: 2048, recordsScanned: 30 },
        results: [[{ field: 'ja4', value: JA4_A }]],
      }),
    ]);
    const seen = { started: 0, bytes: [] as number[] };
    const result = await runInsightsQuery(client, request, {
      signal: new AbortController().signal,
      sleep: noSleep,
      meter: {
        started: () => {
          seen.started += 1;
        },
        scanned: (statistics) => seen.bytes.push(statistics.bytesScanned),
      },
    });
    expect(seen).toEqual({ started: 1, bytes: [10, 2048] });
    expect(result).toEqual({
      rows: [[{ field: 'ja4', value: JA4_A }]],
      statistics: { bytesScanned: 2048, recordsScanned: 30 },
    });
    expect((sent[0] as StartQueryCommand).input).toEqual({
      logGroupNames: ['aws-waf-logs-loja'],
      startTime: 1,
      endTime: 2,
      queryString: 'stats count(*)',
    });
  });

  it('cada recusa vira o código dela', async () => {
    const cases: [string, string][] = [
      ['AccessDeniedException', 'denied'],
      ['ResourceNotFoundException', 'missing'],
      ['LimitExceededException', 'throttled'],
      ['MalformedQueryException', 'rejected'],
      ['InternalServerError', 'failed'],
    ];
    for (const [name, failure] of cases) {
      const { client } = fakeLogs([
        () => {
          throw awsError(name);
        },
      ]);
      const error = await failureOf(
        runInsightsQuery(client, request, { signal: new AbortController().signal }),
      );
      expect(error.failure, name).toBe(failure);
    }
    const { client } = fakeLogs([
      () => {
        throw awsError('AccessDeniedException');
      },
    ]);
    const denied = await failureOf(
      runInsightsQuery(client, request, { signal: new AbortController().signal }),
    );
    expect(denied.detail).toBe('logs:StartQuery');
  });

  it('passado o tempo, pede para parar e falha com o volume que a AWS já varreu', async () => {
    let clock = 0;
    const { client, sent } = fakeLogs([
      () => ({ queryId: 'q-2' }),
      () => ({ status: 'Running', statistics: { bytesScanned: 500 } }),
      () => ({ status: 'Running', statistics: { bytesScanned: 900 } }),
      () => {
        throw awsError('AccessDeniedException');
      },
    ]);
    const error = await failureOf(
      runInsightsQuery(client, request, {
        signal: new AbortController().signal,
        sleep: () => {
          clock += 1_000;
          return Promise.resolve();
        },
        elapsed: () => clock,
        timeoutMs: 1_000,
      }),
    );
    expect(error.failure).toBe('timeout');
    expect(error.statistics.bytesScanned).toBe(900);
    expect(sent.at(-1)).toBeInstanceOf(StopQueryCommand);
  });

  it('cancelada a execução no meio, pede para parar a consulta na conta do cliente', async () => {
    const controller = new AbortController();
    const { client, sent } = fakeLogs([
      () => ({ queryId: 'q-4' }),
      () => ({ status: 'Running', statistics: { bytesScanned: 300 } }),
      () => ({}),
    ]);
    const guarded = insightsClient(client, controller.signal);
    let scanned = 0;
    await expect(
      runInsightsQuery(guarded, request, {
        signal: controller.signal,
        meter: {
          started: () => undefined,
          scanned: (statistics) => {
            scanned = statistics.bytesScanned;
          },
        },
        sleep: (_ms, signal) => {
          controller.abort(new Error('parada do worker'));
          return Promise.reject(signal.reason as Error);
        },
      }),
    ).rejects.toThrow('parada do worker');
    // O StopQuery passa pela trava mesmo com a execução cancelada; o resto não.
    expect(sent.at(-1)).toBeInstanceOf(StopQueryCommand);
    expect((sent.at(-1) as StopQueryCommand).input).toEqual({ queryId: 'q-4' });
    expect(scanned).toBe(300);
    expect(() => guarded.send(new GetQueryResultsCommand({ queryId: 'q-4' }))).toThrow('parada do worker');
  });

  it('a consulta que falhou na AWS é falha, com o que varreu', async () => {
    const { client } = fakeLogs([
      () => ({ queryId: 'q-3' }),
      () => ({ status: 'Failed', statistics: { bytesScanned: 77 } }),
    ]);
    const error = await failureOf(
      runInsightsQuery(client, request, { signal: new AbortController().signal }),
    );
    expect(error).toMatchObject({ failure: 'failed', detail: 'QueryFailed' });
    expect(error.statistics.bytesScanned).toBe(77);
  });
});

describe('as rotas', () => {
  it('o tipo vem das palavras do caminho; o identificador sai mascarado', () => {
    expect(routeInfo('/.env')).toMatchObject({ kind: 'probe', secret: true, probe: 'env' });
    expect(routeInfo('/admin/users')).toMatchObject({ kind: 'admin' });
    expect(routeInfo('/api/v1/auth/login')).toMatchObject({ kind: 'auth' });
    expect(routeInfo('/api/v1/wallet/0/balance')).toMatchObject({
      kind: 'sensitive',
      parametrized: true,
      masked: '/api/v1/wallet/{num}/balance',
    });
    expect(routeInfo('/static/app.js')).toMatchObject({ kind: 'static' });
    expect(routeInfo('/')).toMatchObject({ kind: 'root' });
    expect(routeInfo('/api/v1/events/0')).toMatchObject({ kind: 'api', parametrized: true });
    expect(routeInfo('/sobre')).toMatchObject({ kind: 'page' });
  });
});

describe('a linha de base das impressões', () => {
  it('estabelecida: muitas horas, de dias atrás, vista na semana', () => {
    expect(isEstablished(ESTABLISHED, NOW)).toBe(true);
    expect(isEstablished({ ...ESTABLISHED, seenHours: 3 }, NOW)).toBe(false);
    expect(isEstablished({ ...ESTABLISHED, firstSeenAt: new Date(NOW - 3_600_000) }, NOW)).toBe(false);
    expect(isEstablished(null, NOW)).toBe(false);
  });

  it('nova: nunca vista, de menos de um dia, ou sumida há 7 dias', () => {
    expect(isNewJa4(null, NOW)).toBe(true);
    expect(isNewJa4(ESTABLISHED, NOW)).toBe(false);
    expect(isNewJa4({ ...ESTABLISHED, firstSeenAt: new Date(NOW - 3_600_000) }, NOW)).toBe(true);
    expect(isNewJa4({ ...ESTABLISHED, lastSeenAt: new Date(NOW - 8 * 24 * 3_600_000) }, NOW)).toBe(true);
  });
});

describe('as regras do log do WAF', () => {
  it('as regras da tabela são as do contrato, com título fixo e sem campo do evento', () => {
    expect(Object.keys(WAF_INSIGHTS_RULES).sort()).toEqual([...WAF_INSIGHTS_RULE_IDS].sort());
    for (const rule of Object.values(WAF_INSIGHTS_RULES)) {
      expect(rule.title).not.toMatch(/[{}<>]/);
      expect(rule.level).toBeGreaterThanOrEqual(7);
    }
    expect(findingHasOwnEvidence({ source: 'waf', ruleId: '990700' })).toBe(true);
    expect(findingHasOwnEvidence({ source: 'waf', ruleId: '990603' })).toBe(true);
    expect(findingHasOwnEvidence({ source: 'waf', ruleId: '100510' })).toBe(false);
    expect(findingHasOwnEvidence({ source: 'alb', ruleId: '990401' })).toBe(true);
  });

  it('990700: script com requisições liberadas na API; abaixo do limite, de impressão estabelecida ou na vitrine, não', () => {
    expect(rulesOf(input({ routeRows: [routeRow()] }))).toEqual(['990700']);
    expect(
      rulesOf(input({ routeRows: [routeRow({ requests: WAF_THRESHOLDS.scriptRequests - 1 })] })),
    ).toEqual([]);
    expect(rulesOf(input({ routeRows: [routeRow({ action: 'block' })] }))).toEqual([]);
    expect(rulesOf(input({ routeRows: [routeRow({ route: '/sobre' })] }))).toEqual([]);
    // A impressão estabelecida não cala o script: a JA4 do python-requests é a de todo programa com a mesma biblioteca.
    expect(
      rulesOf(input({ routeRows: [routeRow()], knowledge: knowledge({ [JA4_B]: ESTABLISHED }) })),
    ).toEqual(['990700']);
    // Ferramenta de ataque: uma requisição basta, e é alta.
    const tool = detectWafWindow(
      input({
        routeRows: [routeRow({ requests: 1, agent: 'sqlmap', uaSample: 'sqlmap/1.7 (https://sqlmap.org)' })],
      }),
    );
    expect(tool.hits).toMatchObject([{ rule: '990700', level: 10, family: 'sqlmap' }]);
    // Navegador não é script.
    expect(
      rulesOf(input({ routeRows: [routeRow({ agent: 'mozilla', uaSample: 'Mozilla/5.0 Chrome/120' })] })),
    ).toEqual([]);
    // As bibliotecas do ataque do cliente piloto: python-requests, httpx, curl, Go, Node.js (undici) e okhttp.
    for (const [uaSample, family] of [
      ['python-httpx/0.27.0', 'python'],
      ['curl/8.5.0', 'curl'],
      ['Go-http-client/2.0', 'go'],
      ['undici', 'node'],
      ['node-fetch/1.0', 'node'],
      ['okhttp/4.12.0', 'okhttp'],
      ['HTTPie/3.2.2', 'other'],
      ['reqwest/0.11', 'other'],
    ] as const) {
      const hits = detectWafWindow(
        input({ routeRows: [routeRow({ agent: uaSample.split('/')[0], uaSample })] }),
      );
      expect(hits.hits, uaSample).toMatchObject([{ rule: '990700', family }]);
    }
  });

  it('990700: o atacante que dura dias continua acusado, e a impressão dele não é aprendida', () => {
    // python-requests numa impressão já estabelecida, 500 requisições liberadas de 480 endereços na rota do saldo.
    const attack = routeRow({ route: '/api/v1/saldo', requests: 500, clients: 480 });
    const hits = detectWafWindow(
      input({ routeRows: [attack], knowledge: knowledge({ [JA4_B]: ESTABLISHED }) }),
    ).hits;
    expect(hits.find((hit) => hit.rule === '990700')).toMatchObject({ level: 10, holdBaseline: true });
  });

  it('990700: a biblioteca de app móvel com a impressão conhecida é o app do cliente; com a nova, acusa e aprende', () => {
    const app = routeRow({
      route: '/api/v1/accounts/0/balance',
      agent: 'okhttp',
      uaSample: 'okhttp/4.12.0',
      requests: 420,
      clients: 350,
    });
    expect(rulesOf(input({ routeRows: [app], knowledge: knowledge({ [JA4_B]: ESTABLISHED }) }))).toEqual([]);
    // No aprendizado, nada é novo.
    expect(rulesOf(input({ routeRows: [app], knowledge: knowledge({}, true) }))).toEqual([]);
    const flutter = { ...app, agent: 'dart', uaSample: 'Dart/3.4 (dart:io)' };
    expect(rulesOf(input({ routeRows: [flutter], knowledge: knowledge({ [JA4_B]: ESTABLISHED }) }))).toEqual(
      [],
    );
    // Sem impressão (o WAF que não grava a JA4), não dá para dizer que é nova.
    expect(rulesOf(input({ routeRows: [{ ...app, ja4: null }] }))).toEqual([]);
    // A impressão nova: acusa, e aprende (a versão nova do app deixa de ser nova em um dia).
    const fresh = detectWafWindow(input({ routeRows: [app] })).hits.find((hit) => hit.rule === '990700');
    expect(fresh).toMatchObject({ holdBaseline: false });
    expect([...(fresh?.notes ?? [])]).toContain('mobile_app_library');
  });

  it('990701: segredo liberado basta; administração só com várias rotas e de impressão não estabelecida', () => {
    const secret = detectWafWindow(
      input({
        routeRows: [routeRow({ route: '/.env', requests: 1, agent: 'mozilla', uaSample: 'Mozilla/5.0' })],
      }),
    );
    expect(secret.hits.map((hit) => hit.rule)).toEqual(['990701']);
    expect([...(secret.hits[0]?.notes ?? [])]).toContain('secret_path_allowed');
    const admin = ['/admin', '/admin/users', '/manager/html'].map((route) =>
      routeRow({ route, requests: 2, agent: 'mozilla', uaSample: 'Mozilla/5.0' }),
    );
    expect(rulesOf(input({ routeRows: admin }))).toEqual(['990701']);
    expect(rulesOf(input({ routeRows: admin, knowledge: knowledge({ [JA4_B]: ESTABLISHED }) }))).toEqual([]);
    expect(rulesOf(input({ routeRows: admin.slice(0, 1) }))).toEqual([]);
    // O script de programa sondando a administração acusa de impressão estabelecida também.
    const go = ['/admin', '/admin/users'].map((route) =>
      routeRow({ route, requests: 6, agent: 'go-http-client', uaSample: 'Go-http-client/2.0' }),
    );
    expect(rulesOf(input({ routeRows: go, knowledge: knowledge({ [JA4_B]: ESTABLISHED }) }))).toContain(
      '990701',
    );
    expect(
      rulesOf(
        input({
          routeRows: [
            routeRow({ route: '/.env', action: 'block', agent: 'mozilla', uaSample: 'Mozilla/5.0' }),
          ],
        }),
      ),
    ).toEqual([]);
  });

  it('990702: um endereço por requisição, ou muitos User-Agents; o navegador comum não', () => {
    const spread = ja4Row({ ja4: JA4_C, requests: 40, clients: 38, agents: 3 });
    expect(rulesOf(input({ ja4Rows: [spread] }))).toEqual(['990702']);
    // Um User-Agent quase por requisição.
    const rotation = ja4Row({ ja4: JA4_C, requests: 20, clients: 20, agents: 12 });
    expect(rulesOf(input({ ja4Rows: [rotation] }))).toEqual(['990702']);
    expect(detectWafWindow(input({ ja4Rows: [rotation] })).hits[0]?.holdBaseline).toBe(true);
    // A população pequena e variada de madrugada (versões de iOS e Chrome, navegadores dentro de apps) não.
    const night = ja4Row({ requests: 400, clients: 60, agents: 32 });
    expect(rulesOf(input({ ja4Rows: [night], knowledge: knowledge({ [JA4_A]: ESTABLISHED }) }))).toEqual([]);
    // O navegador de muitos usuários: muitas requisições por endereço e poucos User-Agents por endereço.
    const browser = ja4Row({ requests: 9_000, clients: 1_200, agents: 90 });
    expect(rulesOf(input({ ja4Rows: [browser] }))).toEqual([]);
    // Estabelecida: os limites valem três vezes.
    expect(rulesOf(input({ ja4Rows: [spread], knowledge: knowledge({ [JA4_C]: ESTABLISHED }) }))).toEqual([]);
    const hit = detectWafWindow(input({ ja4Rows: [spread] })).hits[0];
    expect(hit?.client).toBeNull();
    expect([...(hit?.notes ?? [])]).toContain('one_client_per_request');
  });

  it('990703: impressão nova em rota de autenticação ou sensível; no aprendizado, nenhuma é nova', () => {
    const login = routeRow({
      ja4: JA4_C,
      route: '/api/auth/login',
      action: 'allow',
      requests: 6,
      clients: 6,
      agent: 'mozilla',
      uaSample: 'Mozilla/5.0',
    });
    expect(rulesOf(input({ routeRows: [login] }))).toEqual(['990703']);
    expect(rulesOf(input({ routeRows: [login], knowledge: knowledge({}, true) }))).toEqual([]);
    expect(rulesOf(input({ routeRows: [login], knowledge: knowledge({ [JA4_C]: ESTABLISHED }) }))).toEqual(
      [],
    );
    expect(rulesOf(input({ routeRows: [{ ...login, requests: 2, clients: 1 }] }))).toEqual([]);
    const balance = routeRow({
      ja4: JA4_C,
      route: '/api/wallet/0/balance',
      requests: 6,
      clients: 6,
      agent: 'mozilla',
      uaSample: 'Mozilla/5.0',
    });
    const newcomer = detectWafWindow(input({ routeRows: [balance] })).hits.find(
      (hit) => hit.rule === '990703',
    );
    expect(newcomer?.level).toBe(10);
    // A JA4 nova legítima (a versão nova do navegador) precisa deixar de ser nova: a 990703 não segura o aprendizado.
    expect(newcomer?.holdBaseline).toBe(false);
  });

  it('990704: muitos identificadores numa rota; o navegador estabelecido de muita gente não', () => {
    const walk = routeRow({
      route: '/api/users/0/statement',
      requests: 80,
      clients: 1,
      identifiers: 80,
      ipSample: '198.51.100.7',
    });
    const hits = detectWafWindow(
      input({ routeRows: [walk], knowledge: knowledge({ [JA4_B]: ESTABLISHED }) }),
    ).hits;
    expect(hits.map((hit) => hit.rule)).toContain('990704');
    expect(hits.find((hit) => hit.rule === '990704')).toMatchObject({ level: 10, client: '198.51.100.7' });
    const crowd = routeRow({
      route: '/api/events/0',
      requests: 900,
      clients: 500,
      identifiers: 600,
      agent: 'mozilla',
      uaSample: 'Mozilla/5.0',
    });
    expect(rulesOf(input({ routeRows: [crowd], knowledge: knowledge({ [JA4_B]: ESTABLISHED }) }))).toEqual(
      [],
    );
    // De impressão nova e espalhada (proxies residenciais), vale; 300 ou mais é crítico.
    const proxies = { ...crowd, identifiers: 400, requests: 450 };
    expect(
      detectWafWindow(input({ routeRows: [proxies] })).hits.find((hit) => hit.rule === '990704')?.level,
    ).toBe(12);
    // Abaixo dos 30 identificadores, não (o script em si é a 990700).
    expect(
      rulesOf(
        input({ routeRows: [{ ...walk, identifiers: 10 }], knowledge: knowledge({ [JA4_B]: ESTABLISHED }) }),
      ),
    ).toEqual(['990700']);
  });

  it('990704: a multidão legítima não acusa (o app móvel estabelecido, o navegador no aprendizado)', () => {
    // 350 usuários do app Android lendo o próprio saldo em 5 min.
    const app = routeRow({
      route: '/api/v1/accounts/0/balance',
      agent: 'okhttp',
      uaSample: 'okhttp/4.12.0',
      requests: 420,
      clients: 350,
      identifiers: 350,
    });
    expect(rulesOf(input({ routeRows: [app], knowledge: knowledge({ [JA4_B]: ESTABLISHED }) }))).toEqual([]);
    // A primeira semana do cliente, com o navegador comum.
    const browser = { ...app, agent: 'mozilla', uaSample: 'Mozilla/5.0 Chrome/120' };
    expect(rulesOf(input({ routeRows: [browser], knowledge: knowledge({}, true) }))).toEqual([]);
    // Os proxies residenciais com python-requests acusam já no aprendizado (o script acusa).
    const proxies = { ...app, agent: 'python-requests', uaSample: 'python-requests/2.32.3' };
    expect(rulesOf(input({ routeRows: [proxies], knowledge: knowledge({}, true) }))).toContain('990704');
    // Poucos endereços com muitos identificadores cada: um ator, de qualquer impressão.
    const few = { ...browser, clients: 8, requests: 400, identifiers: 390 };
    expect(rulesOf(input({ routeRows: [few], knowledge: knowledge({ [JA4_B]: ESTABLISHED }) }))).toEqual([
      '990704',
    ]);
  });

  it('990705: regra de ataque em contagem que deixou passar; reputação só com volume; as ruidosas não', () => {
    const sqli = routeRow({
      managed: 'sql-database:SQLi_QueryArguments',
      requests: 1,
      agent: 'mozilla',
      uaSample: 'Mozilla/5.0',
      route: '/busca',
    });
    expect(detectWafWindow(input({ routeRows: [sqli] })).hits).toMatchObject([
      { rule: '990705', level: 10, managed: 'sql-database:SQLi_QueryArguments' },
    ]);
    expect(rulesOf(input({ routeRows: [{ ...sqli, action: 'block' }] }))).toEqual([]);
    const reputation = { ...sqli, managed: 'amazon-ip-reputation-list:AWSManagedIPReputationList' };
    expect(rulesOf(input({ routeRows: [reputation] }))).toEqual([]);
    expect(rulesOf(input({ routeRows: [{ ...reputation, requests: 60 }] }))).toEqual(['990705']);
    // Os rótulos ruidosos como a AWS os grava (e em qualquer caixa).
    for (const managed of [
      'core-rule-set:NoUserAgent_Header',
      'core-rule-set:SizeRestrictions_Body',
      'core-rule-set:SizeRestrictions_BODY',
      'core-rule-set:NOUSERAGENT_HEADER',
    ]) {
      expect(rulesOf(input({ routeRows: [{ ...sqli, managed }] })), managed).toEqual([]);
    }
    // A requisição liberada sem User-Agent com o conjunto básico em contagem não vira 990705 nível 10.
    const noAgent = { ...sqli, managed: 'core-rule-set:NoUserAgent_Header', agent: null, uaSample: null };
    expect(detectWafWindow(input({ routeRows: [noAgent] })).hits.some((hit) => hit.rule === '990705')).toBe(
      false,
    );
    // O conteúdo da requisição não diz nada do cliente TLS: a 990705 não segura o aprendizado.
    expect(detectWafWindow(input({ routeRows: [sqli] })).hits[0]?.holdBaseline).toBe(false);
  });

  it('990603: a impressão de uma lista de IOCs do cliente, com o nível e o modo da regra dele', () => {
    const ioc = {
      id: '00000000-0000-7000-8000-0000000000c1',
      name: 'Atacante do incidente',
      level: 12,
      technique: 'T1110',
      alerting: true,
      ja4s: new Set([JA4_C]),
    };
    const hits = detectWafWindow(input({ ja4Rows: [ja4Row({ ja4: JA4_C })], iocs: [ioc] })).hits;
    expect(hits).toMatchObject([{ rule: '990603', level: 12, techniques: ['T1110'], ioc: { id: ioc.id } }]);
    expect(detectWafWindow(input({ ja4Rows: [ja4Row()], iocs: [ioc] })).hits).toEqual([]);
  });

  it('o teto por regra: as mais graves e de mais requisições ficam', () => {
    const many = Array.from({ length: WAF_THRESHOLDS.maxPerRule + 3 }, (_, i) =>
      routeRow({ ja4: `t13d1516h2_8daaf6152771_${String(i).padStart(12, '0')}`, requests: 20 + i }),
    );
    const output = detectWafWindow(input({ routeRows: many }));
    expect(output.hits).toHaveLength(WAF_THRESHOLDS.maxPerRule);
    expect(output.dropped).toBe(3);
    // As impressões das que ficaram de fora também não são aprendidas.
    expect(output.droppedJa4s.size).toBe(3);
    expect(Math.min(...output.hits.map((hit) => hit.counters.requests))).toBe(23);
  });
});

describe('o achado e a evidência', () => {
  const source = {
    tenantId: '00000000-0000-7000-8000-0000000000aa',
    accountId: '111111111111',
    region: 'us-east-1',
    logGroup: 'aws-waf-logs-loja',
  };
  const context = { window: { fromMs: FROM, toMs: TO }, scannedBytes: 123_456_789, learning: false };

  it('a fonte é waf, a chave é estável e o nível entra nela; o endereço só com um endereço', () => {
    const [hit] = detectWafWindow(input({ routeRows: [routeRow()] })).hits;
    if (hit === undefined) throw new Error('sem detecção');
    const draft = toWafFindingDraft(source, hit, context);
    expect(draft).toMatchObject({
      source: 'aws',
      logSource: 'waf',
      ruleId: '990700',
      severity: 'medium',
      resource: 'waf-logs:aws-waf-logs-loja',
      sourceIp: null,
      mitreTactics: ['Reconnaissance'],
      mitreTechniques: ['T1595'],
    });
    expect(draft.sourceEventId).toMatch(/^aws\/111111111111\/wafq:[0-9a-f]{40}$/);
    expect(draft.recurrence?.sourceEventId).toBe(`${draft.sourceEventId}@2026-12-04T15:00:00.000Z`);
    expect(wafFindingKey(source, hit)).toBe(draft.sourceEventId);
    expect(wafFindingKey(source, { ...hit, level: 10 })).not.toBe(draft.sourceEventId);
    expect(wafFindingKey({ ...source, accountId: '222222222222' }, hit)).not.toBe(draft.sourceEventId);
    // O título não leva nada do evento; o nome do evento só códigos, contagens e a rota mascarada.
    expect(draft.title).toBe(WAF_INSIGHTS_RULES['990700'].title);
    expect(draft.eventName).toContain('python');
  });

  it('a evidência passa no schema do nó e no do painel, cabe no teto e não leva texto do atacante sem máscara', () => {
    const rows = Array.from({ length: 30 }, (_, i) =>
      routeRow({
        route: `/api/clientes/0/pedidos/${'a'.repeat(30)}${i}`,
        uaSample: `python-requests/2.31.0 user@example.com token=${'x'.repeat(40)}`,
      }),
    );
    const [hit] = detectWafWindow(input({ routeRows: rows, routesTruncated: true })).hits;
    if (hit === undefined) throw new Error('sem detecção');
    const { evidence } = toWafFindingDraft(source, hit, context);
    expect(wafEvidenceSchema.safeParse(evidence).success).toBe(true);
    expect(findingEvidenceSchema.safeParse({ evidence, samplesPurgedAt: null }).success).toBe(true);
    expect(evidenceBytes(evidence)).toBeLessThanOrEqual(MAX_EVIDENCE_BYTES);
    expect(evidence.version).toBe(2);
    expect(evidence.truncated).toBe(true);
    expect(evidence.notes).toContain('counts_are_floor');
    expect(evidence.userAgents.sample).not.toContain('@');
    expect(evidence.userAgents.sample).not.toContain('token=');
    for (const route of evidence.routes) expect(route.path).toMatch(/^\/[a-z0-9._~{}/-]*$/);
    expect(evidence.pointers.every((pointer) => pointer.logGroup === 'aws-waf-logs-loja')).toBe(true);
    expect(evidence.scannedBytes).toBe(123_456_789);
  });

  it('a evidência que o expurgo esvaziou continua no schema (as amostras e os ponteiros saem)', () => {
    const [hit] = detectWafWindow(input({ routeRows: [routeRow()] })).hits;
    if (hit === undefined) throw new Error('sem detecção');
    const { evidence } = toWafFindingDraft(source, hit, context);
    const purged = {
      ...evidence,
      samples: [],
      pointers: [],
      userAgents: { ...evidence.userAgents, sample: null },
    };
    expect(wafEvidenceSchema.safeParse(purged).success).toBe(true);
  });
});
