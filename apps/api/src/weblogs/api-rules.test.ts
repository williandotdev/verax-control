import { describe, expect, it } from 'vitest';
import { Harness, type LineSpec, SLOT, T0, times } from '../../test/support/alb-lines.js';
import { adminDigest, type ApiHistoryState, apiHistoryStateSchema, DAY_MS, HOUR_MS } from './api-history.js';
import { isAdminPath, isStaticAsset, SCRIPT_FAMILIES } from './api-watch.js';
import { prefixOf } from './api-rules.js';
import type { WebFindingDraft } from './draft.js';
import type { EngineOptions, EvaluateResult } from './engine.js';
import { webEvidenceSchema } from './evidence.js';
import type { WebRoute } from './routes.js';
import type { WebRuleId } from './rules.js';
import type { CountryLookup } from './traffic.js';
import { classifyUserAgent } from './user-agent.js';

/**
 * Abuso de API pelos logs do ALB (990408 a 990412): cada regra com o caso que ela pega e os que ela não pode pegar (o normal
 * da rota, o pico de acesso, o aplicativo, a fonte confiável) e o aprendizado antes de alertar. Só dado fictício: IPs de
 * documentação (RFC 5737) e rotas genéricas.
 */

const HOST = 'loja.exemplo.com.br';
const LAST_HOUR = Math.floor((T0 - 1) / HOUR_MS);
const TODAY = Math.floor((T0 - 1) / DAY_MS);
const PYTHON = 'python-requests/2.32.3';
const CURL = 'curl/8.5.0';
const OKHTTP = 'okhttp/4.12.0';

/** 192.0.2.0/24 é do Brasil e 198.51.100.0/24 dos Estados Unidos; o resto, sem país. */
const COUNTRIES: CountryLookup = {
  size: 3,
  countryOfV4: (word) => (word >>> 8 === 0xc00002 ? 1 : word >>> 8 === 0xc63364 ? 2 : 0),
  countryOfWords: () => 0,
  code: (index) => ['ZZ', 'BR', 'US'][index] ?? null,
};

const ip = (i: number): string => `198.51.100.${(i % 250) + 1}`;
const brazil = (i: number): string => `192.0.2.${(i % 250) + 1}`;

/** A linha de base de um balanceador que já aprendeu (8 dias), com o que for dado. */
function learned(over: Partial<ApiHistoryState> = {}): ApiHistoryState {
  return {
    version: 1,
    since: T0 - 8 * DAY_MS,
    settledThrough: null,
    login: [],
    sensitive: [],
    templates: [],
    admin: null,
    ...over,
  };
}

/** As 191 horas antes da hora corrente, com o valor dado por hora. */
function pastHours<T extends number[]>(value: (hour: number) => T): [number, ...T][] {
  return Array.from({ length: 191 }, (_, i) => LAST_HOUR - 191 + i).map((hour) => [hour, ...value(hour)]);
}

function engine(options: Partial<EngineOptions> = {}, history: ApiHistoryState | null = learned()): Harness {
  const harness = new Harness({ countries: COUNTRIES, ...options });
  if (history !== null) harness.engine.restoreHistory(history, T0);
  return harness;
}

/** Cada item é um slot: o último termina em T0. */
function run(harness: Harness, slots: readonly (readonly LineSpec[])[]): EvaluateResult {
  slots.forEach((lines, i) => harness.feed(lines, T0 - (slots.length - 1 - i) * SLOT, T0));
  const result = harness.evaluate(T0 + 60_000);
  for (const draft of [...result.drafts, ...result.learning]) {
    expect(webEvidenceSchema.safeParse(draft.evidence).success).toBe(true);
  }
  return result;
}

const of = (drafts: readonly WebFindingDraft[], rule: WebRuleId): WebFindingDraft[] =>
  drafts.filter((draft) => draft.ruleId === rule);
const one = (drafts: readonly WebFindingDraft[], rule: WebRuleId): WebFindingDraft => {
  const found = of(drafts, rule);
  expect(found).toHaveLength(1);
  return found[0] as WebFindingDraft;
};

// ---------------------------------------------------------------------------------------------------------------------

describe('dicionários', () => {
  it('scripts: curl, Python (requests e httpx), Go, Node (e undici), OkHttp; navegador não', () => {
    for (const agent of [
      CURL,
      PYTHON,
      'python-httpx/0.27.0',
      'Go-http-client/2.0',
      'node',
      'undici',
      OKHTTP,
      '',
    ]) {
      expect(SCRIPT_FAMILIES.has(classifyUserAgent(agent).family), agent).toBe(true);
    }
    expect(SCRIPT_FAMILIES.has(classifyUserAgent('Mozilla/5.0 Chrome/140.0 Safari/537.36').family)).toBe(
      false,
    );
  });

  it('rota administrativa: o segmento ou uma palavra dele; não a parte de uma palavra', () => {
    for (const path of [
      '/admin',
      '/sidekiq/queues',
      '/api/payouts',
      '/api/merchant-withdrawal',
      '/admin.php',
      '/back-office',
    ]) {
      expect(isAdminPath(path.slice(1).split('/')), path).toBe(true);
    }
    for (const path of ['/administrativo-publico', '/badminton', '/api/orders', '/withdrawn']) {
      expect(isAdminPath(path.slice(1).split('/')), path).toBe(false);
    }
  });

  it('arquivo estático pela extensão do último segmento', () => {
    for (const path of ['/assets/main.3f9a1b.js', '/admin/static/app.css', '/img/logo.png']) {
      expect(isStaticAsset(path.slice(1).split('/')), path).toBe(true);
    }
    for (const path of ['/api/reports/2026.csv', '/api/orders/123', '/.js', '/api/v2/export']) {
      expect(isStaticAsset(path.slice(1).split('/')), path).toBe(false);
    }
  });

  it('a rede vizinha: /24 no IPv4, /48 no IPv6', () => {
    const ref = (key: string) => ({ key, ip: key, cls: 'direct' as const, tag: null, country: 0 });
    expect(prefixOf(ref('198.51.100.7'))).toBe('198.51.100.0/24');
    expect(prefixOf(ref('2001:db8:1:2::/64'))).toBe('2001:db8:1::/48');
  });
});

// ---------------------------------------------------------------------------------------------------------------------

describe('990408 força bruta lenta, somando todos os endereços', () => {
  const login = (i: number, status = 401): LineSpec => ({
    client: ip(i),
    method: 'POST',
    path: '/login',
    status,
  });
  const quiet = (failures: number) =>
    learned({
      login: [
        {
          host: HOST,
          routeId: 'h:/login',
          label: '/login',
          kind: 'login',
          firstHour: LAST_HOUR - 10 * 24,
          hours: pastHours(() => [failures, failures * 10]),
        },
      ],
    });

  it('40 falhas de 40 endereços numa hora quieta: nenhuma regra por IP pega, a 990408 pega', () => {
    const result = run(engine({}, quiet(2)), [times(40, (i) => login(i))]);
    for (const rule of ['990405', '990407'] as const) expect(of(result.drafts, rule)).toEqual([]);
    const draft = one(result.drafts, '990408');
    expect(draft.ruleLevel).toBe(7);
    expect(draft.sourceIp).toBeNull();
    expect(draft.evidence.route).toBe('/login');
    expect(draft.evidence.counters.failures).toBe(40);
    expect(draft.evidence.counters.clients).toBe(40);
    expect(draft.evidence.notes).toContain('above_baseline');
    // Os 40 estão na mesma rede vizinha: a evidência os junta.
    expect(draft.evidence.clients[0]).toEqual({ client: '198.51.100.0/24', requests: 40, count: 40 });
    expect(draft.mitreTactics).toEqual(['Credential Access']);
    expect(draft.mitreTechniques).toEqual(['T1110']);
    expect(draft.eventName).toContain('o normal da hora: 2');
  });

  it('um endereço com 40 falhas de uma vez é da 990405: a 990408 não repete o achado', () => {
    const result = run(engine({}, quiet(0)), [times(40, () => login(1))]);
    expect(of(result.drafts, '990405')).toHaveLength(1);
    expect(of(result.drafts, '990408')).toEqual([]);
    expect(of(result.learning, '990408')).toEqual([]);
  });

  it('um endereço só, devagar (5 falhas a cada 5 min): a 990405 não vê, a 990408 vê', () => {
    const result = run(
      engine({}, quiet(0)),
      times(8, () => times(5, () => login(1))),
    );
    expect(of(result.drafts, '990405')).toEqual([]);
    const draft = one(result.drafts, '990408');
    expect(draft.evidence.counters.failures).toBe(40);
    expect(draft.evidence.counters.clients).toBe(1);
  });

  it('as falhas somam entre hosts e entre slots', () => {
    const result = run(engine({}, quiet(1)), [
      times(10, (i) => login(i)),
      times(10, (i) => ({ ...login(i + 10), domain: 'outra.exemplo.com.br' })),
      times(15, (i) => login(i + 20)),
    ]);
    expect(one(result.drafts, '990408').evidence.counters.failures).toBe(35);
  });

  it('muito acima do normal é alta', () => {
    const result = run(engine({}, quiet(2)), [times(130, (i) => login(i))]);
    expect(one(result.drafts, '990408').ruleLevel).toBe(10);
  });

  it('6 horas de ritmo lento: abaixo de 30 por hora, a janela longa pega', () => {
    const state = quiet(0);
    const record = state.login[0];
    if (record === undefined) throw new Error('sem rota');
    // 25 falhas em cada uma das 5 horas anteriores (já assentadas), 25 na corrente.
    record.hours = record.hours.map(([hour, failures, attempts]) =>
      hour >= LAST_HOUR - 5 ? [hour, 25, 25] : [hour, failures, attempts],
    );
    const result = run(engine({}, state), [times(25, (i) => login(i))]);
    const draft = one(result.drafts, '990408');
    expect(draft.evidence.counters.failures).toBe(150);
    expect(draft.eventName).toContain('em 6 h');
  });

  it('24 horas de ritmo bem lento: 6 por hora, abaixo das janelas de 1 h e de 6 h, a de 24 h pega', () => {
    const state = quiet(0);
    const record = state.login[0];
    if (record === undefined) throw new Error('sem rota');
    // 6 falhas em cada uma das 23 horas anteriores (já assentadas), 6 na corrente.
    record.hours = record.hours.map(([hour, failures, attempts]) =>
      hour >= LAST_HOUR - 23 ? [hour, 6, 6] : [hour, failures, attempts],
    );
    const result = run(engine({}, state), [times(6, (i) => login(i))]);
    const draft = one(result.drafts, '990408');
    expect(draft.evidence.counters.failures).toBe(144);
    expect(draft.eventName).toContain('em 24 h');
    expect(draft.eventName).toContain('o normal destas 24 h: 0');
    // O começo é o da atividade (a primeira hora com falha), não o da janela.
    expect(draft.evidence.firstSeenAt).toBe(new Date((LAST_HOUR - 23) * HOUR_MS).toISOString());
    expect(Date.parse(draft.evidence.lastSeenAt)).toBeLessThan(T0);
  });

  it('o ataque que parou não volta a alertar: as falhas só na linha de base, sem falha agora, nada', () => {
    const state = quiet(0);
    const record = state.login[0];
    if (record === undefined) throw new Error('sem rota');
    record.hours = record.hours.map(([hour, failures, attempts]) =>
      hour >= LAST_HOUR - 5 ? [hour, 40, 40] : [hour, failures, attempts],
    );
    const result = run(engine({}, state), [times(5, (i) => login(i, 200))]);
    expect(of(result.drafts, '990408')).toEqual([]);
    expect(of(result.learning, '990408')).toEqual([]);
  });

  it('rota movimentada: 40 falhas por hora é o normal dela, nada', () => {
    const result = run(engine({}, quiet(40)), [times(40, (i) => login(i))]);
    expect(of(result.drafts, '990408')).toEqual([]);
    expect(of(result.learning, '990408')).toEqual([]);
  });

  it('abaixo do piso, nada', () => {
    expect(of(run(engine({}, quiet(0)), [times(29, (i) => login(i))]).drafts, '990408')).toEqual([]);
  });

  it('o multiplicador do cliente sobe o piso', () => {
    const result = run(engine({}, quiet(0)), [times(40, (i) => login(i))]);
    expect(of(result.drafts, '990408')).toHaveLength(1);
    const harness = engine({}, quiet(0));
    harness.feed(times(40, (i) => login(i)));
    expect(of(harness.evaluate(T0 + 60_000, { multiplier: 2 }).drafts, '990408')).toEqual([]);
  });

  it('sem 7 dias de história, só a observação', () => {
    const result = run(engine({}, null), [times(40, (i) => login(i))]);
    expect(of(result.drafts, '990408')).toEqual([]);
    expect(one(result.learning, '990408').evidence.notes).not.toContain('above_baseline');
  });

  it('pico de acesso: tentativas 15 vezes o normal com a mesma taxa de falha (10%), nada', () => {
    // O normal: 100 tentativas e 10 falhas por hora. Agora, 1.500 tentativas de 500 endereços, 150 falhas.
    const client = (i: number): string => (i < 250 ? ip(i) : brazil(i - 250));
    const lines = times(1500, (i) => ({ ...login(0, i % 10 === 0 ? 401 : 200), client: client(i % 500) }));
    const result = run(engine({}, quiet(10)), [lines]);
    expect(of([...result.drafts, ...result.learning], '990408')).toEqual([]);
  });

  it('a taxa de falha que sobe (de 10% para 30%) com o volume: a 990408 vê', () => {
    const lines = times(300, (i) => ({
      ...login(i % 150, i % 10 < 3 ? 401 : 200),
      client: i < 150 ? ip(i) : brazil(i),
    }));
    const draft = one(run(engine({}, quiet(10)), [lines]).drafts, '990408');
    expect(draft.evidence.counters.failures).toBe(90);
    expect(draft.eventName).toContain('(30% das tentativas)');
  });

  it('o que a 990405 não aponta continua na soma: CDN, multiplicador, razão abaixo de 70% e NAT', () => {
    // 150 falhas de 5 bordas de CDN de teste (30 cada): as regras por endereço não valem para elas.
    const edges = times(150, (i) => ({ ...login(0), client: `203.0.113.${130 + (i % 5)}` }));
    const cdn = run(engine({}, quiet(0)), [edges]);
    expect(of(cdn.drafts, '990405')).toEqual([]);
    expect(one(cdn.drafts, '990408').evidence.counters.failures).toBe(150);
    // Com o multiplicador 2, 3 endereços com 30 falhas cada ficam abaixo da 990405 (40) e acima do piso da 990408 (60).
    const harness = engine({}, quiet(0));
    harness.feed(times(90, (i) => login(i % 3)));
    const doubled = harness.evaluate(T0 + 60_000, { multiplier: 2 });
    expect(of(doubled.drafts, '990405')).toEqual([]);
    expect(one(doubled.drafts, '990408').evidence.counters.failures).toBe(90);
    // 3 endereços com 30 falhas e 20 acertos cada (60% de falha): a 990405 não aponta.
    const mixed = run(engine({}, quiet(0)), [
      [...times(90, (i) => login(i % 3)), ...times(60, (i) => login(i % 3, 200))],
    ]);
    expect(of(mixed.drafts, '990405')).toEqual([]);
    expect(one(mixed.drafts, '990408').evidence.counters.failures).toBe(90);
    // Atrás de NAT (25 User-Agents e 5 logins limpos noutra rota), o limite da 990405 vale 5 vezes: 60 falhas ficam abaixo
    // dele, e continuam na soma da 990408.
    const office = ip(7);
    const people = times(25, (i) => ({
      ...login(7, 302),
      path: '/conta/entrar',
      userAgent: `navegador-${i}`,
    }));
    const failing = times(60, () => ({ ...login(7), userAgent: 'navegador-0' }));
    const nat = run(engine({}, quiet(0)), [[...people, ...failing]]);
    expect(of(nat.drafts, '990405')).toEqual([]);
    const draft = one(nat.drafts, '990408');
    expect(draft.evidence.counters.failures).toBe(60);
    expect(draft.evidence.clients[0]?.client).toBe(`${office.slice(0, office.lastIndexOf('.'))}.0/24`);
  });

  it('com a história, a 990407 usa o normal da rota: 250 falhas de 50 endereços numa rota quieta', () => {
    const lines = times(250, (i) => login(i % 50));
    expect(of(run(engine({}, null), [lines]).drafts, '990407')).toEqual([]);
    expect(of(run(engine({}, quiet(0)), [lines]).drafts, '990407')).toHaveLength(1);
    // Rota movimentada: 5 vezes o normal não chega.
    expect(of(run(engine({}, quiet(400)), [lines]).drafts, '990407')).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------

describe('990409 cliente de script com sucesso numa rota que exige credencial', () => {
  const orders = (over: LineSpec = {}): LineSpec => ({ path: '/api/v2/orders', ...over });
  const denied = orders({ client: brazil(1), status: 401 });

  it('Python com 2xx numa rota que recusa anônimo', () => {
    const result = run(engine(), [
      [...times(5, (i) => orders({ client: ip(i), userAgent: PYTHON })), denied],
    ]);
    const draft = one(result.drafts, '990409');
    expect(draft.ruleLevel).toBe(7);
    expect(draft.sourceIp).toBeNull();
    expect(draft.evidence.route).toBe('/api/v2/orders');
    expect(draft.evidence.counters.answered).toBe(5);
    expect(draft.evidence.notes).toEqual(
      expect.arrayContaining(['new_agent', 'protected_route', 'valid_account_possible']),
    );
    expect(draft.evidence.userAgents).toEqual({ families: ['python'], sample: PYTHON });
    expect(draft.mitreTactics).toEqual(['Collection', 'Initial Access']);
    expect(draft.mitreTechniques).toEqual(['T1078', 'T1119']);
  });

  it('login aceito por curl (a rota de login recusa a senha errada)', () => {
    const login = (status: number, userAgent?: string): LineSpec => ({
      method: 'POST',
      path: '/login',
      status,
      client: ip(status),
      ...(userAgent !== undefined && { userAgent }),
    });
    const result = run(engine(), [[...times(3, () => login(200, CURL)), login(401)]]);
    expect(one(result.drafts, '990409').evidence.route).toBe('/login');
  });

  it('escrita aceita é alta', () => {
    const result = run(engine(), [
      [...times(3, (i) => orders({ client: ip(i), method: 'POST', userAgent: CURL })), denied],
    ]);
    const draft = one(result.drafts, '990409');
    expect(draft.ruleLevel).toBe(10);
    expect(draft.evidence.notes).toContain('write_success');
  });

  it('a família que a rota já conhece não é nova', () => {
    const history = learned({
      templates: [
        {
          label: '/api/v2/orders',
          firstDay: TODAY - 10,
          lastDay: TODAY - 1,
          slots: 500,
          protectedDay: TODAY - 1,
          families: [['python', TODAY - 1]],
          peaks: [],
          hour: null,
        },
      ],
    });
    const result = run(engine({}, history), [times(5, (i) => orders({ client: ip(i), userAgent: PYTHON }))]);
    expect(of(result.drafts, '990409')).toEqual([]);
    // Mas outra família, sim: a rota recusou anônimo nos últimos 7 dias.
    const go = run(engine({}, history), [
      times(5, (i) => orders({ client: ip(i), userAgent: 'Go-http-client/2.0' })),
    ]);
    expect(one(go.drafts, '990409').evidence.userAgents.families).toEqual(['go']);
  });

  it('o aplicativo móvel (OkHttp em 3 rotas que recusam anônimo) não é novo numa rota que ele ainda não usava', () => {
    const app = (
      label: string,
      protectedDay: number | null = TODAY - 1,
    ): ApiHistoryState['templates'][number] => ({
      label,
      firstDay: TODAY - 20,
      lastDay: TODAY - 1,
      slots: 500,
      protectedDay,
      families: [['okhttp', TODAY - 1]],
      peaks: [],
      hour: null,
    });
    const lines = [...times(5, (i) => orders({ client: ip(i), userAgent: OKHTTP })), denied];
    const regular = learned({
      templates: ['/api/v2/events', '/api/v2/cart', '/api/v2/me'].map((label) => app(label)),
    });
    expect(of(run(engine({}, regular), [lines]).drafts, '990409')).toEqual([]);
    // Em 2 rotas só, ou em 3 rotas públicas (que aprendem qualquer família sem avaliação), ainda é novo.
    const two = learned({ templates: ['/api/v2/events', '/api/v2/cart'].map((label) => app(label)) });
    expect(of(run(engine({}, two), [lines]).drafts, '990409')).toHaveLength(1);
    const open = learned({ templates: ['/a', '/b', '/c'].map((label) => app(label, null)) });
    expect(of(run(engine({}, open), [lines]).drafts, '990409')).toHaveLength(1);
  });

  it('ritmo lento: uma resposta a Python numa rota que recusa anônimo já é nível 5, e não vira conhecida em silêncio', () => {
    const history = learned({
      templates: [
        {
          label: '/api/v2/orders',
          firstDay: TODAY - 10,
          lastDay: TODAY - 1,
          slots: 500,
          protectedDay: TODAY - 1,
          families: [],
          peaks: [],
          hour: null,
        },
      ],
    });
    const draft = one(
      run(engine({}, history), [[orders({ client: ip(1), userAgent: PYTHON })]]).drafts,
      '990409',
    );
    expect(draft.ruleLevel).toBe(5);
    expect(draft.evidence.counters.answered).toBe(1);
  });

  it('o 403 do WAF (limite de taxa) não faz a rota pública parecer protegida', () => {
    const result = run(engine(), [
      [
        ...times(5, (i) => orders({ client: ip(i), userAgent: PYTHON })),
        orders({ client: brazil(1), status: 403, target: '-', actions: 'waf' }),
      ],
    ]);
    expect(of([...result.drafts, ...result.learning], '990409')).toEqual([]);
  });

  it('rota pública (nunca recusou ninguém): nada', () => {
    const result = run(engine(), [times(5, (i) => orders({ client: ip(i), userAgent: PYTHON }))]);
    expect(of(result.drafts, '990409')).toEqual([]);
  });

  it('navegador e aplicativo de navegador: nada', () => {
    const result = run(engine(), [[...times(20, (i) => orders({ client: ip(i) })), denied]]);
    expect(of(result.drafts, '990409')).toEqual([]);
  });

  it('a integração declarada como fonte confiável não conta', () => {
    const trusted = [
      {
        id: 'parceiro',
        cidr: '198.51.100.0/24',
        kind: 'partner' as const,
        reason: 'integração',
        expiresAt: new Date(T0 + 30 * DAY_MS).toISOString(),
      },
    ];
    const result = run(engine({ trusted }), [
      [...times(5, (i) => orders({ client: ip(i), userAgent: PYTHON })), denied],
    ]);
    expect(of(result.drafts, '990409')).toEqual([]);
  });

  it('nos 7 primeiros dias do balanceador, só a observação', () => {
    const result = run(engine({}, null), [
      [...times(5, (i) => orders({ client: ip(i), userAgent: PYTHON })), denied],
    ]);
    expect(of(result.drafts, '990409')).toEqual([]);
    expect(of(result.learning, '990409')).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------------------------------------------------

describe('990410 sondagem de rotas administrativas respondidas', () => {
  const PATHS = ['/admin', '/admin/users', '/sidekiq', '/api/payouts', '/v1/withdrawals', '/internal/config'];
  const probe = (path: string, i: number, status = 401, userAgent?: string): LineSpec => ({
    client: ip(i),
    path,
    status,
    ...(userAgent !== undefined && { userAgent }),
  });

  /** O balanceador responde 404 ao que não existe: não é um site que dá a mesma página a qualquer caminho. */
  const missing: LineSpec = { client: ip(200), path: '/nao-existe', status: 404 };

  it('6 rotas administrativas que respondem 401 e 403, de 6 endereços', () => {
    const result = run(engine(), [PATHS.map((path, i) => probe(path, i, i % 2 === 0 ? 401 : 403))]);
    const draft = one(result.drafts, '990410');
    expect(draft.ruleLevel).toBe(7);
    expect(draft.evidence.host).toBe(HOST);
    expect(draft.evidence.counters.distinctPaths).toBe(6);
    expect(draft.evidence.routes.map((route) => route.path).sort()).toEqual([...PATHS].sort());
    expect(draft.mitreTechniques).toEqual(['T1595.003']);
  });

  it('uma rota administrativa nova com 2xx a curl é média; duas, ou uma escrita, é alta', () => {
    const single = one(run(engine(), [[probe('/admin/export', 1, 200, CURL), missing]]).drafts, '990410');
    expect(single.ruleLevel).toBe(7);
    expect(single.evidence.notes).toContain('new_agent');
    const two = run(engine(), [
      [probe('/admin/export', 1, 200, CURL), { ...probe('/sidekiq', 2, 200, CURL), sent: 9000 }, missing],
    ]);
    expect(one(two.drafts, '990410').ruleLevel).toBe(10);
    const write = run(engine(), [[{ ...probe('/api/payouts', 1, 200, CURL), method: 'POST' }, missing]]);
    expect(one(write.drafts, '990410').ruleLevel).toBe(10);
  });

  it('a varredura barrada pelo WAF (403 do WAF, sem alvo) não prova rota nenhuma, e a evidência conta o bloqueio', () => {
    const waf = (path: string, i: number): LineSpec => ({
      ...probe(path, i, 403),
      target: '-',
      actions: 'waf',
    });
    const blocked = run(engine(), [PATHS.map((path, i) => waf(path, i))]);
    expect(of([...blocked.drafts, ...blocked.learning], '990410')).toEqual([]);
    const mixed = run(engine(), [
      [...PATHS.map((path, i) => probe(path, i)), ...times(3, (i) => waf('/wp-admin', i))],
    ]);
    expect(one(mixed.drafts, '990410').evidence.counters.blocked).toBe(3);
  });

  it('o site que dá a mesma página a qualquer caminho (SPA): o 2xx a script não é rota administrativa', () => {
    // A página inicial, pedida por dois visitantes, tem o mesmo tamanho da resposta às sondas.
    const home = times(2, (i): LineSpec => ({ client: brazil(i), path: '/' }));
    for (const path of ['/wp-admin/install.php', '/administrator/index.php', '/admin/config.json']) {
      const result = run(engine(), [[...home, missing, probe(path, 1, 200, 'Go-http-client/2.0')]]);
      expect(of([...result.drafts, ...result.learning], '990410'), path).toEqual([]);
    }
    // Sem nenhum 404 da aplicação na janela, o 2xx também não prova nada.
    const result = run(engine(), [[probe('/admin/export', 1, 200, CURL)]]);
    expect(of([...result.drafts, ...result.learning], '990410')).toEqual([]);
  });

  it('ritmo lento: 4 rotas novas nas últimas 24 h e mais 1 agora é nível 5', () => {
    const history = learned({
      admin: {
        firstDay: TODAY - 20,
        paths: PATHS.slice(0, 4).map((path, i): [string, number, number] => [
          adminDigest(path),
          TODAY,
          LAST_HOUR - 3 * i,
        ]),
      },
    });
    const draft = one(run(engine({}, history), [[probe(PATHS[5] ?? '', 1)]]).drafts, '990410');
    expect(draft.ruleLevel).toBe(5);
    expect(draft.eventName).toContain('em 24 h');
    expect(draft.evidence.counters.distinctPaths).toBe(5);
    // As 4 vistas há mais de 24 h já são do dia a dia: 1 nova sozinha fica abaixo.
    const old = learned({
      admin: {
        firstDay: TODAY - 20,
        paths: PATHS.slice(0, 4).map((path): [string, number, number] => [
          adminDigest(path),
          TODAY,
          LAST_HOUR - 48,
        ]),
      },
    });
    expect(of(run(engine({}, old), [[probe(PATHS[5] ?? '', 1)]]).drafts, '990410')).toEqual([]);
  });

  it('os arquivos estáticos do painel administrativo (nome novo a cada versão): nada', () => {
    const assets = times(8, (i) => `/admin/static/js/chunk-${i}.${(0xabc00 + i).toString(16)}.js`);
    const result = run(engine(), [assets.map((path, i) => probe(path, i, 200, CURL))]);
    for (const rule of ['990409', '990410'] as const) {
      expect([...of(result.drafts, rule), ...of(result.learning, rule)]).toEqual([]);
    }
  });

  it('as que respondem 404 não existem: nada', () => {
    const result = run(engine(), [PATHS.map((path, i) => probe(path, i, 404))]);
    expect(of(result.drafts, '990410')).toEqual([]);
  });

  it('as que o balanceador já respondia (a administração do dia a dia): nada', () => {
    const history = learned({
      admin: {
        firstDay: TODAY - 20,
        paths: PATHS.map((path): [string, number, number] => [adminDigest(path), TODAY - 2, LAST_HOUR - 300]),
      },
    });
    const result = run(engine({}, history), [PATHS.map((path, i) => probe(path, i, 200))]);
    expect(of(result.drafts, '990410')).toEqual([]);
  });

  it('4 rotas novas com navegador ficam abaixo do limite', () => {
    const result = run(engine(), [[...PATHS.slice(0, 4).map((path, i) => probe(path, i, 200)), missing]]);
    expect(of(result.drafts, '990410')).toEqual([]);
  });

  it('nos 7 primeiros dias, só a observação', () => {
    const result = run(engine({}, null), [PATHS.map((path, i) => probe(path, i))]);
    expect(of(result.drafts, '990410')).toEqual([]);
    expect(of(result.learning, '990410')).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------------------------------------------------

describe('990411 enumeração distribuída de identificadores', () => {
  const record = (id: number, client: string, over: LineSpec = {}): LineSpec => ({
    client,
    path: `/api/records/${id}`,
    ...over,
  });
  const template = (peak: number, protectedDay: number | null = null) =>
    learned({
      templates: [
        {
          label: '/api/records/{num}',
          firstDay: TODAY - 10,
          lastDay: TODAY - 1,
          slots: 500,
          protectedDay,
          families: [],
          peaks: Array.from({ length: 7 }, (_, i): [number, number] => [TODAY - 7 + i, peak]),
          hour: null,
        },
      ],
    });
  /** Um endereço por índice, sem repetir até 500 (os dois blocos de documentação). */
  const many = (i: number): string => (i < 250 ? ip(i) : brazil(i - 250));

  it('40 identificadores de 20 endereços, 2 cada: a 990404 não vê (é tudo 200), a 990411 vê', () => {
    const result = run(engine({}, template(5)), [times(40, (i) => record(1000 + i, ip(i % 20)))]);
    expect(of(result.drafts, '990404')).toEqual([]);
    const draft = one(result.drafts, '990411');
    expect(draft.ruleLevel).toBe(7);
    expect(draft.evidence.route).toBe('/api/records/{num}');
    expect(draft.evidence.counters.distinctPaths).toBe(40);
    expect(draft.evidence.counters.clients).toBe(20);
    expect(draft.evidence.notes).toContain('above_baseline');
    expect(draft.mitreTactics).toEqual(['Collection']);
  });

  it('rota que exige credencial é alta', () => {
    const result = run(engine({}, template(5, TODAY - 1)), [times(40, (i) => record(1000 + i, ip(i % 20)))]);
    expect(one(result.drafts, '990411').ruleLevel).toBe(10);
  });

  it('um conjunto fixo de endereços, cada um lendo dezenas: sem teto por endereço, a regra vê', () => {
    // 15 endereços com 6 identificadores novos cada, em cada um dos 12 slots da hora.
    const slots = times(12, (slot) => times(90, (i) => record(10_000 + slot * 90 + i, ip(i % 15))));
    const result = run(engine({}, template(5)), slots);
    expect(one(result.drafts, '990411').evidence.counters.distinctPaths).toBe(1080);
    // 20 endereços com 20 cada, e 30 com 5, num slot só.
    for (const [clients, each] of [
      [20, 20],
      [30, 5],
      [50, 10],
    ] as const) {
      const lines = times(clients * each, (i) => record(20_000 + i, ip(i % clients)));
      expect(of(run(engine({}, template(5)), [lines]).drafts, '990411'), `${clients}x${each}`).toHaveLength(
        1,
      );
    }
  });

  it('poucos endereços lendo milhares de identificadores: a regra vê', () => {
    const result = run(engine({}, template(5)), [times(1500, (i) => record(30_000 + i, ip(i % 3)))]);
    const draft = one(result.drafts, '990411');
    expect(draft.evidence.counters.clients).toBe(3);
    expect(draft.eventName).toContain('por 3 endereços');
  });

  it('pico de acesso: 200 pessoas pedindo os mesmos 5 itens, nada', () => {
    const result = run(engine({}, template(5)), [times(400, (i) => record(1000 + (i % 5), many(i % 200)))]);
    expect(of(result.drafts, '990411')).toEqual([]);
  });

  it('rota de catálogo movimentada: 40 identificadores é o normal dela', () => {
    const result = run(engine({}, template(100)), [times(40, (i) => record(1000 + i, ip(i % 20)))]);
    expect(of(result.drafts, '990411')).toEqual([]);
  });

  it('o painel de quem administra (cada endereço lendo muitos), no volume de sempre: nada', () => {
    const result = run(engine({}, template(60)), [times(80, (i) => record(1000 + (i % 40), ip(i % 10)))]);
    expect(of(result.drafts, '990411')).toEqual([]);
  });

  it('versão da API e arquivo estático não são identificador: nada é contado como leitura em série', () => {
    const result = run(engine({}, template(5)), [
      [
        ...times(40, (i) => ({ client: ip(i % 20), path: `/assets/${1000 + i}.js` })),
        ...times(40, (i) => ({ client: ip(i % 20), path: '/api/v2/catalog' })),
      ],
    ]);
    expect(of([...result.drafts, ...result.learning], '990411')).toEqual([]);
  });

  it('um endereço só lendo 40 identificadores fica abaixo do limite de poucos endereços', () => {
    const result = run(engine({}, template(5)), [times(40, (i) => record(1000 + i, ip(1)))]);
    expect(of(result.drafts, '990411')).toEqual([]);
  });

  it('sem 7 dias da rota, só a observação', () => {
    const result = run(engine(), [times(40, (i) => record(1000 + i, ip(i % 20)))]);
    expect(of(result.drafts, '990411')).toEqual([]);
    expect(of(result.learning, '990411')).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------------------------------------------------

describe('990412 rota sensível fora do padrão', () => {
  const SENSITIVE: WebRoute = {
    id: 'saldo',
    host: null,
    method: 'ANY',
    path: '/api/balance/*',
    kind: 'sensitive',
    failureCodes: [],
    successCodes: [],
    multiplier: 1,
  };
  const history = (perHour = 10) =>
    learned({
      sensitive: [
        {
          id: 'saldo',
          label: '/api/balance/*',
          firstHour: LAST_HOUR - 10 * 24,
          hours: pastHours(() => [perHour]),
          families: [
            ['chrome', TODAY - 1],
            ['okhttp', TODAY - 1],
          ],
          countries: [['BR', TODAY - 1]],
        },
      ],
    });
  const balance = (client: string, over: LineSpec = {}): LineSpec => ({
    client,
    path: '/api/balance/77',
    ...over,
  });
  const sensitive = (state = history()) => engine({ routes: [SENSITIVE] }, state);

  it('cliente de script que a rota nunca viu', () => {
    const result = run(sensitive(), [[balance(brazil(1), { userAgent: PYTHON })]]);
    const draft = one(result.drafts, '990412');
    expect(draft.ruleLevel).toBe(7);
    expect(draft.evidence.route).toBe('/api/balance/*');
    expect(draft.evidence.routeKind).toBe('sensitive');
    expect(draft.evidence.notes).toEqual(['new_agent']);
    expect(draft.evidence.userAgents.sample).toBe(PYTHON);
    expect(draft.mitreTechniques).toEqual(['T1213']);
  });

  it('escrita aceita de cliente novo é alta', () => {
    const result = run(sensitive(), [[balance(brazil(1), { method: 'POST', userAgent: CURL })]]);
    const draft = one(result.drafts, '990412');
    expect(draft.ruleLevel).toBe(10);
    expect(draft.evidence.notes).toEqual(['new_agent', 'write_success']);
  });

  it('país que a rota nunca viu', () => {
    const result = run(sensitive(), [[balance(ip(1))]]);
    const draft = one(result.drafts, '990412');
    expect(draft.evidence.notes).toEqual(['new_country']);
    expect(draft.eventName).toContain('(US)');
  });

  it('volume acima do normal da hora', () => {
    const result = run(sensitive(), [times(200, (i) => balance(brazil(i)))]);
    const draft = one(result.drafts, '990412');
    expect(draft.ruleLevel).toBe(7);
    expect(draft.evidence.notes).toEqual(['above_baseline']);
    expect(draft.eventName).toContain('o normal: 20');
  });

  it('dois motivos juntos são alta', () => {
    const result = run(sensitive(), [times(200, (i) => balance(brazil(i), { userAgent: PYTHON }))]);
    expect(one(result.drafts, '990412').ruleLevel).toBe(10);
  });

  it('o uso de sempre (navegador e aplicativo, do país de sempre, no volume de sempre): nada', () => {
    const result = run(sensitive(), [
      [...times(5, (i) => balance(brazil(i))), ...times(5, (i) => balance(brazil(i), { userAgent: OKHTTP }))],
    ]);
    expect(of(result.drafts, '990412')).toEqual([]);
    expect(of(result.learning, '990412')).toEqual([]);
  });

  it('a rota sensível não é de login: 30 recusas não são força bruta', () => {
    const result = run(sensitive(), [times(30, () => balance(ip(1), { method: 'POST', status: 401 }))]);
    expect(of(result.drafts, '990405')).toEqual([]);
  });

  it('sem 7 dias da rota (declarada há pouco), só a observação', () => {
    const result = run(sensitive(learned()), [[balance(brazil(1), { userAgent: PYTHON })]]);
    expect(of(result.drafts, '990412')).toEqual([]);
    expect(of(result.learning, '990412')).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------------------------------------------------

describe('linha de base: o slot entra uma vez, e volta do banco', () => {
  const SENSITIVE: WebRoute = {
    id: 'saldo',
    host: null,
    method: 'GET',
    path: '/api/balance/*',
    kind: 'sensitive',
    failureCodes: [],
    successCodes: [],
    multiplier: 1,
  };
  const traffic: LineSpec[] = [
    ...times(3, (i) => ({ client: ip(i), method: 'POST', path: '/login', status: 401 })),
    { client: ip(9), method: 'POST', path: '/login', status: 200 },
    { client: ip(1), path: '/api/v2/orders', status: 401 },
    { client: ip(2), path: '/api/v2/orders', userAgent: PYTHON },
    ...times(4, (i) => ({ client: ip(i), path: `/api/records/${500 + i}` })),
    { client: ip(3), path: '/admin', status: 403 },
    { client: brazil(1), path: '/api/balance/1', userAgent: OKHTTP },
  ];

  function settled(): Harness {
    const harness = new Harness({ countries: COUNTRIES, routes: [SENSITIVE] });
    harness.feed(traffic);
    // Duas horas depois: o slot saiu da memória e entrou na linha de base.
    harness.evaluate(T0 + 2 * HOUR_MS);
    return harness;
  }

  it('o que entra: falhas por hora, a rota que recusa, a família de script, os identificadores, o país e a rota administrativa', () => {
    const state = settled().engine.historySnapshot();
    expect(apiHistoryStateSchema.safeParse(state).success).toBe(true);
    expect(state.since).toBe(T0);
    expect(state.login).toEqual([
      {
        host: HOST,
        routeId: 'h:/login',
        label: '/login',
        kind: 'login',
        firstHour: LAST_HOUR,
        hours: [[LAST_HOUR, 3, 4]],
      },
    ]);
    const orders = state.templates.find((item) => item.label === '/api/v2/orders');
    expect(orders).toMatchObject({ protectedDay: TODAY, slots: 1, families: [['python', TODAY]] });
    const records = state.templates.find((item) => item.label === '/api/records/{num}');
    expect(records).toMatchObject({ peaks: [[TODAY, 4]], hour: [LAST_HOUR, 4] });
    expect(state.sensitive).toEqual([
      {
        id: 'saldo',
        label: '/api/balance/*',
        firstHour: LAST_HOUR,
        hours: [[LAST_HOUR, 1]],
        families: [['okhttp', TODAY]],
        countries: [['BR', TODAY]],
      },
    ]);
    expect(state.admin).toEqual({ firstDay: TODAY, paths: [[adminDigest('/admin'), TODAY, LAST_HOUR]] });
    // Nem o host: o SNI é de quem pede.
    expect(JSON.stringify(state.templates)).not.toContain(HOST);
    // Nada de endereço, User-Agent ou caminho fora do mascarado.
    const text = JSON.stringify(state);
    for (const value of ['198.51.100', '192.0.2', PYTHON, 'okhttp/4', '/api/balance/1"']) {
      expect(text).not.toContain(value);
    }
  });

  it('o estado volta igual, e o slot já assentado não soma de novo no reinício', () => {
    const state = JSON.parse(JSON.stringify(settled().engine.historySnapshot())) as ApiHistoryState;
    const again = new Harness({ countries: COUNTRIES, routes: [SENSITIVE] });
    again.engine.restoreHistory(state, T0 + 2 * HOUR_MS);
    expect(again.engine.historySnapshot()).toEqual(state);
    // O mesmo slot lido de novo como corrente (o motor de atraso, com o relógio dele): o que já foi assentado não soma.
    again.feed(traffic, T0, T0 + 60_000);
    again.evaluate(T0 + 3 * HOUR_MS);
    expect(again.engine.historySnapshot().login[0]?.hours).toEqual([[LAST_HOUR, 3, 4]]);
  });

  it('o estado de fora do formato é recusado (caminho com maiúscula, IP no lugar do host)', () => {
    const state = settled().engine.historySnapshot();
    const harness = new Harness();
    const bad = [
      { ...state, templates: [{ ...state.templates[0], label: '/API/Orders' }] },
      { ...state, admin: { firstDay: TODAY, paths: [['198.51.100.7:443', TODAY, LAST_HOUR]] } },
      { ...state, version: 2 },
    ];
    for (const item of bad) expect(() => harness.engine.restoreHistory(item, T0)).toThrow();
  });

  it('o objeto atrasado não ensina a linha de base: o mesmo ataque, depois, ainda alerta', () => {
    const MINUTE = 60_000;
    const harness = new Harness({ countries: COUNTRIES });
    harness.engine.restoreHistory(learned(), T0);
    const attack: LineSpec[] = [
      ...times(5, (i) => ({ client: ip(i), path: '/api/v2/orders', userAgent: CURL })),
      { client: ip(9), path: '/api/v2/orders', status: 401 },
      ...['/admin', '/admin/users', '/sidekiq', '/api/payouts', '/v1/withdrawals', '/internal/config'].map(
        (path, i): LineSpec => ({ client: ip(i), path, status: 401 }),
      ),
    ];
    harness.evaluate(T0 + 10 * MINUTE);
    expect(harness.feed(attack, T0, T0 + 11 * MINUTE).late).toBe(true);
    harness.evaluate(T0 + 11 * MINUTE);
    const state = harness.engine.historySnapshot();
    expect(state.templates.find((item) => item.label === '/api/v2/orders')).toBeUndefined();
    expect(state.admin).toBeNull();
    const later = T0 + 20 * MINUTE;
    harness.feed(attack, later, later + MINUTE);
    const result = harness.evaluate(later + MINUTE);
    expect(of(result.drafts, '990409')).toHaveLength(1);
    expect(of(result.drafts, '990410')).toHaveLength(1);
  });

  it('o aprendizado não vai para o futuro com o relógio trocado', () => {
    const harness = new Harness();
    harness.engine.restoreHistory(learned({ since: T0 + 30 * DAY_MS }), T0);
    expect(harness.engine.historySnapshot().since).toBe(T0);
  });
});
