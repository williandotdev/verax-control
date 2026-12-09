import { describe, expect, it } from 'vitest';
import type { Ja4Knowledge, Ja4Seen } from './detections.js';
import { decideLoginSignal, isBrowserShape, isToolJa4, type LoginSignalCandidate } from './login-signal.js';
import { LOGIN_SIGNAL_ROWS, loginSignalQuery, queryRange, visitorHeaderPattern } from './queries.js';
import { type LoginSignalRow, parseLoginSignalRow, type ResultField } from './rows.js';

const FROM = Date.parse('2026-12-09T15:00:00.000Z');
const TO = FROM + 20 * 60_000;
const NOW = TO + 12 * 60_000;
/** Chrome de hoje: TLS 1.3, com SNI, HTTP/2 primeiro. */
const JA4_BROWSER = 't13d1516h2_8daaf6152771_02713d6af862';
/** Outra impressão com a forma de navegador (para a linha de base decidir). */
const JA4_OTHER_BROWSER = 't13d1517h2_8daaf6152771_b0da82dd1658';
/** A biblioteca HTTP sem ALPN (o `requests` do Python, o Node.js sem HTTP/2). */
const JA4_NO_ALPN = 't13d181200_e8a523a41297_ef7df7f74e48';
/** TLS 1.2, sem SNI, só HTTP/1.1. */
const JA4_OLD = 't12i0909h1_76e208dd3e22_ed8a5a6b3e4f';
const CLIENT = '198.51.100.7';
const ROUTE = '/api/login';

const ESTABLISHED: Ja4Seen = {
  firstSeenAt: new Date(NOW - 20 * 24 * 3_600_000),
  lastSeenAt: new Date(NOW - 3_600_000),
  seenHours: 400,
};

function knowledge(seen: Record<string, Ja4Seen> = {}, learning = false): Ja4Knowledge {
  return { learning, seen: (ja4) => seen[ja4] ?? null };
}
/** A linha de base que conhece as impressões de navegador do cliente. */
const KNOWN = knowledge({ [JA4_BROWSER]: ESTABLISHED, [JA4_OTHER_BROWSER]: ESTABLISHED });

function row(overrides: Partial<LoginSignalRow> = {}): LoginSignalRow {
  return {
    client: CLIENT,
    ja4: JA4_BROWSER,
    method: 'POST',
    route: ROUTE,
    agent: 'mozilla',
    requests: 13,
    withHeader: 13,
    firstMs: FROM,
    lastMs: TO,
    uaSample: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36',
    ...overrides,
  };
}

const candidate: LoginSignalCandidate = {
  client: CLIENT,
  matches: (method, route) => method === 'POST' && route === ROUTE,
};

function decide(
  rows: LoginSignalRow[],
  overrides: Partial<{ complete: boolean; headerChecked: boolean; ja4: Ja4Knowledge }> = {},
) {
  return decideLoginSignal(candidate, {
    rows,
    complete: true,
    headerChecked: true,
    ja4: KNOWN,
    nowMs: NOW,
    ...overrides,
  });
}

/** O padrão do `parse` do cabeçalho do visitante na consulta, como regex do JavaScript (as duas sintaxes coincidem nele). */
function headerParse(query: string): RegExp {
  const line = query.split('\n| ').find((part) => part.includes('(?<vh>'));
  if (line === undefined) throw new Error('consulta sem o parse do cabeçalho');
  // eslint-disable-next-line security/detect-non-literal-regexp -- o padrão montado por `queries.ts`, não da requisição
  return new RegExp(line.slice(line.indexOf('/') + 1, line.lastIndexOf('/')));
}

/** O trecho do log do WAF com os cabeçalhos (o formato do campo `httpRequest.headers`). */
const message = (headers: Record<string, string>): string =>
  JSON.stringify({
    httpRequest: {
      clientIp: CLIENT,
      httpMethod: 'POST',
      uri: ROUTE,
      headers: Object.entries(headers).map(([name, value]) => ({ name, value })),
    },
  });

describe('a consulta dos sinais da 990406', () => {
  const window = { fromMs: FROM, toMs: TO };

  it('só agrega, no período exato, as tentativas de login (POST, PUT e PATCH num caminho com palavra de login)', () => {
    const query = loginSignalQuery(window, null);
    expect(query).toContain(`filter toMillis(@timestamp) >= ${FROM} and toMillis(@timestamp) < ${TO}`);
    expect(query).toContain('filter method in ["POST", "PUT", "PATCH"]');
    expect(query).toMatch(/\| stats count\(\*\) as requests, min\(@timestamp\)/);
    expect(query).toContain('by ip, ja4, method, route, agent');
    expect(query.endsWith(`\n| limit ${LOGIN_SIGNAL_ROWS}`)).toBe(true);
    // Nada que devolva a linha, a query, o corpo, outros cabeçalhos ou o valor do cabeçalho.
    expect(query).not.toMatch(/display|@ptr|httpRequest\.args|requestBody|fields @message/);
    expect(query).not.toMatch(/[Cc]ookie|[Aa]uthorization/);
    // Sem cabeçalho definido, ele nem entra.
    expect(query).not.toContain('with_header');
    expect(query).not.toContain('(?<vh>');
    const range = queryRange(window);
    expect(range).toEqual({ startTime: FROM / 1000, endTime: TO / 1000 });
  });

  it('o filtro dos caminhos pega as rotas de login sem configuração, e não o resto', () => {
    const filter = loginSignalQuery(window, null)
      .split('\n| ')
      .find((part) => part.startsWith('filter path like'));
    // eslint-disable-next-line security/detect-non-literal-regexp -- o padrão fixo de `queries.ts`, não da requisição
    const pattern = new RegExp(filter?.slice(filter.indexOf('/') + 1, filter.lastIndexOf('/')) ?? '$^');
    for (const path of [
      '/login',
      '/api/v1/auth/token',
      '/wp-login.php',
      '/conta/entrar',
      '/oauth2/token',
      '/sessions',
    ]) {
      expect(pattern.test(path), path).toBe(true);
    }
    for (const path of ['/api/v1/orders', '/checkout', '/produtos/123']) {
      expect(pattern.test(path), path).toBe(false);
    }
  });

  it('com o cabeçalho definido, conta as tentativas que o trouxeram, em qualquer caixa, sem devolver o valor', () => {
    const query = loginSignalQuery(window, 'x-demo-visitor');
    expect(query).toContain('count(vh) as with_header');
    // Só o primeiro caractere do valor é casado, e só a contagem volta.
    expect(query).toContain('","value":"(?<vh>[^"])/');
    expect(query).not.toContain('latest(vh)');
    const parse = headerParse(query);
    expect(parse.test(message({ 'X-Demo-Visitor': 'a1b2' }))).toBe(true);
    expect(parse.test(message({ 'x-demo-visitor': 'a1b2' }))).toBe(true);
    expect(parse.test(message({ 'X-DEMO-VISITOR': 'a1b2' }))).toBe(true);
    // Sem o cabeçalho, com o valor vazio, ou com outro nome parecido: não conta.
    expect(parse.test(message({ 'User-Agent': 'curl/8.0' }))).toBe(false);
    expect(parse.test(message({ 'x-demo-visitor': '' }))).toBe(false);
    expect(parse.test(message({ 'x-demo-visitorx': 'a1b2' }))).toBe(false);
    expect(parse.test(message({ 'xx-demo-visitor': 'a1b2' }))).toBe(false);
  });

  it('o nome do cabeçalho vira uma classe por letra; algarismo e hífen ficam como estão', () => {
    expect(visitorHeaderPattern('x-demo-visitor')).toBe('[Xx]-[Dd][Ee][Mm][Oo]-[Vv][Ii][Ss][Ii][Tt][Oo][Rr]');
    expect(visitorHeaderPattern('cf-ray2')).toBe('[Cc][Ff]-[Rr][Aa][Yy]2');
    expect(visitorHeaderPattern('a'.repeat(64))).toHaveLength(64 * 4);
  });

  it('injeção: o nome fora da forma estrita não chega ao texto da consulta (lança antes)', () => {
    const attempts = [
      '',
      'X-Demo-Visitor',
      'x-demo-visitor"',
      'x-demo-visitor/',
      'x-demo-visitor/ | display @message | filter /x',
      'x-demo-visitor|fields @message',
      'x-demo-visitor\n| display @message',
      'x-demo-visitor\n',
      'x-demo-visitor\r',
      'x-visitor.*',
      'x-(visitor)',
      'x-[a-z]+',
      'x-demo-visitor\\',
      'x visitor',
      'x_visitor',
      'x-demo-visitor`',
      'x-demo-visitor{1}',
      "x-demo-visitor'",
      'x-visitor:id',
      'x-visitante-çã',
      'a'.repeat(65),
    ];
    for (const name of attempts) {
      expect(() => loginSignalQuery(window, name), JSON.stringify(name)).toThrow(RangeError);
      expect(() => visitorHeaderPattern(name), JSON.stringify(name)).toThrow(RangeError);
    }
    // O nome válido sai só como letras em classe, algarismos e hífens: nada que feche a regex ou abra outro comando.
    const query = loginSignalQuery(window, 'x-demo-visitor-2');
    const line = query.split('\n| ').find((part) => part.includes('(?<vh>')) ?? '';
    expect(line).toBe(
      'parse @message /"name":"[Xx]-[Dd][Ee][Mm][Oo]-[Vv][Ii][Ss][Ii][Tt][Oo][Rr]-2","value":"(?<vh>[^"])/',
    );
    expect(query.split('\n| ')).toHaveLength(loginSignalQuery(window, null).split('\n| ').length + 1);
  });

  it('a janela inválida é recusada', () => {
    expect(() => loginSignalQuery({ fromMs: TO, toMs: FROM }, null)).toThrow(RangeError);
    expect(() => loginSignalQuery({ fromMs: FROM + 0.5, toMs: TO }, null)).toThrow(RangeError);
  });
});

describe('as linhas da consulta dos sinais', () => {
  const fields = (values: Record<string, string>): ResultField[] =>
    Object.entries(values).map(([field, value]) => ({ field, value }));
  const base = {
    ip: '198.51.100.7',
    ja4: JA4_BROWSER,
    method: 'POST',
    route: '/api/login',
    agent: 'Mozilla',
    requests: '13',
    with_header: '12',
    first_at: '2026-12-09 15:00:01.000',
    last_at: '2026-12-09 15:19:00.000',
    ua_sample: 'Mozilla/5.0',
  };

  it('o endereço vira o cliente do motor do ALB (o IPv4, ou o /64 do IPv6); o resto é conferido', () => {
    expect(parseLoginSignalRow(fields(base))).toEqual({
      client: '198.51.100.7',
      ja4: JA4_BROWSER,
      method: 'POST',
      route: '/api/login',
      agent: 'mozilla',
      requests: 13,
      withHeader: 12,
      firstMs: Date.parse('2026-12-09T15:00:01.000Z'),
      lastMs: Date.parse('2026-12-09T15:19:00.000Z'),
      uaSample: 'Mozilla/5.0',
    });
    expect(parseLoginSignalRow(fields({ ...base, ip: '2001:db8:1:2:3:4:5:6' }))?.client).toBe(
      '2001:db8:1:2::/64',
    );
    // Sem a coluna do cabeçalho (nenhum definido), a contagem não existe; acima das requisições, fica nelas.
    const { with_header: _, ...noHeader } = base;
    expect(parseLoginSignalRow(fields(noHeader))?.withHeader).toBeNull();
    expect(parseLoginSignalRow(fields({ ...base, with_header: '99' }))?.withHeader).toBe(13);
    // Sem impressão, a impressão é null.
    expect(parseLoginSignalRow(fields({ ...base, ja4: '-' }))?.ja4).toBeNull();
  });

  it('o que está fora do formato sai', () => {
    expect(parseLoginSignalRow(fields({ ...base, ip: 'nao-e-ip' }))).toBeNull();
    expect(parseLoginSignalRow(fields({ ...base, method: 'GET' }))).toBeNull();
    expect(parseLoginSignalRow(fields({ ...base, route: 'login' }))).toBeNull();
    expect(parseLoginSignalRow(fields({ ...base, requests: '0' }))).toBeNull();
    expect(parseLoginSignalRow(fields({ ...base, last_at: 'ontem' }))).toBeNull();
  });
});

describe('a impressão que não é de navegador', () => {
  it('pela forma: sem ALPN, só HTTP/1.1, sem SNI ou TLS abaixo do 1.3', () => {
    expect(isToolJa4(JA4_BROWSER, [], KNOWN, NOW)).toBe(false);
    expect(isToolJa4('q13d0312h3_55b375c5d22e_06cda9e17597', [], knowledge({}, true), NOW)).toBe(false);
    for (const ja4 of [
      JA4_NO_ALPN,
      JA4_OLD,
      't13d1516h1_8daaf6152771_02713d6af862',
      't13i1516h2_8daaf6152771_02713d6af862',
    ]) {
      expect(isToolJa4(ja4, [], knowledge({ [ja4]: ESTABLISHED }), NOW), ja4).toBe(true);
    }
  });

  it('a forma do navegador é conferida caractere a caractere (TCP ou QUIC, TLS 1.3, SNI, 4 algarismos, h2 ou h3, _)', () => {
    for (const ja4 of ['t13d1516h2_', 'q13d0312h3_x', JA4_BROWSER])
      expect(isBrowserShape(ja4), ja4).toBe(true);
    for (const ja4 of [
      '',
      't13d1516h2',
      'T13d1516h2_',
      'u13d1516h2_',
      't12d1516h2_',
      't13i1516h2_',
      't13d151xh2_',
      't13d15 6h2_',
      't13d1516h1_',
      't13d1516h4_',
      't13d1516H2_',
      't13d1516h2-',
      'xt13d1516h2_',
      `t13d1516h${'2'.repeat(10_000)}_`,
    ]) {
      expect(isBrowserShape(ja4), ja4.slice(0, 20)).toBe(false);
    }
  });

  it('pelo User-Agent das tentativas do próprio endereço: ferramenta e biblioteca de programa, mas não o app móvel', () => {
    const python = row({ agent: 'python-requests', uaSample: 'python-requests/2.32.3' });
    expect(isToolJa4(JA4_BROWSER, [python], KNOWN, NOW)).toBe(true);
    const empty = row({ agent: null, uaSample: null });
    expect(isToolJa4(JA4_BROWSER, [empty], KNOWN, NOW)).toBe(true);
    const app = row({ agent: 'okhttp', uaSample: 'okhttp/4.12.0' });
    expect(isToolJa4(JA4_BROWSER, [app], KNOWN, NOW)).toBe(false);
    // A linha de outra impressão não conta para esta.
    expect(isToolJa4(JA4_BROWSER, [{ ...python, ja4: JA4_OTHER_BROWSER }], KNOWN, NOW)).toBe(false);
  });

  it('pela linha de base: nova para o cliente, passado o aprendizado; no aprendizado, não', () => {
    expect(isToolJa4(JA4_OTHER_BROWSER, [], knowledge({ [JA4_BROWSER]: ESTABLISHED }), NOW)).toBe(true);
    expect(isToolJa4(JA4_OTHER_BROWSER, [], knowledge({}, true), NOW)).toBe(false);
  });
});

describe('a conferência da 990406 no log do WAF (os quatro casos)', () => {
  it('1. sinal do cabeçalho: alguma tentativa sem ele → alerta', () => {
    const verdict = decide([row({ requests: 13, withHeader: 1 })]);
    expect(verdict).toEqual({ kind: 'signal', logins: 13, withoutHeader: 12, toolJa4: false });
  });

  it('2. sinal da impressão: JA4 de ferramenta → alerta, com ou sem cabeçalho definido', () => {
    const tool = row({ ja4: JA4_NO_ALPN });
    expect(decide([tool])).toEqual({ kind: 'signal', logins: 13, withoutHeader: 0, toolJa4: true });
    expect(decide([{ ...tool, withHeader: null }], { headerChecked: false })).toMatchObject({
      kind: 'signal',
      toolJa4: true,
    });
    // O sinal vale mesmo com o resultado incompleto (o que veio já basta).
    expect(decide([tool], { complete: false })).toMatchObject({ kind: 'signal', toolJa4: true });
  });

  it('3. o log do WAF lido e nenhum sinal → nada sai', () => {
    expect(decide([row()])).toEqual({ kind: 'clean', logins: 13 });
    // Sem cabeçalho definido, só a impressão conta.
    expect(decide([row({ withHeader: null })], { headerChecked: false })).toEqual({
      kind: 'clean',
      logins: 13,
    });
    // As tentativas de outro endereço ou de outra rota não contam, com ou sem sinal.
    expect(
      decide([
        row(),
        row({ client: '203.0.113.9', ja4: JA4_NO_ALPN, withHeader: 0 }),
        row({ route: '/api/orders', withHeader: 0 }),
        row({ method: 'PUT', withHeader: 0 }),
      ]),
    ).toEqual({ kind: 'clean', logins: 13 });
  });

  it('4. sem como conferir → alerta como antes', () => {
    // Nenhuma tentativa do endereço na rota (o WAF não cobriu o endereço ou o período).
    expect(decide([])).toEqual({ kind: 'unknown', reason: 'no_logins' });
    expect(decide([row({ client: '203.0.113.9' })])).toEqual({ kind: 'unknown', reason: 'no_logins' });
    // A consulta cortada no teto ou um grupo que falhou, sem sinal no que veio.
    expect(decide([row()], { complete: false })).toEqual({ kind: 'unknown', reason: 'incomplete' });
    expect(decide([], { complete: false })).toEqual({ kind: 'unknown', reason: 'incomplete' });
    // A tentativa sem impressão (o JA4 não pôde ser conferido).
    expect(decide([row(), row({ ja4: null, requests: 2, withHeader: 2 })])).toEqual({
      kind: 'unknown',
      reason: 'no_ja4',
    });
  });
});
