import { describe, expect, it } from 'vitest';
import {
  canReadDetectionRules,
  canWriteDetectionRules,
  DETECTION_UA_FAMILIES,
  DETECTION_UA_GROUPS,
  detectionListEntriesAddSchema,
  detectionRuleCreateSchema,
  detectionRuleUpdateSchema,
  detectionListFits,
  detectionSpecLists,
  detectionUaFamilies,
  iocMatchSpecSchema,
  isDetectionEntryExpiryValid,
  isDetectionRouteGlob,
  isDetectionRuleObserving,
  normalizeDetectionCidr,
  normalizeDetectionValue,
  routeRateSpecSchema,
} from './detection-rules.js';
import { ROLES } from './permissions.js';

const routeSpec = (overrides: Record<string, unknown> = {}) => ({
  specVersion: 1,
  sourceId: null,
  host: null,
  path: '/api/v2/lookup',
  methods: [],
  statusClasses: [],
  userAgents: [],
  key: 'client',
  threshold: 300,
  windowMinutes: 1,
  allowListIds: [],
  ...overrides,
});
const LIST = '0193b7a4-6f1c-7a00-8000-000000000001';

describe('regras de detecção por cliente: o contrato', () => {
  it('a rota: literal em minúsculas, `*` num segmento inteiro, um `**` no máximo', () => {
    for (const path of [
      '/',
      '/**',
      '/api/v2/lookup',
      '/api/*/lookup',
      '/api/v2/**',
      '/**/export',
      '/a.b_c~d-e',
    ]) {
      expect(isDetectionRouteGlob(path), path).toBe(true);
    }
    for (const path of [
      '',
      'api',
      '/api/',
      '//api',
      '/API',
      '/api/v*',
      '/api/**/x/**',
      '/a/../b',
      '/a/./b',
      '/a?b=1',
      `/${'x'.repeat(129)}`,
      `/${Array.from({ length: 13 }, () => 'a').join('/')}`,
    ]) {
      expect(isDetectionRouteGlob(path), path).toBe(false);
    }
    // A entrada vai para minúsculas antes de conferir.
    expect(routeRateSpecSchema.parse(routeSpec({ path: ' /API/V2/Lookup ' })).path).toBe('/api/v2/lookup');
  });

  it('a configuração do limite por rota: estrita, com os limites de cada campo', () => {
    expect(routeRateSpecSchema.safeParse(routeSpec()).success).toBe(true);
    expect(
      routeRateSpecSchema.safeParse(
        routeSpec({ methods: ['GET', 'POST'], statusClasses: ['4xx'], userAgents: ['script', 'chrome'] }),
      ).success,
    ).toBe(true);
    const refused: Record<string, unknown>[] = [
      { specVersion: 2 },
      { threshold: 0 },
      { threshold: 1_000_001 },
      { windowMinutes: 0 },
      { windowMinutes: 61 },
      { methods: ['GET', 'GET'] },
      { methods: ['TRACE'] },
      { statusClasses: ['6xx'] },
      { userAgents: ['curl', 'curl'] },
      { userAgents: ['navegador'] },
      { key: 'host' },
      { host: 'app exemplo' },
      { sourceId: 'balanceador' },
      { allowListIds: [LIST, LIST] },
      { regex: '.*' },
    ];
    for (const overrides of refused) {
      expect(routeRateSpecSchema.safeParse(routeSpec(overrides)).success, JSON.stringify(overrides)).toBe(
        false,
      );
    }
  });

  it('a configuração dos IOCs: ao menos uma lista e ao menos um lugar', () => {
    const spec = { specVersion: 1, listIds: [LIST], albTraffic: true, findings: false };
    expect(iocMatchSpecSchema.safeParse(spec).success).toBe(true);
    expect(iocMatchSpecSchema.safeParse({ ...spec, listIds: [] }).success).toBe(false);
    expect(iocMatchSpecSchema.safeParse({ ...spec, albTraffic: false }).success).toBe(false);
    expect(
      iocMatchSpecSchema.safeParse({ ...spec, listIds: Array.from({ length: 6 }, () => LIST) }).success,
    ).toBe(false);
    expect(detectionSpecLists('ioc_match', iocMatchSpecSchema.parse(spec))).toEqual([
      { id: LIST, kinds: ['ip_cidr', 'ja4'], purpose: 'ioc' },
    ]);
    expect(
      detectionSpecLists('route_rate', routeRateSpecSchema.parse(routeSpec({ allowListIds: [LIST] }))),
    ).toEqual([{ id: LIST, kinds: ['ip_cidr'], purpose: 'allow' }]);
  });

  it('a lista de IOCs pode ser de endereços ou de impressões JA4; a de isenção, só de endereços', () => {
    const [ioc] = detectionSpecLists(
      'ioc_match',
      iocMatchSpecSchema.parse({ specVersion: 1, listIds: [LIST], albTraffic: true, findings: false }),
    );
    const [allow] = detectionSpecLists(
      'route_rate',
      routeRateSpecSchema.parse(routeSpec({ allowListIds: [LIST] })),
    );
    if (ioc === undefined || allow === undefined) throw new Error('listas ausentes');
    expect(detectionListFits(ioc, { kind: 'ja4', purpose: 'ioc' })).toBe(true);
    expect(detectionListFits(ioc, { kind: 'ip_cidr', purpose: 'ioc' })).toBe(true);
    expect(detectionListFits(ioc, { kind: 'ja4', purpose: 'allow' })).toBe(false);
    expect(detectionListFits(ioc, { kind: 'domain', purpose: 'ioc' })).toBe(false);
    expect(detectionListFits(allow, { kind: 'ja4', purpose: 'allow' })).toBe(false);
    expect(detectionListFits(allow, { kind: 'ip_cidr', purpose: 'allow' })).toBe(true);
  });

  it('criar e alterar: o tipo decide a configuração; nível de 5 a 12; MITRE só técnica', () => {
    const base = { name: 'Limite na consulta', level: 10, mitre: 'T1499.002' };
    expect(
      detectionRuleCreateSchema.safeParse({ ...base, kind: 'route_rate', spec: routeSpec() }).success,
    ).toBe(true);
    expect(
      detectionRuleCreateSchema.safeParse({ ...base, kind: 'ioc_match', spec: routeSpec() }).success,
    ).toBe(false);
    for (const level of [4, 13, 7.5]) {
      expect(
        detectionRuleCreateSchema.safeParse({ ...base, level, kind: 'route_rate', spec: routeSpec() })
          .success,
      ).toBe(false);
    }
    expect(
      detectionRuleCreateSchema.safeParse({ ...base, mitre: 'TA0040', kind: 'route_rate', spec: routeSpec() })
        .success,
    ).toBe(false);
    expect(
      detectionRuleCreateSchema.safeParse({
        ...base,
        name: 'x'.repeat(81),
        kind: 'route_rate',
        spec: routeSpec(),
      }).success,
    ).toBe(false);
    expect(detectionRuleUpdateSchema.safeParse({}).success).toBe(false);
    expect(detectionRuleUpdateSchema.safeParse({ enabled: false }).success).toBe(true);
    expect(detectionRuleUpdateSchema.safeParse({ observeHours: 169 }).success).toBe(false);
    expect(detectionRuleUpdateSchema.safeParse({ kind: 'ioc_match' }).success).toBe(false);
  });

  it('endereços e faixas na forma guardada, com os pisos', () => {
    const cases: [string, string | null][] = [
      ['203.0.113.7', '203.0.113.7/32'],
      [' 203.0.113.0/24 ', '203.0.113.0/24'],
      ['10.0.0.0/8', '10.0.0.0/8'],
      ['10.0.0.0/7', null],
      ['203.0.113.7/24', null],
      ['203.0.113.07', null],
      ['256.0.0.1', null],
      ['2001:DB8::1', '2001:db8::1/128'],
      ['2001:db8:0:0:0:0:0:1', '2001:db8::1/128'],
      ['2001:db8::/32', '2001:db8::/32'],
      ['2001:db8:0:1::/64', '2001:db8:0:1::/64'],
      ['2001:db8::/15', null],
      ['2001:db8::1/64', null],
      ['::ffff:203.0.113.7', '203.0.113.7/32'],
      ['::ffff:203.0.113.0/120', '203.0.113.0/24'],
      ['2001:db8::1::2', null],
      ['exemplo', null],
      ['203.0.113.7/32/1', null],
    ];
    for (const [input, expected] of cases) expect(normalizeDetectionCidr(input), input).toBe(expected);
  });

  it('os outros tipos de lista: JA4, domínio e texto', () => {
    expect(normalizeDetectionValue('ja4', 'T13D1516H2_8DAAF6152771_02713D6AF862')).toBe(
      't13d1516h2_8daaf6152771_02713d6af862',
    );
    expect(normalizeDetectionValue('ja4', 't13d1516h2_8daaf6152771')).toBeNull();
    expect(normalizeDetectionValue('domain', 'Malicioso.Exemplo.')).toBe('malicioso.exemplo');
    expect(normalizeDetectionValue('domain', '*.exemplo')).toBeNull();
    expect(normalizeDetectionValue('domain', 'exemplo')).toBeNull();
    expect(normalizeDetectionValue('string', '  cabeçalho-x  ')).toBe('cabeçalho-x');
    expect(normalizeDetectionValue('string', 'a\u0007b')).toBeNull();
    expect(normalizeDetectionValue('string', 'x'.repeat(201))).toBeNull();
  });

  it('os grupos de User-Agent são famílias do motor, e a seleção abre os grupos', () => {
    for (const families of Object.values(DETECTION_UA_GROUPS)) {
      for (const family of families) expect(DETECTION_UA_FAMILIES).toContain(family);
    }
    expect(detectionUaFamilies(['script', 'curl', 'chrome'])).toEqual([
      'curl',
      'wget',
      'python',
      'go',
      'okhttp',
      'java',
      'node',
      'php',
      'postman',
      'chrome',
    ]);
  });

  it('quem lê e quem cadastra', () => {
    for (const role of ROLES) {
      expect(canReadDetectionRules(role), role).toBe(role === 'admin_verax' || role === 'admin_cliente');
      expect(canWriteDetectionRules(role), role).toBe(role === 'admin_verax' || role === 'admin_cliente');
    }
  });

  it('a observação: o modo observe sempre; o alert até o fim dela', () => {
    const now = new Date('2026-11-30T12:00:00.000Z');
    expect(isDetectionRuleObserving({ mode: 'observe', observeUntil: null }, now)).toBe(true);
    expect(isDetectionRuleObserving({ mode: 'alert', observeUntil: null }, now)).toBe(false);
    expect(isDetectionRuleObserving({ mode: 'alert', observeUntil: '2026-11-30T12:00:01.000Z' }, now)).toBe(
      true,
    );
    expect(
      isDetectionRuleObserving({ mode: 'alert', observeUntil: new Date('2026-11-30T12:00:00.000Z') }, now),
    ).toBe(false);
  });

  it('os valores de uma vez: até 500, com validade de até 365 dias', () => {
    const entries = Array.from({ length: 500 }, (_, i) => ({ value: `203.0.113.${i % 250}` }));
    expect(detectionListEntriesAddSchema.safeParse({ entries }).success).toBe(true);
    expect(detectionListEntriesAddSchema.safeParse({ entries: [...entries, { value: 'x' }] }).success).toBe(
      false,
    );
    expect(detectionListEntriesAddSchema.safeParse({ entries: [] }).success).toBe(false);
    expect(detectionListEntriesAddSchema.safeParse({ entries: [{ value: 'x', note: 'a\nb' }] }).success).toBe(
      false,
    );
    const now = new Date('2026-11-30T12:00:00.000Z');
    expect(isDetectionEntryExpiryValid(new Date('2027-11-30T12:00:00.000Z'), now)).toBe(true);
    expect(isDetectionEntryExpiryValid(new Date('2027-11-30T12:00:00.001Z'), now)).toBe(false);
    expect(isDetectionEntryExpiryValid(now, now)).toBe(false);
  });
});
