import { describe, expect, it } from 'vitest';
import {
  countByCollection,
  fromRestValue,
  ImportFormatError,
  main,
  parseExport,
} from './importar-firestore.js';

const TENANT = '01JC0000000000000000000000';

const exported = JSON.stringify({
  exportedAt: '2026-12-02T22:00:00Z',
  documents: [
    {
      path: `tenants/${TENANT}`,
      fields: {
        slug: { stringValue: 'cliente-demo-a' },
        version: { integerValue: '3' },
        ratio: { doubleValue: 0.5 },
        active: { booleanValue: true },
        note: { nullValue: null },
        createdAt: { timestampValue: '2026-11-04T12:00:00.123456Z' },
        billing: { mapValue: { fields: { graceUntil: { timestampValue: '2026-12-01T00:00:00Z' } } } },
        empty: { mapValue: {} },
        tags: { arrayValue: { values: [{ stringValue: 'a' }, { integerValue: '2' }] } },
        none: { arrayValue: {} },
      },
    },
    { path: `tenants/${TENANT}/transitions/abc`, fields: { to: { stringValue: 'active' } } },
    { path: `tenants/${TENANT}/transitions/def`, fields: {} },
    { path: 'slugs/cliente-demo-a', fields: { tenantId: { stringValue: TENANT } } },
  ],
});

describe('importação da exportação do Firestore', () => {
  it('converte os valores REST nos do domínio (o que o SDK devolveria)', () => {
    const [tenant, ...rest] = parseExport(exported);
    expect(tenant).toEqual({
      collection: 'tenants',
      id: TENANT,
      data: {
        slug: 'cliente-demo-a',
        version: 3,
        ratio: 0.5,
        active: true,
        note: null,
        createdAt: new Date('2026-11-04T12:00:00.123Z'),
        billing: { graceUntil: new Date('2026-12-01T00:00:00Z') },
        empty: {},
        tags: ['a', 2],
        none: [],
      },
    });
    expect(rest.map((document) => `${document.collection}|${document.id}`)).toEqual([
      `tenants/${TENANT}/transitions|abc`,
      `tenants/${TENANT}/transitions|def`,
      'slugs|cliente-demo-a',
    ]);
  });

  it('conta por coleção com os ids do meio escondidos', () => {
    expect([...countByCollection(parseExport(exported))]).toEqual([
      ['slugs', 1],
      ['tenants', 1],
      ['tenants/*/transitions', 2],
    ]);
  });

  it('recusa o que não sabe converter, sem citar o valor', () => {
    expect(() => fromRestValue({ bytesValue: 'c2VncmVkbw==' }, 'x.y')).toThrow(ImportFormatError);
    expect(() => fromRestValue({ integerValue: '9007199254740993' }, 'x.n')).toThrow(/x\.n/);
    expect(() => fromRestValue({ stringValue: 'a', integerValue: '1' }, 'x')).toThrow(ImportFormatError);
    expect(() => parseExport('{"documents":[{"path":"tenants"}]}')).toThrow(/caminho inválido/);
    expect(() => parseExport('não é json')).toThrow(/não é JSON/);
  });

  it('--conferir só conta, sem banco; sem DATABASE_URL não grava', async () => {
    const lines: string[] = [];
    const io = { env: {}, out: (line: string) => lines.push(line), readFile: () => exported };
    expect(await main({ ...io, argv: ['--arquivo=x.json', '--conferir'] })).toBe(0);
    expect(lines).toEqual(['slugs: 1', 'tenants: 1', 'tenants/*/transitions: 2', 'total: 4']);
    expect(await main({ ...io, argv: ['--arquivo=x.json'] })).toBe(2);
    expect(lines.at(-1)).toBe('DATABASE_URL não definida: nada foi gravado.');
    expect(lines.join('\n')).not.toContain('cliente-demo-a');
  });
});
