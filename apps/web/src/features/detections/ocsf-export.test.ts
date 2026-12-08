import {
  OCSF_EXPORT_MAX_RECORDS,
  OCSF_EXPORT_PAGE,
  OCSF_NEXT_CURSOR_HEADER,
  OCSF_TOTAL_HEADER,
  OCSF_VERSION,
} from '@verax/shared';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/lib/api';
import { UnexpectedResponseError } from '@/lib/api-client';
import { exportOcsf, ocsfExportWindow } from './ocsf-export';

afterEach(() => vi.restoreAllMocks());

const NOW = new Date('2026-12-04T12:00:00.000Z');
const line = (uid: number) =>
  JSON.stringify({
    class_uid: 2004,
    metadata: { version: OCSF_VERSION },
    finding_info: { uid: String(uid) },
  });

/** Uma API de mentira com `total` registros, paginada pelo teto do tipo, como a rota de verdade. */
function fakeApi(total: number, render: (index: number) => string = line) {
  return vi.spyOn(api, 'getText').mockImplementation((path: string) => {
    const query = new URL(path, 'https://painel.example.com').searchParams;
    const limit = Number(query.get('limit'));
    const offset = Number(query.get('cursor') ?? '0');
    const count = Math.max(0, Math.min(limit, total - offset));
    const headers = new Headers();
    if (offset + count < total) headers.set(OCSF_NEXT_CURSOR_HEADER, String(offset + count));
    if (query.get('cursor') === null) headers.set(OCSF_TOTAL_HEADER, String(total));
    const text = Array.from({ length: count }, (_, index) => `${render(offset + index)}\n`).join('');
    return Promise.resolve({ text, headers });
  });
}

describe('exportação em OCSF pelo painel', () => {
  it('o período termina agora; o intervalo personalizado vai como está', () => {
    expect(ocsfExportWindow({ period: '7d' }, NOW)).toEqual({
      from: '2026-11-27T12:00:00.000Z',
      to: '2026-12-04T12:00:00.000Z',
    });
    const range = { from: '2026-11-01T03:00:00.000Z', to: '2026-11-02T02:59:59.999Z' };
    expect(ocsfExportWindow(range, NOW)).toEqual(range);
  });

  it('segue o cursor até o fim, com o teto de página do tipo, e junta as linhas num arquivo', async () => {
    const spy = fakeApi(2_500);
    const result = await exportOcsf('findings', { period: '30d' }, NOW);
    expect(result.rows).toBe(2_500);
    expect(result.total).toBe(2_500);
    expect(result.text.split('\n')).toHaveLength(2_501);
    expect(spy).toHaveBeenCalledTimes(3);
    const first = new URL(spy.mock.calls[0]?.[0] ?? '', 'https://painel.example.com').searchParams;
    expect(Object.fromEntries(first)).toEqual({
      type: 'findings',
      from: '2026-11-04T12:00:00.000Z',
      to: '2026-12-04T12:00:00.000Z',
      limit: String(OCSF_EXPORT_PAGE.findings.max),
    });
    expect(spy.mock.calls[0]?.[1]).toBe('application/x-ndjson');
  });

  it(`para no teto de ${OCSF_EXPORT_MAX_RECORDS} registros e diz o total`, async () => {
    fakeApi(OCSF_EXPORT_MAX_RECORDS + 1_234);
    const result = await exportOcsf('findings', { period: '90d' }, NOW);
    expect(result.rows).toBe(OCSF_EXPORT_MAX_RECORDS);
    expect(result.total).toBe(OCSF_EXPORT_MAX_RECORDS + 1_234);
  });

  it('incidentes vão com o teto de página deles', async () => {
    const spy = fakeApi(0);
    const result = await exportOcsf('incidents', { period: '24h' }, NOW);
    expect(result).toEqual({ text: '', rows: 0, total: 0 });
    expect(spy.mock.calls[0]?.[0]).toContain(`limit=${OCSF_EXPORT_PAGE.incidents.max}`);
  });

  it('recusa linha que não é registro OCSF da versão da exportação (regra 6)', async () => {
    fakeApi(3, (index) => (index === 1 ? '{"class_uid":2004,"metadata":{"version":"1.1.0"}}' : line(index)));
    await expect(exportOcsf('findings', { period: '7d' }, NOW)).rejects.toBeInstanceOf(
      UnexpectedResponseError,
    );
    fakeApi(1, () => 'isto não é JSON');
    await expect(exportOcsf('findings', { period: '7d' }, NOW)).rejects.toBeInstanceOf(
      UnexpectedResponseError,
    );
  });
});
