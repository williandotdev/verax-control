import { ocsfExportCursorSchema } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { ApiError } from '../common/http/api-error.js';
import { decodeOcsfCursor, encodeOcsfCursor } from './ocsf-cursor.js';

const POSITION = { at: new Date('2026-12-04T12:00:00.123Z'), id: '0193a1b2-0000-7000-8000-000000000001' };

describe('cursor da exportação em OCSF', () => {
  it('volta à mesma posição e passa no formato que a consulta aceita', () => {
    for (const type of ['findings', 'incidents'] as const) {
      const cursor = encodeOcsfCursor(type, POSITION);
      expect(ocsfExportCursorSchema.safeParse(cursor).success).toBe(true);
      expect(decodeOcsfCursor(type, cursor)).toEqual(POSITION);
    }
  });

  it('o cursor de um tipo não serve para o outro, e texto fora do formato é recusado (400)', () => {
    const bad = (text: string) => Buffer.from(text, 'utf8').toString('base64url');
    const cases = [
      ['incidents', encodeOcsfCursor('findings', POSITION)],
      ['findings', bad('f.1.nao-e-uuid')],
      ['findings', bad(`f.-1.${POSITION.id}`)],
      ['findings', bad(`f.9999999999999999.${POSITION.id}`)],
      ['findings', bad(`x.1.${POSITION.id}`)],
      ['findings', 'qualquer-coisa'],
    ] as const;
    for (const [type, cursor] of cases) {
      try {
        decodeOcsfCursor(type, cursor);
        expect.unreachable(`aceitou ${cursor}`);
      } catch (error) {
        expect(error).toBeInstanceOf(ApiError);
        expect((error as ApiError).getStatus()).toBe(400);
      }
    }
  });
});
