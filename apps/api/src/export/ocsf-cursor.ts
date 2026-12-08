import { HttpStatus } from '@nestjs/common';
import type { OcsfExportType } from '@verax/shared';
import { ApiError } from '../common/http/api-error.js';

/**
 * O cursor da exportação em OCSF: a posição do último item da página, na ordem da consulta (a data que não muda depois de
 * gravada e o ID, para desempatar), e o tipo. Para quem chama é opaco: base64url de `<f|i>.<milissegundos>.<uuid>`.
 * Um cursor de alertas não serve para incidentes, e qualquer cursor fora do formato é recusado (400).
 */
export interface OcsfCursor {
  at: Date;
  id: string;
}

const PREFIX: Readonly<Record<OcsfExportType, string>> = { findings: 'f', incidents: 'i' };

const CURSOR_PATTERN = /^([fi])\.(\d{1,15})\.([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/;

export const INVALID_CURSOR_CODE = 'INVALID_CURSOR';

export function encodeOcsfCursor(type: OcsfExportType, cursor: OcsfCursor): string {
  return Buffer.from(`${PREFIX[type]}.${cursor.at.getTime()}.${cursor.id}`, 'utf8').toString('base64url');
}

export function decodeOcsfCursor(type: OcsfExportType, text: string): OcsfCursor {
  const match = CURSOR_PATTERN.exec(Buffer.from(text, 'base64url').toString('utf8'));
  const at = match === null ? NaN : Number(match[2]);
  if (match === null || match[1] !== PREFIX[type] || !Number.isSafeInteger(at) || match[3] === undefined) {
    throw new ApiError(
      HttpStatus.BAD_REQUEST,
      'Cursor inválido. Comece a exportação de novo.',
      INVALID_CURSOR_CODE,
    );
  }
  return { at: new Date(at), id: match[3] };
}
