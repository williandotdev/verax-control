import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  formatNodeSyncAwsCredential,
  NODE_SYNC_AWS_MAX_SESSION_TOKEN_LENGTH,
  NODE_SYNC_AWS_STS_BODY,
  NODE_SYNC_AWS_STS_BODY_SHA256,
  nodeSyncAwsAmzDate,
  nodeSyncAwsAuthorization,
  nodeSyncAwsCanonicalRequest,
  nodeSyncAwsDate,
  type NodeSyncAwsIdentity,
  parseNodeSyncAwsCredential,
} from './node-sync-aws.js';
import { NODE_SYNC_PLATFORMS } from './node-sync.js';

// Valores de exemplo, no formato (não são credenciais).
const IDENTITY: NodeSyncAwsIdentity = {
  accessKeyId: 'ASIAEXEMPLO0000000000',
  amzDate: '20261214T120000Z',
  signature: 'a'.repeat(64),
  sessionToken: 'IQoJb3JpZ2luX2VjEXEMPLO+token/ABC==',
};
const AUDIENCE = 'https://conta.exemplo.com.br/v1/node-sync';

describe('identidade do nó na AWS', () => {
  it('o nó na AWS é uma plataforma que sincroniza', () => {
    expect(NODE_SYNC_PLATFORMS).toContain('aws');
  });

  it('o hash do corpo fixo é o SHA-256 dele', () => {
    expect(createHash('sha256').update(NODE_SYNC_AWS_STS_BODY).digest('hex')).toBe(
      NODE_SYNC_AWS_STS_BODY_SHA256,
    );
  });

  it('formata e lê de volta as quatro partes', () => {
    const value = formatNodeSyncAwsCredential(IDENTITY);
    expect(value.startsWith('vxaws1.ASIA')).toBe(true);
    expect(parseNodeSyncAwsCredential(value)).toEqual(IDENTITY);
  });

  it.each([
    ['outro prefixo', `vxaws2.${IDENTITY.accessKeyId}.${IDENTITY.amzDate}.${IDENTITY.signature}.abc=`],
    ['chave fixa (AKIA)', formatNodeSyncAwsCredential({ ...IDENTITY, accessKeyId: 'AKIAEXEMPLO0000000000' })],
    ['data que não existe', formatNodeSyncAwsCredential({ ...IDENTITY, amzDate: '20261340T120000Z' })],
    ['data fora do formato', formatNodeSyncAwsCredential({ ...IDENTITY, amzDate: '2026-12-14T12:00:00Z' })],
    ['assinatura curta', formatNodeSyncAwsCredential({ ...IDENTITY, signature: 'a'.repeat(63) })],
    ['assinatura em maiúsculas', formatNodeSyncAwsCredential({ ...IDENTITY, signature: 'A'.repeat(64) })],
    ['token com espaço', formatNodeSyncAwsCredential({ ...IDENTITY, sessionToken: 'abc def' })],
    ['token vazio', formatNodeSyncAwsCredential({ ...IDENTITY, sessionToken: '' })],
    ['parte a mais', `${formatNodeSyncAwsCredential(IDENTITY)}.x`],
    [
      'token grande demais',
      formatNodeSyncAwsCredential({
        ...IDENTITY,
        sessionToken: 'A'.repeat(NODE_SYNC_AWS_MAX_SESSION_TOKEN_LENGTH + 1),
      }),
    ],
  ])('recusa %s', (_label, value) => {
    expect(parseNodeSyncAwsCredential(value)).toBeUndefined();
  });

  it('aceita o token no maior tamanho', () => {
    const big = { ...IDENTITY, sessionToken: 'A'.repeat(NODE_SYNC_AWS_MAX_SESSION_TOKEN_LENGTH) };
    expect(parseNodeSyncAwsCredential(formatNodeSyncAwsCredential(big))).toEqual(big);
  });

  it('lê e escreve o x-amz-date', () => {
    expect(nodeSyncAwsDate('20261214T120000Z')?.toISOString()).toBe('2026-12-14T12:00:00.000Z');
    expect(nodeSyncAwsAmzDate(new Date('2026-12-14T12:00:00.987Z'))).toBe('20261214T120000Z');
    expect(nodeSyncAwsDate('20260229T000000Z')).toBeUndefined();
  });

  it('monta a requisição canônica com os cabeçalhos fixos e o audience', () => {
    expect(nodeSyncAwsCanonicalRequest(IDENTITY, AUDIENCE)).toBe(
      [
        'POST',
        '/',
        '',
        'content-type:application/x-www-form-urlencoded; charset=utf-8',
        'host:sts.us-east-1.amazonaws.com',
        'x-amz-date:20261214T120000Z',
        `x-amz-security-token:${IDENTITY.sessionToken}`,
        `x-verax-node-sync-audience:${AUDIENCE}`,
        '',
        'content-type;host;x-amz-date;x-amz-security-token;x-verax-node-sync-audience',
        NODE_SYNC_AWS_STS_BODY_SHA256,
      ].join('\n'),
    );
  });

  it('monta o Authorization do SigV4 com o escopo do dia', () => {
    expect(nodeSyncAwsAuthorization(IDENTITY)).toBe(
      `AWS4-HMAC-SHA256 Credential=${IDENTITY.accessKeyId}/20261214/us-east-1/sts/aws4_request, ` +
        'SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-verax-node-sync-audience, ' +
        `Signature=${IDENTITY.signature}`,
    );
  });
});
