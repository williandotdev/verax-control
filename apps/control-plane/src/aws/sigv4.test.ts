import { describe, expect, it } from 'vitest';
import { encodeRfc3986, signRequest } from './sigv4.js';

/** O exemplo `get-vanilla` da suíte de testes da Signature Version 4 publicada pela AWS. */
const EXAMPLE = {
  accessKeyId: 'AKIDEXAMPLE',
  secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY',
};

describe('assinatura das chamadas à AWS (SigV4)', () => {
  it('fecha com o exemplo get-vanilla da AWS', () => {
    const headers = signRequest(
      { method: 'GET', url: new URL('https://example.amazonaws.com/'), headers: {}, body: Buffer.alloc(0) },
      EXAMPLE,
      'us-east-1',
      'service',
      new Date('2015-08-30T12:36:00Z'),
      false,
    );
    expect(headers.authorization).toBe(
      'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31',
    );
    expect(headers['x-amz-date']).toBe('20150830T123600Z');
  });

  it('assina a credencial temporária e o hash do corpo', () => {
    const headers = signRequest(
      {
        method: 'PUT',
        url: new URL('https://b.s3.us-east-1.amazonaws.com/sites/a/x.js'),
        headers: {},
        body: Buffer.from('x'),
      },
      { ...EXAMPLE, sessionToken: 'tok' },
      'us-east-1',
      's3',
      new Date('2026-12-03T00:00:00Z'),
    );
    expect(headers.authorization).toContain(
      'SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token',
    );
    expect(headers['x-amz-security-token']).toBe('tok');
    expect(headers.host).toBeUndefined();
  });

  it('codifica como a RFC 3986', () => {
    expect(encodeRfc3986("a b!'()*~")).toBe('a%20b%21%27%28%29%2A~');
  });
});
