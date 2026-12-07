import { describe, expect, it } from 'vitest';
import {
  ALERT_EVENT_VERSION,
  alertEventExcerpt,
  MAX_ALERT_EVENT_BYTES,
  secretField,
  storedAlertEvent,
} from '../../src/alerts/alert-event.js';
import { evidenceBytes } from '../../src/alerts/finding-evidence.js';
import { REDACTED, TRUNCATED } from '../../src/alerts/raw-url-mask.js';
import { agentAlert } from './agent-fixtures.js';
import { cloudTrailAlert, wafAlert } from './fixtures.js';

type Json = Record<string, unknown>;

// Tudo fictício. O JWT e a senha são montados na hora (o gitleaks não vê segredo no arquivo).
const jwt = ['eyJhbGciOiJub25lIn0', 'eyJzdWIiOiJkZW1vIn0', 'assinaturademo'].join('.');
const senhaDeTeste = ['valor', 'que', 'nunca', 'fica'].join('-');

const excerpt = (document: unknown) => alertEventExcerpt(document) as Json;
const awsOf = (event: Json) => (event['data'] as { aws: Json }).aws;

describe('evento do alerta guardado com o achado (sem log bruto, 04/12/2026)', () => {
  it('só a regra, o agente, o decoder, a origem e os campos decodificados: nunca o log inteiro', () => {
    const event = excerpt(cloudTrailAlert());
    expect(Object.keys(event).sort()).toEqual(
      ['_excerpt', 'agent', 'data', 'decoder', 'location', 'rule', 'timestamp'].sort(),
    );
    const text = JSON.stringify(event);
    expect(text).not.toContain('full_log');
    expect(text).not.toContain('bruto');
    expect(text).not.toContain('previous_output');
    expect(text).not.toContain('evento anterior de outra conta');
    // Da regra, nem o contador nem as marcas de conformidade: só o que diz o que casou.
    expect(text).not.toContain('firedtimes');
    expect(text).not.toContain('pci_dss');
    expect(event['rule']).toEqual({
      id: '80254',
      level: 5,
      description: 'AWS Cloudtrail: signin.amazonaws.com - ConsoleLogin - User login failed.',
      groups: ['amazon', 'aws', 'authentication_failed', 'aws_cloudtrail'],
    });
    expect(event['_excerpt']).toEqual({ version: ALERT_EVENT_VERSION, omitted: 0 });
  });

  it('o que explica o alerta fica legível: o evento, a origem, o resultado e onde está o log na conta do cliente', () => {
    const aws = awsOf(excerpt(cloudTrailAlert({ account: '111111111111', sourceIp: '198.51.100.23' })));
    expect(aws).toMatchObject({
      eventName: 'ConsoleLogin',
      eventSource: 'signin.amazonaws.com',
      sourceIPAddress: '198.51.100.23',
      responseElements: { ConsoleLogin: 'Failure' },
      userIdentity: { type: 'IAMUser', userName: 'ana', accessKeyId: 'AKIAEXEMPLO000000000' },
      log_info: { log_file: 'AWSLogs/111111111111/CloudTrail/sa-east-1/2026/11/01/f.json.gz' },
    });
  });

  it('agente: o nome da instância e os campos do log decodificado, sem o log, o IP do agente nem o pré-decoder', () => {
    const event = excerpt(agentAlert({ agentName: 'web-02' }));
    expect(event['agent']).toEqual({ id: '001', name: 'web-02' });
    expect(event['decoder']).toEqual({ name: 'sshd', parent: 'sshd' });
    expect(event['location']).toBe('/var/log/auth.log');
    expect(event['data']).toEqual({ srcip: '203.0.113.9', srcport: '51234', srcuser: 'admin' });
    const text = JSON.stringify(event);
    expect(text).not.toContain('Invalid user');
    expect(text).not.toContain('10.0.0.5');
    expect(text).not.toContain('predecoder');
  });

  it('cabeçalho de credencial, URL com segredo e query mascarados como no detalhe de sempre', () => {
    const alert = wafAlert() as { data: { aws: Json & { httpRequest: Json } } };
    const event = excerpt({
      ...alert,
      data: {
        ...alert.data,
        aws: {
          ...alert.data.aws,
          httpRequest: {
            ...alert.data.aws.httpRequest,
            uri: '/redefinir/ana@cliente.example',
            args: 'senha=abc&pagina=2',
          },
        },
      },
    });
    const request = awsOf(event)['httpRequest'] as Json;
    expect((request['headers'] as Json)['authorization']).toBe(REDACTED);
    expect(request['uri']).toBe(`/redefinir/${REDACTED}`);
    expect(request['args']).toBe(`senha=${REDACTED}&pagina=2`);
    expect(JSON.stringify(event)).not.toContain('token-do-usuario-do-cliente');
  });

  it('campo com nome de segredo sai sem valor, em qualquer nível, e o JWT solto também; o id do segredo fica', () => {
    const event = excerpt(
      cloudTrailAlert({
        eventName: 'AssumeRole',
        requestParameters: {
          secretId: 'arn:aws:secretsmanager:sa-east-1:111111111111:secret:app/banco',
          tokenCode: '123456',
          passwordResetRequired: true,
          password: senhaDeTeste,
          nested: { clientSecret: senhaDeTeste, privateKeyPem: senhaDeTeste, note: `Bearer ${jwt}` },
        },
      }),
    );
    const params = awsOf(event)['requestParameters'] as Json;
    expect(params['secretId']).toBe('arn:aws:secretsmanager:sa-east-1:111111111111:secret:app/banco');
    // O nome com `password` sai mesmo quando só diz algo da senha: errar para o lado de guardar menos.
    expect(params['passwordResetRequired']).toBe(REDACTED);
    expect(params['password']).toBe(REDACTED);
    expect(params['tokenCode']).toBe(REDACTED);
    expect(params['nested']).toEqual({
      clientSecret: REDACTED,
      privateKeyPem: REDACTED,
      note: `Bearer ${REDACTED}`,
    });
    expect(JSON.stringify(event)).not.toContain(senhaDeTeste);
    expect(JSON.stringify(event)).not.toContain(jwt);
  });

  it.each([
    ['password', true],
    ['sessionToken', true],
    ['SecretAccessKey', true],
    ['x_api_key', true],
    ['Cookies', true],
    ['secretString', true],
    ['accessKeyId', false],
    ['secretId', false],
    ['passwordLastUsed', true],
    ['mfaAuthenticated', false],
    ['sessionContext', false],
    ['errorCode', false],
  ])('nome de segredo: %s → %s', (name, secret) => {
    expect(secretField(name)).toBe(secret);
  });

  it('texto longo cortado, lista longa cortada e o que passou do teto contado, nunca guardado', () => {
    const long = 'a'.repeat(1000);
    const many = Array.from({ length: 30 }, (_, index) => `item-${index}`);
    const event = excerpt(cloudTrailAlert({ requestParameters: { long, many } }));
    const params = awsOf(event)['requestParameters'] as Json;
    expect(params['long']).toBe(`${'a'.repeat(256)}${TRUNCATED}`);
    expect(params['many']).toEqual(many.slice(0, 10));
    expect((event['_excerpt'] as Json)['omitted']).toBe(20);
  });

  it('dos mais rasos para os mais fundos, até o teto: o nome do evento fica, os parâmetros grandes saem', () => {
    const huge = Object.fromEntries(
      Array.from({ length: 300 }, (_, index) => [`campo${index}`, 'x'.repeat(200)]),
    );
    const event = excerpt(cloudTrailAlert({ requestParameters: huge }));
    const aws = awsOf(event);
    expect(aws['eventName']).toBe('ConsoleLogin');
    expect(aws['sourceIPAddress']).toBe('203.0.113.50');
    expect((event['_excerpt'] as { omitted: number }).omitted).toBeGreaterThan(250);
    expect(evidenceBytes(event)).toBeLessThanOrEqual(MAX_ALERT_EVENT_BYTES);
  });

  it('cabe sempre no CHECK do banco, mesmo com a regra no máximo e os campos no limite', () => {
    const alert = cloudTrailAlert() as Json & { rule: Json };
    const label = (prefix: string) =>
      Array.from({ length: 20 }, (_, index) => `${prefix}-${index}-${'é'.repeat(120)}`);
    const event = excerpt({
      ...alert,
      location: 'ç'.repeat(2000),
      rule: {
        ...alert.rule,
        description: 'ã'.repeat(2000),
        groups: label('g'),
        mitre: { id: label('i'), tactic: label('t'), technique: label('q') },
      },
      data: Object.fromEntries(Array.from({ length: 200 }, (_, index) => [`k${index}`, 'ü'.repeat(300)])),
    });
    expect(evidenceBytes(event)).toBeLessThanOrEqual(MAX_ALERT_EVENT_BYTES);
  });

  it('chave que mexe em protótipo não entra, e a profundidade tem teto', () => {
    let deep: unknown = 'fundo';
    for (let index = 0; index < 30; index += 1) deep = { nivel: deep };
    const event = excerpt({
      ...cloudTrailAlert(),
      data: JSON.parse('{"__proto__":{"x":1},"constructor":2,"deep":0}') as unknown,
    });
    expect(Object.getPrototypeOf(event['data'])).toBe(Object.prototype);
    expect(JSON.stringify(event['data'])).toBe('{"deep":0}');
    const nested = excerpt({ ...cloudTrailAlert(), data: { deep } });
    expect(JSON.stringify(nested)).not.toContain('fundo');
  });

  it('a mesma entrada dá a mesma saída; o que não é objeto vira null', () => {
    const alert = cloudTrailAlert();
    expect(alertEventExcerpt(alert)).toEqual(alertEventExcerpt(alert));
    expect(alertEventExcerpt(null)).toBeNull();
    expect(alertEventExcerpt(['lista'])).toBeNull();
    expect(alertEventExcerpt('texto')).toBeNull();
  });

  it('do banco, só um objeto vale', () => {
    expect(storedAlertEvent({ a: 1 })).toEqual({ a: 1 });
    expect(storedAlertEvent(null)).toBeNull();
    expect(storedAlertEvent([1])).toBeNull();
    expect(storedAlertEvent('x')).toBeNull();
  });
});
