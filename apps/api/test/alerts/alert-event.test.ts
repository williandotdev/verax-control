import { describe, expect, it } from 'vitest';
import {
  ALERT_EVENT_VERSION,
  alertEventExcerpt,
  MAX_ALERT_EVENT_BYTES,
  secretField,
  sensitiveField,
  storedAlertEvent,
} from '../../src/alerts/alert-event.js';
import { evidenceBytes } from '../../src/alerts/finding-evidence.js';
import { REDACTED, TRUNCATED } from '../../src/alerts/raw-url-mask.js';
import { agentAlert, fimAlert } from './agent-fixtures.js';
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
    // Verdadeiro e falso nunca são segredo, nem com `password` no nome (o Wazuh os grava como texto).
    expect(params['passwordResetRequired']).toBe('true');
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
    ['errorCode', false],
    // A lista de nomes da máscara das URLs (`sensitiveName`), inclusive em português.
    ['senha', true],
    ['secret_key', true],
    ['secretKey', true],
    ['sessionid', true],
    ['credential', true],
    ['chave', true],
    ['signature', true],
    ['DB_PASSWORD', true],
    ['code', true],
    ['authorizationCode', true],
    // O que só identifica ou descreve o segredo, o código que não é segredo e o SID do Windows ficam.
    ['keyName', false],
    ['kmsKeyId', false],
    ['secretArn', false],
    ['tokenType', false],
    ['httpStatusCode', false],
    ['subjectUserSid', false],
    ['TicketEncryptionType', false],
    ['userName', false],
  ])('nome de segredo: %s → %s', (name, secret) => {
    expect(secretField(name)).toBe(secret);
  });

  it('objeto que só reúne campos sobre o segredo é aberto; texto com o mesmo nome sai', () => {
    expect(sensitiveField('sessionContext', true)).toBeNull();
    expect(sensitiveField('accessKeyDetails', true)).toBeNull();
    expect(sensitiveField('accessKeyDetails')).toBe('secret');
    expect(sensitiveField('credentials', true)).toBe('secret');
  });

  it.each([
    ['email', 'personal'],
    ['userEmail', 'personal'],
    ['telefone', 'personal'],
    ['phoneNumber', 'personal'],
    ['cpf', 'personal'],
    ['firstName', 'personal'],
    ['dataNascimento', 'personal'],
    ['MobileVersion', null],
    ['emailVerified', null],
  ])('nome de dado pessoal: %s → %s', (name, kind) => {
    expect(sensitiveField(name)).toBe(kind);
  });

  it('segredo e dado pessoal pelo nome do campo, em qualquer nível, e no par { name, value }', () => {
    const event = excerpt(
      agentAlert({
        decoder: 'json',
        data: {
          senha: senhaDeTeste,
          secret_key: senhaDeTeste,
          secretKey: senhaDeTeste,
          sessionid: senhaDeTeste,
          credential: senhaDeTeste,
          chave: senhaDeTeste,
          signature: senhaDeTeste,
          email: 'ana@cliente.example',
          telefone: '+55 11 91234-5678',
          app: { usuario: 'ana', login: 'falhou', tentativa: 3, mfaAuthenticated: 'false' },
          env: [
            { name: 'DB_PASSWORD', value: senhaDeTeste },
            { name: 'AMBIENTE', value: 'producao' },
          ],
          tags: [{ Key: 'api_token', Value: senhaDeTeste }],
        },
      }),
    );
    const data = event['data'] as Json;
    for (const name of [
      'senha',
      'secret_key',
      'secretKey',
      'sessionid',
      'credential',
      'chave',
      'signature',
    ]) {
      expect(data[name], name).toBe(REDACTED);
    }
    expect(data['email']).toBe(REDACTED);
    expect(data['telefone']).toBe(REDACTED);
    expect(data['app']).toEqual({ usuario: 'ana', login: 'falhou', tentativa: 3, mfaAuthenticated: 'false' });
    // O nome do par fica (diz o que era); o valor sai pelo nome que ele carrega.
    expect(data['env']).toEqual([
      { name: 'DB_PASSWORD', value: REDACTED },
      { name: 'AMBIENTE', value: 'producao' },
    ]);
    expect(data['tags']).toEqual([{ Key: 'api_token', Value: REDACTED }]);
    const text = JSON.stringify(event);
    expect(text).not.toContain(senhaDeTeste);
    expect(text).not.toContain('ana@cliente.example');
    expect(text).not.toContain('91234');
  });

  it('documento num texto solto sai; ids, hashes, contas e e-mail de quem agiu ficam', () => {
    const hash = 'a'.repeat(8) + '12345678901234' + 'b'.repeat(42);
    const event = excerpt(
      agentAlert({
        data: {
          msg: 'cadastro recusado para o cpf 123.456.789-09 e o cnpj 12345678000195, cartão 4111111111111111',
          colado: 'cliente12345678909',
          conta: '111111111111',
          instancia: 'i-0123456789abcdef0',
          sha256: hash,
          arn: 'arn:aws:sts::111111111111:assumed-role/Admin/ana@cliente.example',
        },
      }),
    );
    const data = event['data'] as Json;
    expect(data['msg']).toBe(
      `cadastro recusado para o cpf ${REDACTED} e o cnpj ${REDACTED}, cartão ${REDACTED}`,
    );
    expect(data['colado']).toBe(`cliente${REDACTED}`);
    expect(data['conta']).toBe('111111111111');
    expect(data['instancia']).toBe('i-0123456789abcdef0');
    expect(data['sha256']).toBe(hash);
    expect(data['arn']).toBe('arn:aws:sts::111111111111:assumed-role/Admin/ana@cliente.example');
  });

  it('o caminho do objeto no S3 (`key` ao lado do `bucketName`) fica; uma chave solta, não', () => {
    const event = excerpt(
      cloudTrailAlert({
        eventName: 'GetObject',
        requestParameters: {
          bucketName: 'dados-do-cliente',
          key: 'relatorios/2026/11/vendas.csv',
          outro: { key: senhaDeTeste },
        },
      }),
    );
    expect(awsOf(event)['requestParameters']).toEqual({
      bucketName: 'dados-do-cliente',
      key: 'relatorios/2026/11/vendas.csv',
      outro: { key: REDACTED },
    });
  });

  it('integridade de arquivo (FIM) do agente: o caminho, o que mudou e quem mudou; nunca o conteúdo (diff)', () => {
    const alert = fimAlert() as Json & { syscheck: Json };
    const event = excerpt({
      ...alert,
      syscheck: {
        ...alert.syscheck,
        event: 'modified',
        changed_attributes: ['size', 'md5', 'sha256'],
        size_before: '700',
        perm_after: 'rw-r-----',
        uname_after: 'root',
        md5_before: '0123456789abcdef0123456789abcdef',
        sha256_after: 'f'.repeat(64),
        diff: 'linha nova: deploy ALL=(ALL) NOPASSWD: ALL',
        audit: { user: { id: '1000', name: 'deploy' }, process: { id: '4321', name: '/usr/bin/vim' } },
        tags: ['rotulo-do-cliente'],
      },
    });
    expect(event['syscheck']).toEqual({
      path: '/etc/sudoers',
      event: 'modified',
      mode: 'scheduled',
      changed_attributes: ['size', 'md5', 'sha256'],
      audit: { user: { id: '1000', name: 'deploy' }, process: { id: '4321', name: '/usr/bin/vim' } },
      size_before: '700',
      size_after: '755',
      perm_after: 'rw-r-----',
      uname_after: 'root',
      md5_before: '0123456789abcdef0123456789abcdef',
      sha256_after: 'f'.repeat(64),
    });
    expect(event['location']).toBe('syscheck');
    const text = JSON.stringify(event);
    expect(text).not.toContain('NOPASSWD');
    expect(text).not.toContain('rotulo-do-cliente');
    expect(text).not.toContain("File '/etc/sudoers' modified");
  });

  it('a lista fica na ordem de origem, mesmo com itens de profundidades diferentes', () => {
    const event = excerpt(agentAlert({ data: { lista: [{ a: { b: 1 } }, 'x', { c: 2 }, ['y']] } }));
    expect((event['data'] as Json)['lista']).toEqual([{ a: { b: 1 } }, 'x', { c: 2 }, ['y']]);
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
