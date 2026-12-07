import type { FindingWafEvidence } from '@verax/shared';

/**
 * Os textos da evidência do log do WAF lido de passagem (`GET /v1/findings/:id/evidence`, versão 2). Os códigos são
 * abertos: o que a tela não conhece aparece pelo próprio código, sem quebrar o resto.
 */

type Counter = keyof FindingWafEvidence['counters'];

export const WAF_EVIDENCE_COUNTERS: readonly { key: Counter; label: string }[] = [
  { key: 'requests', label: 'Requisições' },
  { key: 'allowed', label: 'Liberadas pelo WAF' },
  { key: 'clients', label: 'Endereços' },
  { key: 'userAgents', label: 'User-Agents diferentes' },
  { key: 'countries', label: 'Países' },
  { key: 'identifiers', label: 'Identificadores diferentes na rota' },
  { key: 'routes', label: 'Rotas' },
];

const RULE_TEXTS: Readonly<Record<string, string>> = {
  '990700':
    'Um cliente que não é navegador (biblioteca HTTP ou ferramenta) teve requisições liberadas pelo WAF em rotas da aplicação.',
  '990701':
    'Caminhos sensíveis ou de administração foram pedidos e o WAF deixou passar: a aplicação recebeu as requisições.',
  '990702':
    'A mesma impressão TLS (JA4) apareceu em muitos endereços, quase um por requisição, ou trocando de User-Agent: o padrão de proxies residenciais e de robôs que se disfarçam.',
  '990703':
    'Uma impressão TLS (JA4) que este ambiente não conhecia apareceu numa rota de autenticação ou sensível.',
  '990704':
    'Muitos identificadores diferentes foram pedidos na mesma rota, quase um por requisição: o padrão de quem percorre os registros de outras pessoas.',
  '990705':
    'Uma regra gerenciada da AWS reconheceu um ataque, mas está em contagem (COUNT): a requisição chegou à aplicação.',
  '990603': 'A impressão TLS (JA4) está numa lista de IOCs deste ambiente.',
};

export function wafRuleText(ruleId: string): string | null {
  return Object.hasOwn(RULE_TEXTS, ruleId) ? (RULE_TEXTS[ruleId] ?? null) : null;
}

const NOTE_TEXTS: Readonly<Record<string, string>> = {
  counts_are_floor: 'A consulta chegou ao limite de linhas: as contagens são o mínimo.',
  clients_summed:
    'Os endereços foram somados de várias rotas: o mesmo endereço pode ter contado mais de uma vez.',
  script_client:
    'O cliente se identificou como biblioteca HTTP ou ferramenta (o User-Agent, que ele mesmo escolhe).',
  mobile_app_library:
    'A biblioteca é a de apps móveis (okhttp, Dart), com uma impressão TLS nova neste ambiente: pode ser a versão nova do seu app, ou alguém imitando o app.',
  secret_path_allowed:
    'Um caminho de segredo (.env, .git, chaves, cópias de banco) foi liberado pelo WAF. Confira o que a aplicação respondeu.',
  one_client_per_request:
    'Quase um endereço por requisição: o padrão de proxies residenciais ou de uma botnet.',
  many_user_agents:
    'A mesma impressão TLS com muitos User-Agents: o cliente troca de User-Agent para se disfarçar.',
  ja4_established:
    'A impressão é comum neste ambiente (vista em muitas horas de vários dias): os limites valeram três vezes mais.',
  ja4_new_for_tenant:
    'A impressão é nova neste ambiente: nunca vista, de menos de um dia, ou sumida há 7 dias.',
  identifiers_enumerated: 'Quase um identificador diferente por requisição.',
  distributed: 'Vindo de mais de três endereços.',
  counted_not_blocked:
    'A regra está em contagem no seu WAF: ela marca, mas não barra. Considere passá-la para bloqueio.',
  ioc_list: 'A impressão está numa lista de IOCs cadastrada pela equipe da Verax para este ambiente.',
};

export function wafEvidenceNoteText(note: string): string {
  return Object.hasOwn(NOTE_TEXTS, note) ? (NOTE_TEXTS[note] ?? note) : `Observação do servidor: ${note}.`;
}

const ACTION_TEXTS: Readonly<Record<string, string>> = {
  allow: 'liberada',
  block: 'barrada',
  count: 'contada',
  captcha: 'CAPTCHA',
  challenge: 'desafio',
  other: 'outra ação',
};

export const wafActionText = (code: string): string =>
  Object.hasOwn(ACTION_TEXTS, code) ? (ACTION_TEXTS[code] ?? code) : code;

const ROUTE_KIND_TEXTS: Readonly<Record<string, string>> = {
  probe: 'caminho de sonda conhecido',
  admin: 'administração',
  auth: 'autenticação',
  sensitive: 'rota sensível (saldo, pagamento, extrato)',
  static: 'arquivo estático',
  root: 'página inicial',
  api: 'API',
  page: 'página',
};

export function wafRouteKindText(kind: string | null): string | null {
  if (kind === null) return null;
  return Object.hasOwn(ROUTE_KIND_TEXTS, kind) ? (ROUTE_KIND_TEXTS[kind] ?? kind) : kind;
}

const MANAGED_GROUP_TEXTS: Readonly<Record<string, string>> = {
  'core-rule-set': 'Conjunto básico (OWASP)',
  'sql-database': 'Injeção de SQL',
  'known-bad-inputs': 'Entradas maliciosas conhecidas',
  'linux-os': 'Ataques a Linux',
  'unix-os': 'Ataques a Unix',
  'windows-os': 'Ataques a Windows',
  'php-app': 'Aplicações PHP',
  'wordpress-app': 'WordPress',
  'admin-protection': 'Proteção de administração',
  'anonymous-ip-list': 'Endereços anônimos (VPN, Tor, hospedagem)',
  'amazon-ip-reputation-list': 'Reputação de IP da Amazon',
  atp: 'Proteção contra tomada de conta (ATP)',
  acfp: 'Proteção contra criação fraudulenta de contas (ACFP)',
};

/** "Injeção de SQL: SQLi_QueryArguments". */
export function wafManagedRuleText(rule: string): string {
  const at = rule.indexOf(':');
  const group = at < 0 ? rule : rule.slice(0, at);
  const name = at < 0 ? '' : rule.slice(at + 1);
  const label = Object.hasOwn(MANAGED_GROUP_TEXTS, group) ? (MANAGED_GROUP_TEXTS[group] ?? group) : group;
  return name === '' ? label : `${label}: ${name}`;
}
