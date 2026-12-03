import type { Permission, Role } from '@verax/shared';

/** Um passo do tour guiado da demonstração. */
export interface TourStep {
  id: string;
  title: string;
  body: string;
  /** Tela do passo (caminho e busca). Sem ela, o passo fica na tela em que o tour está. */
  path?: string;
  /**
   * Seletores do elemento destacado, em ordem de preferência. Um alvo que existe mas está escondido (menu recolhido
   * no celular) passa a vez ao seguinte; sem alvo visível, o cartão aparece no centro, sem destaque.
   */
  target?: readonly string[];
  /** Só entra no tour de quem tem a permissão: para os outros, a tela ou o elemento nem existem. */
  permission?: Permission;
  /** Só para estes papéis, como a entrada do menu que tem `roles` (a tela das regras de detecção). */
  roles?: readonly Role[];
  /** Link de saída, aberto em outra aba. */
  link?: { href: string; label: string };
  /**
   * Passo que mostra um exemplo: o primeiro incidente ou alerta do cliente da sessão, ou a primeira conta AWS dele (na
   * aba "Ataques web"), buscado na hora (o admin da Verax pode ter trocado de cliente). Sem nenhum, o passo fica na lista
   * (`path`).
   */
  example?: 'incident' | 'finding' | 'aws-account';
}

/** Endereço do site da Verax, para o convite do fim do tour. */
export const VERAX_SITE = 'https://veraxsistemas.com.br';

const tour = (name: string) => `[data-tour="${name}"]`;
/** Os alvos de tela ficam dentro do conteúdo da página (fora do menu e do cabeçalho). */
const inMain = (name: string) => `main ${tour(name)}`;

/**
 * O percurso: a tela Detecções, a postura e os ativos, a administração e o convite final. Cada texto descreve só o que a
 * tela mostra; os passos com `permission` saem do tour de quem não vê aquela tela.
 */
export const TOUR_STEPS: readonly TourStep[] = [
  {
    id: 'deteccoes-situacao',
    path: '/',
    target: [tour('deteccoes-situacao')],
    title: 'Detecções: está tudo bem?',
    body: 'A tela de entrada. Em cima, o mais grave agora; logo abaixo, a coleta, a nota de postura, as decisões pendentes e o radar das últimas 24 horas. No computador, o resumo fica numa coluna ao lado da lista; "Recolher" deixa só as contagens numa linha e a lista ocupa a largura toda.',
  },
  {
    id: 'deteccoes-decisoes',
    path: '/',
    target: [tour('deteccoes-decisoes'), tour('deteccoes-situacao')],
    title: 'O que decidir agora',
    body: 'Cada cartão é uma decisão esperando alguém, com atalho para a lista já filtrada: incidentes sem responsável, casos e vulnerabilidades com alerta alto ou crítico, alertas fora dos casos e, para a Verax, alertas de contas não cadastradas. O botão da coleta, acima, abre a saúde de cada fonte.',
  },
  {
    id: 'deteccoes-radar',
    path: '/',
    target: [tour('deteccoes-radar'), tour('deteccoes-situacao')],
    title: 'Radar das últimas 24 horas',
    body: 'Cada ponto é um caso de detecção: o canto é a origem (AWS, GCP, Cloudflare ou agentes), a distância do centro é a idade, a forma e a cor, a severidade, e o tamanho, quantos alertas reúne; o anel marca incidente aberto. Passe o mouse, use as setas ou "Ver em tabela"; Enter abre o caso.',
  },
  {
    id: 'deteccoes-origens',
    path: '/',
    target: [tour('deteccoes-origens')],
    permission: 'tower:read',
    title: 'De onde vêm as requisições',
    body: 'No topo, um ponto por país, no tamanho do volume, pelos logs de acesso do load balancer da AWS, em 24 horas, 7 ou 30 dias. A onda é requisição recente; o vermelho, país com muitas suspeitas. Ao lado, as principais origens. Só aparece para quem autoriza a leitura; "Recolher" traz a lista para cima.',
  },
  {
    id: 'seletor-cliente',
    path: '/',
    target: [tour('seletor-cliente')],
    permission: 'session:switch_tenant',
    title: 'Um cliente por vez',
    body: 'A equipe da Verax escolhe aqui qual cliente está vendo. A troca vale só para esta sessão, fica registrada na auditoria e tira da tela os dados do cliente anterior. Os clientes são cadastrados em Clientes, no grupo Verax do menu, cada um já com o primeiro administrador dele.',
  },
  {
    id: 'casos',
    path: '/',
    target: [inMain('deteccoes-lista'), inMain('deteccoes-visao')],
    permission: 'findings:read',
    title: 'Casos: os alertas já agrupados',
    body: 'Na visão Casos, alertas com a mesma origem e o mesmo alvo ficam num caso só, por prioridade, na fila de detecção ou de postura. Marque as caixas para tratar vários de uma vez (legítimo, resolvido, promover a incidente), com motivo; em "Operações recentes", dá para desfazer por 24 horas.',
  },
  {
    id: 'vulnerabilidades',
    path: '/?visao=vulnerabilidades',
    target: [inMain('deteccoes-lista'), inMain('deteccoes-visao')],
    permission: 'findings:read',
    title: 'Vulnerabilidades: risco, não alerta',
    body: 'As CVEs do Inspector e dos agentes são risco mapeado, não ataque: ficam fora dos alertas e dos incidentes, numa visão própria, agrupada por pacote, recurso ou conta. Atualizou o openssl em todo lugar? "Tratar" resolve o grupo inteiro de uma vez.',
  },
  {
    id: 'deteccoes-lista',
    path: '/?visao=alertas',
    target: [inMain('deteccoes-lista'), inMain('filtros')],
    permission: 'incidents:read',
    title: 'Alerta, validação, incidente',
    body: 'Na visão Alertas, cada evento suspeito numa linha, para validar: pode ser falso positivo. Quando a ameaça é real, quem opera promove o alerta a incidente, com nota de risco e responsável; a coluna Incidente mostra o que falta validar. Troque para "Incidentes" para ver só os confirmados.',
  },
  {
    id: 'deteccoes-filtros',
    path: '/?visao=alertas',
    target: [inMain('filtros')],
    permission: 'findings:read',
    title: 'Um filtro para tudo',
    body: 'Busque por título, usuário, IP, recurso ou conta e filtre por período (inclusive datas escolhidas), severidade e status; em "Mais filtros", fonte, conta e tática ou técnica do MITRE. O endereço guarda os filtros, e "Exportar CSV", no alto da tela, leva a lista filtrada.',
  },
  {
    id: 'incidente',
    path: '/',
    example: 'incident',
    target: [tour('incidente-resumo')],
    permission: 'incidents:read',
    title: 'Detalhe do incidente',
    body: 'O detalhe abre na coluna ao lado da lista, no lugar do resumo: a severidade e a nota de risco, o resumo em português com o primeiro passo, o tratamento (status e responsável), os alertas confirmados (com "Remover do incidente") e os ativos envolvidos. O X volta ao resumo.',
  },
  {
    id: 'alerta-validacao',
    path: '/',
    example: 'finding',
    target: [tour('alerta-validacao'), tour('achado-triagem')],
    permission: 'findings:triage',
    title: 'Validar o alerta',
    body: 'No detalhe do alerta, "O que você decide?": "É uma ameaça real" abre um incidente, com os relacionados já marcados; "É esperado" marca como legítimo, e o painel oferece uma exceção para alertas iguais; "Ainda não sei" deixa em análise. Anexar a um incidente aberto e resolver ficam em "Mais opções".',
  },
  {
    id: 'deteccoes-analise',
    path: '/?analise=mitre',
    target: [inMain('deteccoes-analise')],
    permission: 'reports:read',
    title: 'Análise: MITRE ATT&CK',
    body: 'Ao lado de "Lista", as análises do período: Resumo, MITRE ATT&CK, Regras, Entidades e Resposta a incidentes. No MITRE, as 14 táticas, com os casos, os alertas e os incidentes de cada uma; clique numa tática para filtrar a lista. As tabelas exportam em CSV.',
  },
  {
    id: 'postura',
    path: '/postura',
    target: [inMain('postura-contas')],
    permission: 'posture:read',
    title: 'Postura cloud',
    body: 'A configuração de cada conta AWS é conferida todo dia pelo papel somente leitura. Cada conta mostra a nota, a evolução e as checagens reprovadas; mais abaixo, o que corrigir, do mais grave ao menos grave, com o porquê e o passo a passo.',
  },
  {
    id: 'ativos',
    path: '/ativos',
    target: [inMain('ativos-abas')],
    permission: 'assets:read',
    title: 'Ativos e identidades',
    body: 'O inventário de cada conta AWS, lido por um papel somente leitura: usuários IAM, chaves de acesso, instâncias EC2, buckets S3 e security groups, cada item com o risco e o motivo.',
  },
  {
    id: 'alertas-sem-dono',
    path: '/alertas-sem-dono',
    target: [inMain('sem-dono-contas')],
    permission: 'unowned_alerts:read',
    title: 'Alertas sem dono',
    body: 'Só a equipe da Verax vê esta fila: alertas que não pertencem a nenhum cliente. As contas que mais aparecem mostram o que falta cadastrar, com atalho para o cadastro da conta.',
  },
  {
    id: 'auditoria',
    path: '/auditoria',
    target: [inMain('tabela')],
    permission: 'audit:read',
    title: 'Auditoria',
    body: 'Tudo o que foi feito no painel do cliente: quem fez, o quê, quando e de onde. Os registros não podem ser alterados nem apagados.',
  },
  {
    id: 'usuarios',
    path: '/cadastros/usuarios',
    target: [inMain('tabela')],
    permission: 'users:read',
    title: 'Usuários',
    body: 'Toda conta nasce com uma senha temporária, mostrada uma única vez a quem criou. No primeiro acesso, a pessoa troca a senha e cadastra o MFA, obrigatório para entrar no painel.',
  },
  {
    id: 'fontes',
    path: '/cadastros/contas',
    target: [inMain('fontes-abas'), inMain('tabela')],
    permission: 'cloud_accounts:read',
    title: 'Fontes',
    body: 'Tudo o que o Verax lê, em abas: as contas cloud (AWS, GCP e Cloudflare) e os agentes dos servidores. Na AWS, "Conectar com AWS" cria um papel de leitura sem chave, e você autoriza as fontes de log que o Verax encontra. O Verax só lê.',
  },
  {
    id: 'ataques-web',
    path: '/cadastros/contas',
    example: 'aws-account',
    target: ['#aws-ataques-web'],
    permission: 'cloud_accounts:read',
    title: 'Ataques web pelo log do ALB',
    body: 'Na conta AWS, a aba "Ataques web" lê o log de acesso dos balanceadores autorizados: varredura, força bruta e acesso depois de muitas falhas. Cada balanceador observa antes de alertar, e você declara as rotas sensíveis e as fontes confiáveis.',
  },
  {
    id: 'protecao',
    path: '/cadastros/protecao',
    target: [inMain('tabela')],
    permission: 'protected_resources:read',
    title: 'Lista de proteção',
    body: 'Aqui ficam as contas, identidades e recursos críticos do cliente: um incidente que envolva um deles ganha 15 pontos na nota de risco.',
  },
  {
    id: 'excecoes',
    path: '/cadastros/excecoes',
    target: [inMain('tabela')],
    permission: 'alert_exceptions:read',
    title: 'Exceções',
    body: 'Os comportamentos esperados, criados aqui ou na validação de um alerta ("É esperado"). Criar a exceção já resolve os alertas em aberto que ela cobre, fora os que estão num incidente.',
  },
  {
    id: 'regras',
    path: '/cadastros/regras',
    target: [inMain('tabela')],
    permission: 'cloud_accounts:read',
    roles: ['admin_verax', 'admin_cliente'],
    title: 'Regras de detecção do cliente',
    body: 'Os limites por rota (o login, o checkout) e as listas de IOCs ajustados ao cliente. A equipe da Verax cadastra; os administradores do cliente veem o que está valendo. Toda regra nova observa por 24 horas antes de alertar.',
  },
  {
    id: 'plano',
    path: '/cadastros/plano',
    target: ['main [aria-labelledby="plano-atual"]'],
    permission: 'plan:read',
    title: 'Plano e uso',
    body: 'O plano do ambiente e quanto dele já está em uso: contas, usuários, volume de logs e histórico. Passar do volume não para a coleta nem descarta log; para ampliar, fale com a Verax.',
  },
  {
    id: 'escalonamento',
    path: '/cadastros/escalonamento',
    target: ['main [aria-labelledby="contato-situacao"]'],
    permission: 'escalation_contact:read',
    title: 'Contato de escalonamento',
    body: 'Quem a Verax e a sua equipe acionam num incidente grave. O endereço só recebe os avisos críticos depois de confirmar pelo link do e-mail, sem detalhes do incidente, e pode deixar de receber pelo link de qualquer aviso.',
  },
  {
    id: 'tema',
    target: [tour('tema')],
    title: 'Tema claro ou escuro',
    body: 'Escolha aqui o tema claro, o escuro ou o mesmo do sistema. A escolha fica salva neste navegador.',
  },
  {
    id: 'fim',
    title: 'Gostou? Contrate pelo site',
    body: 'Você conheceu o Verax Control de ponta a ponta. Para monitorar as contas da sua empresa, fale com a Verax pelo site.',
    link: { href: VERAX_SITE, label: 'veraxsistemas.com.br' },
  },
];

/** O percurso de quem tem estas permissões e este papel. */
export function tourStepsFor(
  { permissions, role }: { permissions: readonly Permission[]; role: Role },
  steps: readonly TourStep[] = TOUR_STEPS,
): TourStep[] {
  return steps.filter(
    (step) =>
      (!step.permission || permissions.includes(step.permission)) &&
      (!step.roles || step.roles.includes(role)),
  );
}
