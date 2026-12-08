/**
 * Títulos fixos em português das regras da AWS no Wazuh (fase 2, PR-V7): o título do achado e, quando o aviso por
 * e-mail chegar (PR-16), o do e-mail. A descrição da regra no Wazuh cita campos do evento (`$(aws.eventName)`, o IP, o
 * bucket) e, nas regras do próprio Wazuh, é em inglês; o título é sempre o mesmo para a mesma regra e não leva nada do
 * evento (o que veio do evento fica nos campos do achado).
 *
 * Cobre toda regra local com nível acima de 0 (`infra/wazuh/config/manager/rules`): as críticas da AWS (100300 a
 * 100350, com as bases de contagem de nível 3), as do papel de leitura do nó (100202 a 100205, PR-V4'), as correlações separadas por conta (80252, 80255
 * e 80443), as dos flow logs da VPC (100400 e 100401), as dos logs das aplicações lidos do CloudWatch Logs (100500 a
 * 100504) e as da injeção barrada pelo WAF (100510 a 100512), mais o login com falha do Wazuh (80254), que o catálogo
 * da AWS também lista. As demais regras do Wazuh (o GuardDuty, cujo título vem da própria AWS, o CloudTrail genérico e
 * as genéricas que leem a linha de um grupo do CloudWatch Logs) seguem com a descrição.
 */
export const AWS_RULE_TITLES: ReadonlyMap<string, string> = new Map([
  // Regras do Wazuh que o catálogo da AWS usa, e as correlações dele separadas por conta (verax_aws_rules.xml).
  ['80252', 'Muitos objetos apagados no S3 em pouco tempo'],
  ['80254', 'Login no console com falha'],
  ['80255', 'Possível força bruta no console'],
  ['80443', 'Rajada de bloqueios do WAF vinda do mesmo IP'],
  // O papel de leitura do nó (verax_reader_rules.xml; as de nível 0 nunca viram achado).
  ['100202', 'Sessão do papel de leitura da Verax usada fora do IP do nó'],
  ['100203', 'Tentativa de entrar no papel de leitura da Verax fora do IP do nó'],
  ['100204', 'Papel de leitura da Verax alterado'],
  ['100205', 'Política do papel de leitura da Verax alterada'],
  // Regras críticas da AWS (verax_aws_critical_rules.xml).
  ['100300', 'Login no console com a conta root'],
  ['100301', 'Login no console com a conta root sem MFA'],
  ['100302', 'Login no console sem MFA'],
  ['100303', 'Chave de acesso criada para a conta root'],
  ['100304', 'Chave de acesso criada pela conta root para um usuário IAM'],
  ['100305', 'Permissão de administrador concedida'],
  ['100306', 'Permissão de administrador concedida'],
  ['100307', 'Permissão de administrador concedida'],
  ['100308', 'Papel IAM que qualquer conta pode assumir'],
  ['100309', 'Papel IAM que qualquer conta pode assumir'],
  ['100310', 'CloudTrail parado ou apagado'],
  ['100311', 'GuardDuty desligado ou silenciado'],
  ['100312', 'GuardDuty desligado ou silenciado'],
  ['100313', 'GuardDuty desligado ou silenciado'],
  ['100314', 'Bucket S3 aberto ao público'],
  ['100315', 'Grupo de segurança aberto para a internet'],
  ['100316', 'Grupo de segurança aberto para a internet em todas as portas'],
  ['100317', 'Grupo de segurança aberto para a internet em porta de administração remota'],
  ['100318', 'Grupo de segurança aberto para a internet em porta de banco de dados'],
  ['100319', 'Snapshot ou imagem compartilhada publicamente'],
  ['100320', 'Domínio transferido, destravado ou com DNS trocado'],
  ['100321', 'Conta saiu da organização ou política da organização removida'],
  ['100322', 'WAF desligado, desassociado ou sem log'],
  ['100323', 'Regras do WAF alteradas'],
  ['100324', 'Conta root usada para alterar a conta'],
  // Consenso de mercado (verax_aws_critical_rules.xml, 100325 a 100350). As bases de contagem (100341, 100343 e 100349)
  // ficam no nível 3, abaixo do corte do nó: têm título por terem nível acima de 0, mas nunca viram achado.
  ['100325', 'CloudTrail alterado'],
  ['100326', 'CloudTrail deixou de gravar eventos de gerenciamento ou de escrita'],
  ['100327', 'AWS Config parado ou apagado'],
  ['100328', 'Flow logs da VPC apagados'],
  ['100329', 'Proteção do GuardDuty reduzida'],
  ['100330', 'Usuário IAM criado'],
  ['100331', 'Senha de console criada ou trocada para um usuário IAM'],
  ['100332', 'Chave de acesso criada para outro usuário IAM'],
  ['100333', 'Política inline posta em usuário ou grupo IAM'],
  ['100334', 'MFA desativado'],
  ['100335', 'MFA desativado pela conta root'],
  ['100336', 'Provedor SAML do IAM criado ou alterado'],
  ['100337', 'Chave do KMS agendada para exclusão ou desligada'],
  ['100338', 'Bloqueio de acesso público do S3 desligado na conta'],
  ['100339', 'Bloqueio de acesso público de bucket S3 desligado ou afrouxado'],
  ['100340', 'User data de instância EC2 alterado'],
  ['100341', 'Segredo lido do Secrets Manager'],
  ['100342', 'Muitas leituras de segredos em pouco tempo'],
  ['100343', 'Parâmetro cifrado lido do Parameter Store'],
  ['100344', 'Muitos parâmetros cifrados lidos em pouco tempo'],
  ['100345', 'Liberação de modelos do Bedrock com credencial de usuário fora do console'],
  ['100346', 'Registro das invocações do Bedrock desligado'],
  ['100347', 'Guardrail do Bedrock apagado'],
  ['100348', 'Chave de API do Bedrock criada'],
  ['100349', 'Modelo do Bedrock invocado com credencial de usuário fora do console'],
  ['100350', 'Muitas invocações do Bedrock em pouco tempo com credencial de usuário fora do console'],
  // Correlações dos flow logs da VPC (verax_aws_flow_rules.xml; onboarding self-service da AWS).
  ['100400', 'Possível varredura de rede vinda do mesmo endereço'],
  ['100401', 'Insistência em porta de administração remota vinda do mesmo endereço'],
  // Os logs das aplicações lidos do CloudWatch Logs (verax_app_rules.xml; a 100502 sozinha fica abaixo do corte do nó).
  ['100500', 'Erro de sintaxe SQL no log da aplicação'],
  ['100501', 'Coluna desconhecida em consulta SQL no log da aplicação'],
  ['100502', 'Rejeição de promessa não tratada no log da aplicação'],
  ['100503', 'Rajada de rejeições de promessa não tratadas no log da aplicação'],
  ['100504', 'Redis sem memória recusando escrita no log da aplicação'],
  // A injeção barrada pelo WAF (verax_aws_waf_rules.xml).
  ['100510', 'Ataque de injeção barrado pelo WAF'],
  ['100511', 'Ataque de injeção barrado pelo WAF'],
  ['100512', 'Ataques de injeção repetidos barrados pelo WAF vindos do mesmo IP'],
]);

/** O título do achado: o fixo da regra, quando ela tem um; senão, a descrição que o Wazuh gravou no alerta. */
export function awsAlertTitle(rule: { id: string; description: string }): string {
  return AWS_RULE_TITLES.get(rule.id) ?? rule.description;
}
