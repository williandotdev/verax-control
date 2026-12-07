import { z } from 'zod';
import { paginatedSchema, withPagination } from './pagination.js';

/**
 * Agentes do Wazuh nas instâncias do cliente (VMs e EC2 dele), que falam com o manager do nó dedicado. Desligado por
 * padrão em cada nó (WAZUH_AGENTS no node.conf e `wazuh_agents` no Terraform do nó). O painel só lê: a lista vem do
 * manager pelo host e pelo worker; as instruções de instalação vêm da configuração do nó.
 */

/**
 * Versão do agente nos comandos de instalação: a mesma do manager do nó (`infra/node/compose.wazuh.yaml`; um teste da
 * API confere). O manager recusa agente mais novo que ele (`allow_higher_versions`, o padrão), então os dois sobem
 * juntos.
 */
export const WAZUH_AGENT_VERSION = '4.14.11';
/** Eventos dos agentes (conexão segura, com a chave de cada agente). */
export const WAZUH_AGENT_EVENTS_PORT = 1514;
/** Registro (enrollment) com a senha do nó. */
export const WAZUH_AGENT_ENROLLMENT_PORT = 1515;
/** Grupo de todo agente do nó: a configuração central (agent.conf) dele é a do nó. */
export const WAZUH_AGENT_GROUP = 'default';
/** Limite de agentes por nó, sem ajuste no node.conf (WAZUH_AGENTS_MAX), e o teto do ajuste. */
export const WAZUH_AGENTS_DEFAULT_MAX = 50;
export const WAZUH_AGENTS_MAX_LIMIT = 500;
/** A lista vem do manager a cada minuto; passado isto sem lista nova, o painel avisa que ela está desatualizada. */
export const WAZUH_AGENTS_STALE_MINUTES = 10;

export const AGENT_PACKAGE_KINDS = ['deb-amd64', 'deb-arm64', 'rpm-x86_64', 'rpm-aarch64', 'msi'] as const;
export type AgentPackageKind = (typeof AGENT_PACKAGE_KINDS)[number];

export interface AgentPackage {
  file: string;
  url: string;
  /** SHA-512 publicado pela Wazuh em packages.wazuh.com/4.x/checksums/wazuh/<versão>/<arquivo>.sha512. */
  sha512: string;
}

const PACKAGES_BASE = 'https://packages.wazuh.com/4.x';

/**
 * Pacotes oficiais do agente na versão do manager, com o SHA-512 que a Wazuh publica para cada um (conferido no
 * download do pacote, no dia da versão). O comando de instalação confere o hash antes de instalar: um pacote trocado
 * no caminho (ou no servidor, depois desta versão) não chega a rodar.
 */
export const WAZUH_AGENT_PACKAGES: Readonly<Record<AgentPackageKind, AgentPackage>> = {
  'deb-amd64': {
    file: `wazuh-agent_${WAZUH_AGENT_VERSION}-1_amd64.deb`,
    url: `${PACKAGES_BASE}/apt/pool/main/w/wazuh-agent/wazuh-agent_${WAZUH_AGENT_VERSION}-1_amd64.deb`,
    sha512:
      'be316bf792cf03c5af52d82b989d73771c47d3aab3e847bd97d5bfe65903fb3d510d5959348d69a3d23ab8e648161c716dd07e1d261856538315918e8e370ca6',
  },
  'deb-arm64': {
    file: `wazuh-agent_${WAZUH_AGENT_VERSION}-1_arm64.deb`,
    url: `${PACKAGES_BASE}/apt/pool/main/w/wazuh-agent/wazuh-agent_${WAZUH_AGENT_VERSION}-1_arm64.deb`,
    sha512:
      '4e22844696a1269cbbee20c2c322cf7ed68874dd3460add77afbdd2767be722f6c47ed6d0996cf6d1a925d4b0b6e1adf3d1df52ede63ffabc62402b1b9c50f67',
  },
  'rpm-x86_64': {
    file: `wazuh-agent-${WAZUH_AGENT_VERSION}-1.x86_64.rpm`,
    url: `${PACKAGES_BASE}/yum/wazuh-agent-${WAZUH_AGENT_VERSION}-1.x86_64.rpm`,
    sha512:
      '7c7b4038ffce2b5b75c0623f4d9ac79eeaba5647f455939d20a2822fe9d22dcda88640e20cb046384aad8838cf8bfa4fc1f00f76922fdbf70cd201c9daf200a9',
  },
  'rpm-aarch64': {
    file: `wazuh-agent-${WAZUH_AGENT_VERSION}-1.aarch64.rpm`,
    url: `${PACKAGES_BASE}/yum/wazuh-agent-${WAZUH_AGENT_VERSION}-1.aarch64.rpm`,
    sha512:
      '2999a4e0f83269ed1f8ffd2e912cae5cccc97a0bf262edb4692c89ad731dc76cdcf5109849aed0054aab4dd1959ec6f9a80587c76e5c7943cffa9ebb39fb711d',
  },
  msi: {
    file: `wazuh-agent-${WAZUH_AGENT_VERSION}-1.msi`,
    url: `${PACKAGES_BASE}/windows/wazuh-agent-${WAZUH_AGENT_VERSION}-1.msi`,
    sha512:
      'ef7416efc09b01267a9fbccb40b64512c57743aa1f7d41800148f61778b2c2757b44fbcc6ee8fe4ab1a4cb32a8fd31712f825f08b62d61ca56e490542072609e',
  },
};

/** Estado do agente, como o manager informa: conectado, desconectado, registrado aguardando, nunca conectou. */
export const AGENT_STATUSES = ['active', 'disconnected', 'pending', 'never_connected'] as const;
export type AgentStatus = (typeof AGENT_STATUSES)[number];

/** Id do agente no manager do nó: três dígitos ou mais (o 000 é o próprio manager e nunca aparece). */
export const WAZUH_AGENT_ID_PATTERN = /^\d{3,6}$/;

/**
 * Origem de um achado que veio de um agente (alerta da instância do cliente): `agent:<id>`, no lugar da conta. Os
 * dois-pontos não aparecem em nenhum identificador de conta (12 dígitos da AWS, projeto da GCP, 32 hexadecimais do
 * Cloudflare), então um agente nunca se confunde com uma conta.
 */
export const WAZUH_AGENT_REF_PATTERN = /^agent:\d{3,6}$/;
export const wazuhAgentRefSchema = z.string().regex(WAZUH_AGENT_REF_PATTERN, { error: 'agente inválido' });

export function wazuhAgentRef(agentId: string): string {
  return `agent:${agentId}`;
}

/** O id do agente de uma origem `agent:<id>`; null quando a origem é uma conta. */
export function agentIdOfRef(ref: string): string | null {
  return WAZUH_AGENT_REF_PATTERN.test(ref) ? ref.slice('agent:'.length) : null;
}

/** Texto vindo da instância (nome, sistema, IP): limitado e sem caractere de controle. */
const instanceText = (max: number) =>
  z
    .string()
    .min(1)
    .max(max)
    .regex(/^[^\p{Cc}]+$/u, { error: 'caractere de controle' });

export const agentSchema = z.strictObject({
  id: z.uuid(),
  agentId: z.string().regex(WAZUH_AGENT_ID_PATTERN),
  name: instanceText(128),
  /** IP de onde o agente fala com o manager (`any` antes da primeira conexão: ele chega pelo NAT do cliente). */
  ip: instanceText(64).nullable(),
  osName: instanceText(128).nullable(),
  osVersion: instanceText(64).nullable(),
  osPlatform: instanceText(32).nullable(),
  /** Versão do agente, como ele informa (ex.: `Wazuh v4.14.9`). */
  version: instanceText(32).nullable(),
  status: z.enum(AGENT_STATUSES),
  lastKeepAliveAt: z.iso.datetime().nullable(),
  registeredAt: z.iso.datetime().nullable(),
});
export type Agent = z.infer<typeof agentSchema>;

export const agentListQuerySchema = withPagination({ status: z.enum(AGENT_STATUSES).optional() });
export type AgentListQuery = z.infer<typeof agentListQuerySchema>;

/** A lista paginada e a hora da última lista que chegou do manager (null: nenhuma ainda). */
export const agentListSchema = paginatedSchema(agentSchema).extend({ syncedAt: z.iso.datetime().nullable() });
export type AgentList = z.infer<typeof agentListSchema>;

/**
 * Situação dos agentes neste ambiente, para o painel:
 * - `disabled`: o nó não tem os agentes ligados (ou o cliente da sessão não é o do nó);
 * - `allowlist_pending`: ligado, mas as faixas de saída do cliente ainda não foram liberadas no firewall;
 * - `ready`: pode instalar.
 */
export const AGENT_INSTALL_STATUSES = ['disabled', 'allowlist_pending', 'ready'] as const;
export type AgentInstallStatus = (typeof AGENT_INSTALL_STATUSES)[number];

export const agentInstallSchema = z.strictObject({
  status: z.enum(AGENT_INSTALL_STATUSES),
  /** IP fixo do manager para os agentes (WAZUH_MANAGER e WAZUH_REGISTRATION_SERVER). Null com `disabled`. */
  managerAddress: z.ipv4().nullable(),
  eventsPort: z.literal(WAZUH_AGENT_EVENTS_PORT),
  enrollmentPort: z.literal(WAZUH_AGENT_ENROLLMENT_PORT),
  group: z.literal(WAZUH_AGENT_GROUP),
  version: z.literal(WAZUH_AGENT_VERSION),
  /** Faixas de IP de saída do cliente liberadas no firewall do nó. */
  allowedSources: z.array(z.cidrv4()).max(20),
  /** CA do certificado do registro (PEM): o agente confere o manager antes de mandar a senha. Não é segredo. */
  caCertificate: z.string().max(8192).nullable(),
  /**
   * Senha de registro do nó: só para quem administra (`agents:enroll`), só com `ready` e com vaga no limite. Nunca vai
   * para o log nem para a auditoria (que registra só que as instruções foram vistas).
   */
  enrollmentPassword: z
    .string()
    .regex(/^[A-Za-z0-9]{32,64}$/)
    .nullable(),
  /** Quem pode ver a senha, mesmo quando ela não vem nesta resposta. */
  canEnroll: z.boolean(),
  registered: z.number().int().min(0),
  maxAgents: z.number().int().min(1).max(WAZUH_AGENTS_MAX_LIMIT),
});
export type AgentInstall = z.infer<typeof agentInstallSchema>;
