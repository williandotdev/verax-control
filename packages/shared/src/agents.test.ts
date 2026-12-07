import { describe, expect, it } from 'vitest';
import {
  AGENT_PACKAGE_KINDS,
  agentIdOfRef,
  agentInstallSchema,
  agentSchema,
  WAZUH_AGENT_PACKAGES,
  WAZUH_AGENT_VERSION,
  wazuhAgentRef,
  wazuhAgentRefSchema,
} from './agents.js';

const agent = {
  id: '018f2c1e-0000-7000-8000-0000000e0001',
  agentId: '001',
  name: 'web-01',
  ip: '198.51.100.20',
  osName: 'Ubuntu',
  osVersion: '24.04.1 LTS',
  osPlatform: 'ubuntu',
  version: 'Wazuh v4.14.9',
  status: 'active',
  lastKeepAliveAt: '2026-11-04T12:00:00.000Z',
  registeredAt: '2026-11-01T09:00:00.000Z',
};

describe('agentes do Wazuh', () => {
  it('o agente é de uma versão final da 4.14.x: nada de release candidate nem de 5.x (decisão de 04/12/2026)', () => {
    // O caminho oficial para a 5.0 parte de agentes na 4.14.x; um RC nunca chega a uma instância do cliente.
    expect(WAZUH_AGENT_VERSION).toMatch(/^4\.14\.(0|[1-9]\d*)$/);
    for (const kind of AGENT_PACKAGE_KINDS) {
      // packages.wazuh.com é o repositório de produção; os de pré-lançamento ficam em packages-dev.wazuh.com.
      expect(new URL(WAZUH_AGENT_PACKAGES[kind].url).host).toBe('packages.wazuh.com');
    }
    expect(new Set(AGENT_PACKAGE_KINDS.map((kind) => WAZUH_AGENT_PACKAGES[kind].sha512)).size).toBe(
      AGENT_PACKAGE_KINDS.length,
    );
  });

  it('os pacotes são os oficiais da versão do manager, com o SHA-512 publicado', () => {
    for (const kind of AGENT_PACKAGE_KINDS) {
      const { file, url, sha512 } = WAZUH_AGENT_PACKAGES[kind];
      expect(url.startsWith('https://packages.wazuh.com/4.x/')).toBe(true);
      expect(url.endsWith(`/${file}`)).toBe(true);
      expect(file).toContain(WAZUH_AGENT_VERSION);
      expect(sha512).toMatch(/^[0-9a-f]{128}$/);
    }
  });

  it('o agente vindo da instância: texto sem caractere de controle e id no formato do manager', () => {
    expect(agentSchema.safeParse(agent).success).toBe(true);
    expect(agentSchema.safeParse({ ...agent, name: 'web\u001b[31m' }).success).toBe(false);
    expect(agentSchema.safeParse({ ...agent, agentId: '1' }).success).toBe(false);
    expect(agentSchema.safeParse({ ...agent, status: 'removed' }).success).toBe(false);
    expect(agentSchema.safeParse({ ...agent, extra: true }).success).toBe(false);
  });

  it('a origem `agent:<id>` dos achados dos agentes: ida e volta, e nada que pareça conta', () => {
    expect(wazuhAgentRef('001')).toBe('agent:001');
    expect(wazuhAgentRefSchema.safeParse('agent:001').success).toBe(true);
    expect(agentIdOfRef('agent:123456')).toBe('123456');
    for (const ref of [
      '111122223333',
      'verax-prod-123',
      'agent:',
      'agent:1',
      'agent:0011223',
      'xagent:001',
    ]) {
      expect(agentIdOfRef(ref)).toBeNull();
      expect(wazuhAgentRefSchema.safeParse(ref).success).toBe(false);
    }
  });

  it('as instruções: a senha de registro só no formato do install.sh, ou nula', () => {
    const install = {
      status: 'ready',
      managerAddress: '203.0.113.10',
      eventsPort: 1514,
      enrollmentPort: 1515,
      group: 'default',
      version: WAZUH_AGENT_VERSION,
      allowedSources: ['198.51.100.0/28'],
      caCertificate: '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n',
      enrollmentPassword: null,
      canEnroll: false,
      registered: 3,
      maxAgents: 50,
    };
    expect(agentInstallSchema.safeParse(install).success).toBe(true);
    expect(agentInstallSchema.safeParse({ ...install, enrollmentPassword: 'com espaço' }).success).toBe(
      false,
    );
    expect(agentInstallSchema.safeParse({ ...install, allowedSources: ['0.0.0.0'] }).success).toBe(false);
    expect(agentInstallSchema.safeParse({ ...install, eventsPort: 1515 }).success).toBe(false);
  });
});
