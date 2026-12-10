import type { IpNetworkType } from '@verax/shared';

/** O tipo de rede de um endereço (pela tabela de reputação do nó): o detalhe do alerta e a tela Bloqueios. */
export const IP_NETWORK_LABELS: Readonly<Record<IpNetworkType, string>> = {
  hosting: 'Nuvem ou hospedagem',
  residential: 'Provedor residencial',
  mobile: 'Operadora móvel',
  unknown: 'Não identificado',
};
