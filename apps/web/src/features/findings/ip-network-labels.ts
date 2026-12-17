import type { IpNetworkType, IpReputationList } from '@verax/shared';

/** O tipo de rede de um endereço (pela tabela de reputação do nó): o detalhe do alerta e a tela Bloqueios. */
export const IP_NETWORK_LABELS: Readonly<Record<IpNetworkType, string>> = {
  hosting: 'Nuvem ou hospedagem',
  residential: 'Provedor residencial',
  mobile: 'Operadora móvel',
  unknown: 'Não identificado',
};

/** As listas públicas em que o endereço está: o detalhe do alerta e o PDF da exportação do incidente. */
export const IP_LIST_LABELS: Readonly<Record<IpReputationList, { label: string; detail: string }>> = {
  spamhaus_drop: {
    label: 'Spamhaus DROP',
    detail: 'redes sequestradas ou de operadores criminosos',
  },
  tor_exit: { label: 'Saída do Tor', detail: 'quem está atrás do endereço não se identifica' },
};
