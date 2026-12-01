import {
  DETECTION_ENTRIES_PER_REQUEST,
  type DetectionList,
  type DetectionListKind,
  type DetectionListPurpose,
  type DetectionRule,
  type DetectionRuleKind,
  type IocMatchSpec,
  type RouteRateSpec,
} from '@verax/shared';
import { formatTimestamp } from '@/lib/format';

/** Os textos da tela das regras por cliente. */

export const RULE_KIND_LABELS: Readonly<Record<DetectionRuleKind, string>> = {
  route_rate: 'Limite de requisições por rota',
  ioc_match: 'Endereços de uma lista de IOCs',
};

export const LIST_KIND_LABELS: Readonly<Record<DetectionListKind, string>> = {
  ip_cidr: 'Endereços e faixas (IP ou CIDR)',
  ja4: 'Impressões JA4',
  domain: 'Domínios',
  string: 'Textos',
};

export const LIST_PURPOSE_LABELS: Readonly<Record<DetectionListPurpose, string>> = {
  ioc: 'IOC (acusa)',
  allow: 'Isenção (não conta)',
};

/** A severidade que o nível dá, na escala de sempre. */
export function levelLabel(level: number): string {
  const severity = level >= 12 ? 'crítica' : level >= 10 ? 'alta' : level >= 7 ? 'média' : 'baixa';
  return `${level} (${severity})`;
}

/** O que a regra faz, numa linha. */
export function ruleSummary(rule: DetectionRule, lists: readonly DetectionList[] = []): string {
  if (rule.kind === 'route_rate') {
    const spec: RouteRateSpec = rule.spec;
    const by = spec.key === 'client' ? 'endereço' : 'família de User-Agent';
    const filters = [
      spec.methods.length > 0 ? spec.methods.join('/') : null,
      spec.statusClasses.length > 0 ? spec.statusClasses.join('/') : null,
      spec.userAgents.length > 0 ? `UA: ${spec.userAgents.join(', ')}` : null,
      spec.host,
    ].filter((part): part is string => part !== null);
    const where = filters.length > 0 ? ` (${filters.join(' · ')})` : '';
    return `${spec.path}${where}: ${spec.threshold} em ${spec.windowMinutes} min por ${by}`;
  }
  const spec: IocMatchSpec = rule.spec;
  const names = spec.listIds.map((id) => lists.find((list) => list.id === id)?.name ?? 'lista removida');
  const where = [
    spec.albTraffic ? 'tráfego do balanceador' : null,
    spec.findings ? 'alertas das outras fontes' : null,
  ]
    .filter((part): part is string => part !== null)
    .join(' e ');
  return `${names.join(', ')}, no ${where}`;
}

/** O estado da regra agora. */
export function ruleState(rule: DetectionRule): string {
  if (!rule.enabled) return 'Desligada';
  if (rule.mode === 'observe') return 'Observando (até mudar o modo)';
  if (rule.observing && rule.observeUntil !== null)
    return `Observando até ${formatTimestamp(rule.observeUntil)}`;
  return 'Alertando';
}

/** Os valores colados, um por linha (vazias e repetidas saem), até o máximo de um pedido. */
export function parseEntryLines(text: string): { values: string[]; overflow: boolean } {
  const values = [
    ...new Set(
      text
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line.length > 0),
    ),
  ];
  return {
    values: values.slice(0, DETECTION_ENTRIES_PER_REQUEST),
    overflow: values.length > DETECTION_ENTRIES_PER_REQUEST,
  };
}
