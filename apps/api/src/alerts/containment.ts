import { isIP } from 'node:net';
import type { SeveritySignal } from './severity-adjust.js';

/**
 * O ponto de encaixe do sinal de contenção (03/12/2026): "o IP de origem já está bloqueado no WAF do cliente". Quem responde
 * é a frente "Bloqueios do WAF + XDR", que lê os IP sets e as regras do WAF de cada cliente; enquanto ela não existir, o
 * `FindingStore` não recebe nenhuma fonte e nada muda.
 *
 * **Como ligar** quando a frente existir: implementar `ContainmentSource` (por exemplo, uma classe sobre a tabela que ela
 * gravar, com a consulta por prefixo) e passá-la em `FindingStoreOptions.containment` (pelo `storeOptions` de cada coletor,
 * como as listas de IOCs). O `FindingStore` pergunta uma vez por alerta com IP, fora da transação, e uma falha da consulta
 * nunca impede a gravação: o alerta entra com a severidade sem o sinal.
 *
 * O sinal é **fraco** (`severity-adjust.ts`): o bloqueio de agora não prova que a requisição do evento foi barrada (a regra
 * pode ter entrado depois, ou valer só para outra Web ACL). Ele rebaixa um degrau, nunca um crítico, e nunca um alerta que
 * já está num incidente.
 */
export interface ContainmentVerdict {
  /** O IP está numa lista que bloqueia (e não numa que libera ou só conta). */
  blocked: boolean;
  /** O nome da lista ou da regra que decide (o que o cliente deu ao IP set). Só para o texto: cortado e saneado aqui. */
  list: string;
}

export interface ContainmentSource {
  /** O que o WAF do cliente faz com o IP agora; null quando nenhuma lista o cita. Pode lançar: quem chama ignora a falha. */
  lookup(tenantId: string, ip: string, at: Date): Promise<ContainmentVerdict | null>;
}

const LIST_NAME = /^[\p{L}\p{N} ._:/-]{1,64}$/u;

/** O nome da lista para o texto: só letras, números e pontuação simples, até 64 caracteres; fora disso, sem nome. */
function listName(list: string): string | null {
  const trimmed = list.trim();
  return LIST_NAME.test(trimmed) ? trimmed : null;
}

/** O sinal de contenção do IP do alerta, se a fonte existe e diz que ele está bloqueado. Nunca lança. */
export async function containmentSignal(
  source: ContainmentSource | undefined,
  tenantId: string,
  ip: string | null,
  at: Date,
): Promise<SeveritySignal | null> {
  if (source === undefined || ip === null || isIP(ip) === 0) return null;
  let verdict: ContainmentVerdict | null;
  try {
    verdict = await source.lookup(tenantId, ip, at);
  } catch {
    return null;
  }
  if (verdict === null || !verdict.blocked) return null;
  const name = listName(verdict.list);
  return {
    code: 'ip_contained',
    direction: 'down',
    strength: 'weak',
    text: name === null ? 'O IP já está bloqueado no WAF.' : `O IP já está bloqueado no WAF (lista ${name}).`,
  };
}
