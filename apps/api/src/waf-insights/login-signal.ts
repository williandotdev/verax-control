import { isNewJa4, isToolingRow, type Ja4Knowledge } from './detections.js';
import type { LoginSignalRow } from './rows.js';

/**
 * A conferência da 990406 (falhas de login seguidas de sucesso) no log do WAF, decisão do responsável de 09/12/2026: com o
 * log do WAF lido pela Verax, o achado só vira alerta se, do mesmo endereço e no mesmo período, os logins mostram um
 * sinal de automação. Pura: as linhas já vêm da consulta (`queries.ts`, `loginSignalQuery`), e quem grava é
 * `weblogs/collect/login-checks.ts`.
 *
 * **Os sinais**, nas tentativas de login do endereço na rota do achado:
 * - **sem o cabeçalho do visitante**: o cliente definiu um (o parâmetro do caso de uso `SC-0002`) e ao menos uma tentativa
 *   veio sem ele;
 * - **impressão TLS (JA4) que não é de navegador** (`isToolJa4`).
 *
 * **Sem como conferir** (nenhuma tentativa do endereço na rota, a consulta cortada no teto de linhas ou falhando, a tentativa
 * sem impressão): `unknown`, e o achado sai como antes. Na dúvida, alerta.
 */

const isDigit = (char: string): boolean => char.length === 1 && char >= '0' && char <= '9';

/**
 * A primeira parte do JA4 de um navegador de hoje: TCP ou QUIC, TLS 1.3, com o nome do site (SNI) e o primeiro protocolo
 * oferecido HTTP/2 ou HTTP/3 (`t13d1516h2_`, `q13d0312h3_`). Os navegadores de hoje mandam sempre os três. Conferida
 * caractere a caractere, sem expressão regular: a impressão vem do log do cliente.
 */
export function isBrowserShape(ja4: string): boolean {
  const transport = ja4.charAt(0);
  const alpn = ja4.charAt(9);
  return (
    (transport === 't' || transport === 'q') &&
    ja4.startsWith('13d', 1) &&
    [4, 5, 6, 7].every((index) => isDigit(ja4.charAt(index))) &&
    ja4.charAt(8) === 'h' &&
    (alpn === '2' || alpn === '3') &&
    ja4.charAt(10) === '_'
  );
}

/**
 * A impressão não é de navegador (é de ferramenta, de biblioteca ou de script) quando:
 * 1. **a forma** não é a de um navegador (`isBrowserShape`): sem SNI, sem ALPN (`00`), só HTTP/1.1 (`h1`) ou TLS abaixo
 *    do 1.3 (é o que a biblioteca HTTP manda por padrão: `requests`, `urllib`, o Node.js sem HTTP/2);
 * 2. **o User-Agent** das tentativas do próprio endereço com ela é de ferramenta ou de biblioteca de programa
 *    (`isToolingRow`; a biblioteca do app móvel, okhttp e Dart, não conta: é o app do cliente);
 * 3. **a linha de base** do cliente não a conhece (`isNewJa4`: nunca vista nos 7 dias, ou vista pela primeira vez há menos
 *    de 24 h), passado o aprendizado de 7 dias (`ja4-baseline.ts`). Só lida, nunca aprende aqui.
 */
export function isToolJa4(
  ja4: string,
  rows: readonly Pick<LoginSignalRow, 'ja4' | 'agent' | 'uaSample'>[],
  knowledge: Ja4Knowledge,
  nowMs: number,
): boolean {
  if (!isBrowserShape(ja4)) return true;
  if (rows.some((row) => row.ja4 === ja4 && isToolingRow(row))) return true;
  return !knowledge.learning && isNewJa4(knowledge.seen(ja4), nowMs);
}

/** O que a conferência de um achado decidiu. */
export type LoginSignalVerdict =
  | {
      kind: 'signal';
      /** As tentativas de login do endereço na rota, no período. */
      logins: number;
      /** Quantas vieram sem o cabeçalho do visitante (0 sem cabeçalho definido). */
      withoutHeader: number;
      /** Alguma veio com impressão que não é de navegador. */
      toolJa4: boolean;
    }
  | { kind: 'clean'; logins: number }
  | { kind: 'unknown'; reason: 'no_logins' | 'incomplete' | 'no_ja4' };

export interface LoginSignalCandidate {
  /** O cliente do achado (`WebEvidence.client`): o IPv4 ou o /64. */
  client: string;
  /** A tentativa é da rota do achado (pelo método e pelo caminho mascarado da consulta). */
  matches(method: string, route: string): boolean;
}

export interface LoginSignalContext {
  rows: readonly LoginSignalRow[];
  /** Todas as consultas do período responderam, nenhuma no teto de linhas: o que falta não existe. */
  complete: boolean;
  /** O cliente definiu o cabeçalho do visitante (a consulta o contou). */
  headerChecked: boolean;
  ja4: Ja4Knowledge;
  nowMs: number;
}

export function decideLoginSignal(
  candidate: LoginSignalCandidate,
  { rows, complete, headerChecked, ja4, nowMs }: LoginSignalContext,
): LoginSignalVerdict {
  const mine = rows.filter(
    (row) => row.client === candidate.client && candidate.matches(row.method, row.route),
  );
  if (mine.length === 0) return { kind: 'unknown', reason: complete ? 'no_logins' : 'incomplete' };
  const logins = mine.reduce((sum, row) => sum + row.requests, 0);
  // A linha sem a contagem do cabeçalho (a consulta não o procurou) não diz que ele faltou.
  const withoutHeader = headerChecked
    ? mine.reduce((sum, row) => sum + (row.withHeader === null ? 0 : row.requests - row.withHeader), 0)
    : 0;
  const toolJa4 = mine.some((row) => row.ja4 !== null && isToolJa4(row.ja4, mine, ja4, nowMs));
  if (withoutHeader > 0 || toolJa4) return { kind: 'signal', logins, withoutHeader, toolJa4 };
  // Sem sinal no que veio: só é limpo se veio tudo, e com a impressão de cada tentativa.
  if (!complete) return { kind: 'unknown', reason: 'incomplete' };
  if (mine.some((row) => row.ja4 === null)) return { kind: 'unknown', reason: 'no_ja4' };
  return { kind: 'clean', logins };
}
