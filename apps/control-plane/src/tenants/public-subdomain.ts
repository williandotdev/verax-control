import { randomInt } from 'node:crypto';

/**
 * O subdomínio público sorteado (decisão do responsável de 10/12/2026): o endereço do painel
 * (`<subdomínio>.<PANEL_DOMAIN_SUFFIX>`) e o da API (`<API_DOMAIN_PREFIX><subdomínio>.<zona>`) sem o nome do cliente.
 * São 8 caracteres: o primeiro é uma letra minúscula e os outros, letras minúsculas ou dígitos, sorteados com o gerador
 * criptográfico do Node. O resultado cabe na regra do subdomínio (`slugSchema`) e na do painel e da função da
 * CloudFront (`isTenantSlug`): sem traço nenhum, nunca cai na exceção das posições 3 e 4.
 *
 * São 26 × 36^7 valores (cerca de 2 × 10^12): um conflito é raro, e a unicidade de verdade é a do registro
 * (`slugs/{rótulo}`, tomado na mesma transação que grava o cliente), não a do sorteio.
 *
 * Sem dependência além do `node:crypto`: o teste da função da CloudFront dos painéis
 * (`scripts/panel-cloudfront-function.test.mjs`) importa este arquivo direto, sem build.
 */
export const PUBLIC_SUBDOMAIN_LENGTH = 8;

const LETTERS = 'abcdefghijklmnopqrstuvwxyz';
const ALPHABET = `${LETTERS}0123456789`;

/** O formato do subdomínio sorteado (uma letra e sete letras ou dígitos). */
export const GENERATED_PUBLIC_SUBDOMAIN = /^[a-z][a-z0-9]{7}$/;

/** Um inteiro sorteado em `[0, max)`: o `randomInt` do Node (o teste passa um determinístico). */
export type RandomIndex = (max: number) => number;

const cryptoIndex: RandomIndex = (max) => randomInt(max);

/** Um subdomínio público novo, sorteado. Não confere o registro: quem chama confere (`suggestPublicSubdomain`). */
export function generatePublicSubdomain(random: RandomIndex = cryptoIndex): string {
  let value = LETTERS.charAt(random(LETTERS.length));
  while (value.length < PUBLIC_SUBDOMAIN_LENGTH) value += ALPHABET.charAt(random(ALPHABET.length));
  return value;
}

/** Quantas vezes a sugestão sorteia de novo antes de desistir (cada sorteio confere o registro). */
export const PUBLIC_SUBDOMAIN_ATTEMPTS = 10;

/** Nenhum dos sorteios estava livre: na prática, o registro fora do ar ou respondendo errado. */
export class PublicSubdomainExhaustedError extends Error {
  constructor() {
    super('nenhum subdomínio público livre nos sorteios');
    this.name = 'PublicSubdomainExhaustedError';
  }
}

/**
 * Sorteia até achar um subdomínio que `available` aceita (fora das listas reservadas e livre no registro), no máximo
 * `attempts` vezes. A sugestão não reserva nada: o cadastro e a troca tomam o nome na transação deles, e um conflito
 * entre a sugestão e o envio volta como "já em uso", para o console sortear outro.
 */
export async function suggestPublicSubdomain(
  available: (candidate: string) => boolean | Promise<boolean>,
  random: RandomIndex = cryptoIndex,
  attempts = PUBLIC_SUBDOMAIN_ATTEMPTS,
): Promise<string> {
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const candidate = generatePublicSubdomain(random);
    if (await available(candidate)) return candidate;
  }
  throw new PublicSubdomainExhaustedError();
}
