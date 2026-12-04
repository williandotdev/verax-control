// Benchmark da reputação de endereço IP (apps/api/src/reputation), só por pedido: não roda no CI nem nos testes. Mede o
// código compilado, o mesmo que vai na imagem.
//
//   pnpm --filter @verax/api build
//   node --expose-gc scripts/bench-ip-reputation.mjs
//
// Alvos: carga abaixo de 300 ms, menos de 16 MB de memória e mais de 1 milhão de consultas por segundo no caminho numérico.
import { performance } from 'node:perf_hooks';
import process from 'node:process';
import { setImmediate } from 'node:timers/promises';

const gc = globalThis.gc;
if (gc === undefined) throw new Error('rode com --expose-gc');
const { loadIpReputation } = await import(
  new URL('../apps/api/dist/reputation/ip-reputation.js', import.meta.url).href
);

const N = 1 << 20;
const ROUNDS = 10;
const MB = 1024 * 1024;

const memory = async () => {
  // O que o V8 libera fora do heap só sai depois de mais uma volta do laço de eventos.
  for (let i = 0; i < 3; i += 1) {
    gc();
    await setImmediate();
  }
  const { heapUsed, arrayBuffers, rss } = process.memoryUsage();
  return { heap: heapUsed, buffers: arrayBuffers, rss };
};

// As entradas antes da primeira medida: a diferença de memória é só a da tabela.
/** Sequência fixa (xorshift32): as rodadas são comparáveis. */
let state = 0x9e37_79b9;
const random = () => {
  state ^= state << 13;
  state ^= state >>> 17;
  state ^= state << 5;
  return state >>> 0;
};
const a = new Uint32Array(N).map(random);
const b = new Uint32Array(N).map(random);
// Endereços em que a base tem mais fronteiras: 2a00::/8.
const dense = a.map((word) => ((word >>> 8) | 0x2a00_0000) >>> 0);
const hex = (word) => `${(word >>> 16).toString(16)}:${(word & 0xffff).toString(16)}`;
const TEXTS = 1 << 16;
const v4Texts = Array.from(
  { length: TEXTS },
  (_, i) => `${a[i] >>> 24}.${(a[i] >>> 16) & 255}.${(a[i] >>> 8) & 255}.${a[i] & 255}`,
);
const v6Texts = Array.from({ length: TEXTS }, (_, i) => `${hex(dense[i])}:${hex(b[i])}::1`);

const before = await memory();
const start = performance.now();
const table = loadIpReputation();
const loadMs = performance.now() - start;
const after = await memory();

/** Consultas por segundo, na melhor rodada e na mediana. O total impede o V8 de jogar a conta fora. */
function rate(label, count, run) {
  const times = [];
  let sink = 0;
  for (let round = 0; round < ROUNDS; round += 1) {
    const from = performance.now();
    for (let i = 0; i < count; i += 1) sink += run(i);
    times.push(performance.now() - from);
  }
  times.sort((x, y) => x - y);
  const perSecond = (ms) => Math.round(count / ms / 10) / 100;
  console.log(
    `${label}: mediana ${perSecond(times[ROUNDS >> 1])} mi/s, melhor ${perSecond(times[0])} mi/s (${sink})`,
  );
}

console.log(`node ${process.version}, ${process.arch}, ${process.platform}; tabela de ${table.generatedAt}`);
console.log(
  `carga: ${loadMs.toFixed(1)} ms; heap ${((after.heap - before.heap) / MB).toFixed(2)} MB; ` +
    `arrays ${((after.buffers - before.buffers) / MB).toFixed(2)} MB; rss ${((after.rss - before.rss) / MB).toFixed(2)} MB`,
);
rate('ASN IPv4 numérico', N, (i) => table.asnIndexOfV4(a[i]));
rate('ASN IPv6 numérico (2a00::/8)', N, (i) => table.asnIndexOfV6(dense[i], b[i]));
rate('listas IPv4 numérico', N, (i) => table.listFlagsOfV4(a[i]));
rate('reputação IPv4 texto', TEXTS, (i) => (table.reputationOf(v4Texts[i]) === null ? 0 : 1));
rate('reputação IPv6 texto', TEXTS, (i) => (table.reputationOf(v6Texts[i]) === null ? 0 : 1));
const warm = await memory();
console.log(
  `depois das consultas (nomes e tipos de rede guardados): heap ${((warm.heap - before.heap) / MB).toFixed(2)} MB a mais que antes da carga`,
);
