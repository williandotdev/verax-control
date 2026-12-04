import type { FindingSeverity, RadarCase, RadarDetection, TowerRadar, TowerRadarCases } from '@verax/shared';

/**
 * Geometria do radar de detecções da Torre (SVG puro): cada detecção vira um ponto em coordenadas polares.
 * - **Ângulo** não tem significado: os pontos se espalham pela volta inteira, para o radar não ficar com três quartos
 *   vazios quando só uma origem tem detecção. Cada ponto parte de um hash do ID, estável entre as atualizações (o ponto
 *   não pula de lugar), e, se encostaria num vizinho ou no rótulo de um anel, anda em volta do centro, na mesma
 *   distância, até o lugar livre mais perto (`spreadAngles`). A origem fica na dica do ponto e no resumo por origem,
 *   abaixo do radar.
 * - **Distância do centro** é a idade: o centro é agora (o `generatedAt` do resumo) e o anel de fora é o começo da
 *   janela (`since`). A escala é a raiz quadrada da idade: as últimas horas, onde estão as decisões, ganham mais espaço
 *   (a 1 hora, um quinto do raio; a 6 horas, a metade), e os anéis marcam 1, 3, 6, 12 e 24 horas. Um raio mínimo afasta
 *   do centro as detecções do último minuto, para não se empilharem.
 * - **Forma e tamanho** são a severidade (`BLIP_SHAPES`), com a cor do token dela: nunca só a cor.
 *
 * Com os casos, cada ponto é um caso, nas mesmas regras: a distância é a da atividade mais recente, a forma é a da pior
 * severidade pendente, e o tamanho cresce com os alertas que ele guarda (`caseScale`).
 */

/** Lado do quadro (viewBox) e o centro do radar. */
export const RADAR_SIZE = 400;
export const RADAR_CENTER = RADAR_SIZE / 2;
/** Raio do anel de fora, com folga até a borda do quadro. */
export const RADAR_RADIUS = 160;
/** Raio de "agora": as detecções recentes começam aqui, não no centro exato. */
export const RADAR_MIN_RADIUS = 14;
/** Folga mínima, em unidades do quadro, entre as bordas de dois pontos vizinhos. */
export const BLIP_GAP = 2;
/** Uma volta da varredura, em ms: o brilho de cada ponto acompanha a passagem dela. */
export const SWEEP_PERIOD_MS = 7_000;
/** Detecção mais nova que isto na primeira abertura da Torre pulsa uma vez (depois, só as que chegam). */
export const FRESH_ON_OPEN_MS = 15 * 60_000;

/** O passo, em unidades de arco, com que um ponto encostado anda em volta do centro atrás de um lugar livre. */
const SPREAD_STEP = 2;
const HOUR_MS = 3_600_000;

/** Forma e raio de cada severidade, do mais grave ao mais leve: octógono, triângulo, círculo e losango. */
export const BLIP_SHAPES: Readonly<
  Record<FindingSeverity, { shape: 'octagon' | 'triangle' | 'circle' | 'diamond'; radius: number }>
> = {
  critical: { shape: 'octagon', radius: 7 },
  high: { shape: 'triangle', radius: 6.5 },
  medium: { shape: 'circle', radius: 5 },
  low: { shape: 'diamond', radius: 4.5 },
};

/** O caso sem nada pendente: um círculo vazado. */
export const TREATED_SHAPE = { shape: 'circle', radius: 4.5 } as const;

/** A forma de um ponto pela severidade; sem severidade (o caso sem nada pendente), o círculo vazado. */
export const shapeOf = (severity: FindingSeverity | null) =>
  severity === null ? TREATED_SHAPE : BLIP_SHAPES[severity];

/** A gravidade do caso: a pior pendente ou, sem nada pendente, a do incidente aberto em que ele está. */
export const caseSeverity = (item: RadarCase): FindingSeverity | null =>
  item.severity ?? (item.incident?.open ? item.incident.severity : null);

/**
 * Do centro à borda do que o ponto desenha, em unidades do quadro: a marca na escala do caso (o triângulo sai 1,2 vez o
 * raio, como em `shapePoints`) e a metade do traço; no incidente aberto, até o anel em volta.
 */
export function blipExtent(severity: FindingSeverity | null, scale: number, ringed: boolean): number {
  const { shape, radius } = shapeOf(severity);
  const mark = radius * scale * (shape === 'triangle' ? 1.2 : 1);
  return mark + (ringed ? 4.625 : 1);
}

/** O lugar de um ponto no quadro. */
export interface BlipPosition {
  /** Graus no sentido horário a partir do topo, de 0 a 360. */
  angle: number;
  /** Distância do centro, de `RADAR_MIN_RADIUS` a `RADAR_RADIUS`. */
  radius: number;
  x: number;
  y: number;
}

export interface Blip extends BlipPosition {
  detection: RadarDetection;
}

export interface CaseBlip extends BlipPosition {
  item: RadarCase;
  /** Quantas vezes o tamanho da marca da severidade. */
  scale: number;
}

/**
 * Hash de um texto como fração de 0 (inclusive) a 1 (exclusive): FNV-1a de 32 bits com a mistura final do
 * MurmurHash3, para IDs quase iguais (UUIDs v7 do mesmo instante, os sequenciais da demonstração) não caírem juntos.
 */
export function hashUnit(text: string): number {
  let hash = 0x811c9dc5;
  for (let index = 0; index < text.length; index += 1) {
    hash ^= text.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193);
  }
  hash ^= hash >>> 16;
  hash = Math.imul(hash, 0x85ebca6b);
  hash ^= hash >>> 13;
  hash = Math.imul(hash, 0xc2b2ae35);
  hash ^= hash >>> 16;
  return (hash >>> 0) / 2 ** 32;
}

/**
 * A distância do centro pela idade: agora fica no raio mínimo, o começo da janela no anel de fora, pela raiz quadrada
 * da fração da janela (sempre crescente: mais velha, mais longe). Fora da janela (relógio adiantado da fonte, ou mais
 * velha que a janela), fica na borda mais próxima.
 */
export function radiusOf(occurredAt: number, since: number, until: number): number {
  const window = until - since;
  const age = window <= 0 ? 0 : Math.min(1, Math.max(0, (until - occurredAt) / window));
  return RADAR_MIN_RADIUS + Math.sqrt(age) * (RADAR_RADIUS - RADAR_MIN_RADIUS);
}

/** Ponto do quadro a partir do ângulo (graus, horário, do topo) e do raio. */
export function pointAt(angle: number, radius: number): { x: number; y: number } {
  const radians = (angle * Math.PI) / 180 - Math.PI / 2;
  return { x: RADAR_CENTER + radius * Math.cos(radians), y: RADAR_CENTER + radius * Math.sin(radians) };
}

/** Os anéis de distância, em fração da janela: na de 24 horas, 1, 3, 6, 12 e 24 horas atrás. */
const RING_FRACTIONS = [1 / 24, 3 / 24, 6 / 24, 12 / 24, 1] as const;

/** Os anéis de distância, com as horas atrás que cada um marca ("1 h", ..., "24 h") e o raio na escala do radar. */
export function radarRings(windowHours: number): { hours: number; radius: number }[] {
  return RING_FRACTIONS.map((fraction) => {
    const hours = windowHours * fraction;
    return { hours, radius: radiusOf(-hours * HOUR_MS, -windowHours * HOUR_MS, 0) };
  });
}

/** Onde fica o rótulo de um anel ("1 h", ..., "24 h"): à direita do eixo de cima, com a linha de base logo acima do anel. */
export function ringLabelAt(radius: number): { x: number; y: number } {
  return { x: RADAR_CENTER + 4, y: RADAR_CENTER - radius - 3 };
}

/** Um retângulo do quadro. */
export interface Box {
  x0: number;
  y0: number;
  x1: number;
  y1: number;
}

/** A caixa do rótulo de um anel, que nenhum ponto cobre: o texto de 12 unidades, até "24 h", com sobra. */
export function ringLabelBox(radius: number): Box {
  const { x, y } = ringLabelAt(radius);
  return { x0: x - 1, y0: y - 11, x1: x + 28, y1: y + 2 };
}

/** Os rótulos dos anéis ficam no mesmo raio em qualquer janela: a escala é a fração dela. */
const RING_LABEL_BOXES: readonly Box[] = RING_FRACTIONS.map((fraction) =>
  ringLabelBox(radiusOf(-fraction, -1, 0)),
);

/** A distância de um ponto do quadro até a caixa (zero dentro dela). */
export function distanceToBox(x: number, y: number, box: Box): number {
  return Math.hypot(Math.max(box.x0 - x, 0, x - box.x1), Math.max(box.y0 - y, 0, y - box.y1));
}

/** Um ponto a pôr no radar: a distância do centro (a idade, que não muda) e o tamanho (`blipExtent`). */
export interface Spot {
  id: string;
  radius: number;
  extent: number;
}

interface Placed {
  x: number;
  y: number;
  extent: number;
}

const normalizeAngle = (angle: number): number => ((angle % 360) + 360) % 360;

/** O lugar não cobre rótulo de anel nem encosta em ponto já posto (pelo quadrado da distância: a conta roda muito). */
function isFree(x: number, y: number, extent: number, placed: readonly Placed[]): boolean {
  return (
    RING_LABEL_BOXES.every((box) => distanceToBox(x, y, box) >= extent + 1) &&
    placed.every((other) => {
      const reach = extent + other.extent + BLIP_GAP;
      return (x - other.x) ** 2 + (y - other.y) ** 2 >= reach * reach;
    })
  );
}

/**
 * O ângulo de cada ponto, na volta inteira. Cada um parte do hash do ID; se ali ele encostaria num ponto já posto (com a
 * folga `BLIP_GAP`) ou cobriria o rótulo de um anel, anda em volta do centro, na mesma distância (a idade não muda), de
 * `SPREAD_STEP` em `SPREAD_STEP` unidades de arco, alternando os lados, até o primeiro lugar livre. Sem lugar livre na
 * volta toda (muitos pontos da mesma idade), fica no ângulo do hash.
 *
 * Os pontos se põem na ordem dos IDs, não na da lista: os IDs (UUID v7) crescem com o tempo, então os antigos se põem
 * primeiro, e o que chega se acomoda em volta deles sem empurrar ninguém. O mesmo conjunto dá sempre os mesmos ângulos.
 */
export function spreadAngles(spots: readonly Spot[]): Map<string, number> {
  const placed: Placed[] = [];
  const angles = new Map<string, number>();
  const ordered = [...spots].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  for (const spot of ordered) {
    const base = hashUnit(spot.id) * 360;
    const step = (SPREAD_STEP / spot.radius) * (180 / Math.PI);
    const reach = Math.floor(180 / step);
    let angle = base;
    for (let attempt = 0; attempt <= 2 * reach; attempt += 1) {
      const offset = Math.ceil(attempt / 2) * step * (attempt % 2 === 1 ? 1 : -1);
      const candidate = normalizeAngle(base + offset);
      const { x, y } = pointAt(candidate, spot.radius);
      if (isFree(x, y, spot.extent, placed)) {
        angle = candidate;
        break;
      }
    }
    angles.set(spot.id, angle);
    placed.push({ ...pointAt(angle, spot.radius), extent: spot.extent });
  }
  return angles;
}

/** Os pontos do radar, na ordem das detecções (as mais recentes primeiro, como a API manda). */
export function radarBlips(radar: Pick<TowerRadar, 'since' | 'detections'>, generatedAt: string): Blip[] {
  const since = Date.parse(radar.since);
  const until = Date.parse(generatedAt);
  const spots = radar.detections.map((detection) => ({
    detection,
    id: detection.id,
    radius: radiusOf(Date.parse(detection.occurredAt), since, until),
    extent: blipExtent(detection.severity, 1, detection.incident?.open === true),
  }));
  const angles = spreadAngles(spots);
  return spots.map(({ detection, radius }) => {
    const angle = angles.get(detection.id) ?? 0;
    return { detection, angle, radius, ...pointAt(angle, radius) };
  });
}

/** O maior tamanho de um caso: passa disto, o radar viraria uma mancha. */
export const MAX_CASE_SCALE = 2.2;

/**
 * O tamanho de um caso pelos alertas que ele guarda, em escala logarítmica (um caso vai de 1 a dezenas de milhares): 1 alerta
 * é a marca de sempre, 10 é um terço maior, e o teto chega perto dos 6 mil.
 */
export function caseScale(total: number): number {
  return Math.min(MAX_CASE_SCALE, 1 + 0.32 * Math.log10(Math.max(1, total)));
}

/** Os pontos dos casos, na ordem da API (os mais graves primeiro). */
export function radarCaseBlips(
  cases: Pick<TowerRadarCases, 'items'>,
  window: Pick<TowerRadar, 'since'>,
  generatedAt: string,
): CaseBlip[] {
  const since = Date.parse(window.since);
  const until = Date.parse(generatedAt);
  const spots = cases.items.map((item) => {
    const scale = caseScale(item.total);
    return {
      item,
      id: item.id,
      scale,
      radius: radiusOf(Date.parse(item.lastActivityAt), since, until),
      extent: blipExtent(caseSeverity(item), scale, item.incident?.open === true),
    };
  });
  const angles = spreadAngles(spots);
  return spots.map(({ item, scale, radius }) => {
    const angle = angles.get(item.id) ?? 0;
    return { item, angle, radius, scale, ...pointAt(angle, radius) };
  });
}

/**
 * Atraso da animação do brilho de um ponto, em ms (negativo: a animação já começa andando). A varredura sai do topo
 * no instante zero e dá uma volta por `period`; o brilho começa (0% da animação) quando ela passa pelo ângulo do ponto.
 */
export function echoDelay(angle: number, period = SWEEP_PERIOD_MS): number {
  return Math.round((angle / 360) * period - period);
}

/** Quando o radar não mostra tudo: o total da janela passou do teto. Null quando mostra todas. */
export function capNotice(
  radar: Pick<TowerRadar, 'total' | 'detections'>,
): { shown: number; total: number } | null {
  return radar.total > radar.detections.length
    ? { shown: radar.detections.length, total: radar.total }
    : null;
}

/**
 * Quais detecções pulsam: na primeira leitura (`seen` null), as que aconteceram há menos de `FRESH_ON_OPEN_MS`;
 * depois, as que não estavam na leitura anterior.
 */
export function freshIds(
  detections: readonly Pick<RadarDetection, 'id' | 'occurredAt'>[],
  seen: ReadonlySet<string> | null,
  generatedAt: string,
): Set<string> {
  const now = Date.parse(generatedAt);
  return new Set(
    detections
      .filter((detection) =>
        seen === null ? now - Date.parse(detection.occurredAt) < FRESH_ON_OPEN_MS : !seen.has(detection.id),
      )
      .map((detection) => detection.id),
  );
}

/** O contorno de uma forma de severidade centrada em (x, y), como `points` de um polígono (o círculo fica de fora). */
export function shapePoints(
  shape: 'octagon' | 'triangle' | 'diamond',
  x: number,
  y: number,
  r: number,
): string {
  const corners = shape === 'octagon' ? 8 : shape === 'triangle' ? 3 : 4;
  // O octógono de lado reto no topo (como o ícone), o triângulo e o losango de ponta para cima.
  const offset = shape === 'octagon' ? 22.5 : 0;
  // O triângulo equilátero, com o mesmo raio, parece menor: um pouco maior para pesar como os outros.
  const radius = shape === 'triangle' ? r * 1.2 : r;
  return Array.from({ length: corners }, (_, index) => {
    const { x: px, y: py } = pointAt(offset + (index * 360) / corners, radius);
    return `${(px - RADAR_CENTER + x).toFixed(2)},${(py - RADAR_CENTER + y).toFixed(2)}`;
  }).join(' ');
}
