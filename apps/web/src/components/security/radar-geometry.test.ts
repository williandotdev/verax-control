import { FINDING_SOURCES, type RadarCase, type RadarDetection, radarSectorOf } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import {
  type Blip,
  BLIP_GAP,
  blipExtent,
  capNotice,
  type CaseBlip,
  caseScale,
  caseSeverity,
  distanceToBox,
  echoDelay,
  freshIds,
  hashUnit,
  MAX_CASE_SCALE,
  pointAt,
  RADAR_CENTER,
  RADAR_MIN_RADIUS,
  RADAR_RADIUS,
  radarBlips,
  radarCaseBlips,
  radarRings,
  radiusOf,
  ringLabelBox,
  SWEEP_PERIOD_MS,
} from './radar-geometry';

const HOUR = 3_600_000;
const NOW = '2026-11-15T12:00:00.000Z';
const SINCE = '2026-11-14T12:00:00.000Z';

const detection = (overrides: Partial<RadarDetection> = {}): RadarDetection => ({
  id: '018f2c1e-0000-7000-8000-000000001001',
  severity: 'high',
  status: 'new',
  source: 'cloudtrail',
  occurredAt: NOW,
  title: 'Achado de teste',
  incident: null,
  ...overrides,
});

const ids = (count: number) =>
  Array.from({ length: count }, (_, index) => `018f2c1e-0000-7000-8000-${String(index).padStart(12, '0')}`);

const minutesAgo = (minutes: number) => new Date(Date.parse(NOW) - minutes * 60_000).toISOString();
const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;

/** Um dia de detecções de uma fonte só, espalhadas pela janela, com todas as severidades e alguns incidentes abertos. */
const oneSourceDay = (count: number, source: RadarDetection['source'] = 'cloudtrail') =>
  ids(count).map((id, index) =>
    detection({
      id,
      source,
      severity: SEVERITIES[index % SEVERITIES.length] ?? 'low',
      occurredAt: minutesAgo(5 + ((index * 997) % (24 * 60 - 10))),
      incident: index % 7 === 0 ? { id: `${id}-i`, open: true } : null,
    }),
  );

/** O quarto do círculo de um ponto: 0 em cima à direita, no sentido horário. */
const quarterOf = (blip: Pick<Blip, 'angle'>) => Math.floor(blip.angle / 90);

const extentOf = (blip: Blip) =>
  blipExtent(blip.detection.severity, 1, blip.detection.incident?.open === true);

describe('origens do radar', () => {
  it('cada fonte de log conta na origem dela (o resumo abaixo do radar): AWS, GCP, Cloudflare e agentes', () => {
    expect(radarSectorOf('cloudtrail')).toBe('aws');
    expect(radarSectorOf('guardduty')).toBe('aws');
    expect(radarSectorOf('waf')).toBe('aws');
    expect(radarSectorOf('gcp_audit')).toBe('gcp');
    expect(radarSectorOf('cloudflare_audit')).toBe('cloudflare');
    expect(radarSectorOf('cloudflare_waf')).toBe('cloudflare');
    expect(radarSectorOf('wazuh_agent')).toBe('agents');
  });
});

describe('ângulo na volta inteira', () => {
  it('o ângulo não depende da origem: a mesma detecção cai no mesmo lugar vinda de qualquer fonte', () => {
    const [id = ''] = ids(1);
    const angles = FINDING_SOURCES.map(
      (source) => radarBlips({ since: SINCE, detections: [detection({ id, source })] }, NOW)[0]?.angle,
    );
    expect(new Set(angles).size).toBe(1);
  });

  it('com uma fonte só (só AWS), os pontos ocupam os quatro quartos do círculo', () => {
    const blips = radarBlips({ since: SINCE, detections: oneSourceDay(40) }, NOW);
    expect(new Set(blips.map(quarterOf)).size).toBe(4);
    for (const quarter of [0, 1, 2, 3]) {
      // Nada de um quarto cheio e o resto vazio: cada quarto tem pelo menos um oitavo dos pontos.
      expect(blips.filter((blip) => quarterOf(blip) === quarter).length).toBeGreaterThanOrEqual(40 / 8);
    }
    for (const blip of blips) {
      expect(blip.angle).toBeGreaterThanOrEqual(0);
      expect(blip.angle).toBeLessThan(360);
    }
  });

  it('nenhum ponto encosta em outro nem cobre o rótulo de um anel; a distância continua sendo a idade', () => {
    const detections = oneSourceDay(100, 'wazuh_agent');
    const blips = radarBlips({ since: SINCE, detections }, NOW);
    for (const [index, blip] of blips.entries()) {
      expect(blip.radius).toBe(
        radiusOf(Date.parse(detections[index]?.occurredAt ?? ''), Date.parse(SINCE), Date.parse(NOW)),
      );
      expect(Math.hypot(blip.x - RADAR_CENTER, blip.y - RADAR_CENTER)).toBeCloseTo(blip.radius);
      for (const ring of radarRings(24)) {
        expect(distanceToBox(blip.x, blip.y, ringLabelBox(ring.radius))).toBeGreaterThanOrEqual(
          extentOf(blip),
        );
      }
      for (const other of blips.slice(index + 1)) {
        expect(Math.hypot(blip.x - other.x, blip.y - other.y)).toBeGreaterThanOrEqual(
          extentOf(blip) + extentOf(other) + BLIP_GAP,
        );
      }
    }
  });

  it('estável: a mesma leitura dá os mesmos ângulos em qualquer ordem, e a detecção que chega não mexe nas outras', () => {
    const detections = oneSourceDay(60);
    const angles = (list: RadarDetection[]) =>
      Object.fromEntries(
        radarBlips({ since: SINCE, detections: list }, NOW).map((blip) => [blip.detection.id, blip.angle]),
      );
    const before = angles(detections);
    expect(angles([...detections].reverse())).toEqual(before);
    // A que chega tem o ID maior (UUID v7 cresce com o tempo): ela se acomoda, e as que já estavam não saem do lugar.
    const arrived = detection({ id: '018f2c1e-0000-7000-9000-000000000000', occurredAt: minutesAgo(30) });
    const after = angles([arrived, ...detections]);
    for (const [id, angle] of Object.entries(before)) expect(after[id]).toBe(angle);
  });

  it('sozinho e longe dos rótulos, o ponto fica no ângulo do hash do ID', () => {
    // Um ID que cai na metade de baixo do círculo, onde não há rótulo.
    const id = ids(50).find((candidate) => hashUnit(candidate) > 0.3 && hashUnit(candidate) < 0.7) ?? '';
    const [blip] = radarBlips(
      { since: SINCE, detections: [detection({ id, occurredAt: minutesAgo(300) })] },
      NOW,
    );
    expect(blip?.angle).toBeCloseTo(hashUnit(id) * 360);
  });

  it('o ponto que cairia no rótulo de um anel anda para o lado, na mesma distância', () => {
    // Um ID cujo hash cai logo à direita do eixo de cima, no anel de fora: em cima do rótulo "24 h".
    const id =
      ids(2000).find((candidate) => hashUnit(candidate) * 360 > 2 && hashUnit(candidate) * 360 < 6) ?? '';
    expect(id).not.toBe('');
    const [blip] = radarBlips({ since: SINCE, detections: [detection({ id, occurredAt: SINCE })] }, NOW);
    if (!blip) throw new Error('sem o ponto');
    expect(blip.radius).toBe(RADAR_RADIUS);
    expect(blip.angle).not.toBeCloseTo(hashUnit(id) * 360);
    expect(distanceToBox(blip.x, blip.y, ringLabelBox(RADAR_RADIUS))).toBeGreaterThanOrEqual(extentOf(blip));
  });

  it('lotado (cem detecções do mesmo minuto), cada ponto fica no ângulo que der, sem travar', () => {
    const detections = ids(100).map((id) => detection({ id, occurredAt: NOW }));
    const blips = radarBlips({ since: SINCE, detections }, NOW);
    expect(blips).toHaveLength(100);
    for (const blip of blips) {
      expect(blip.radius).toBe(RADAR_MIN_RADIUS);
      expect(blip.angle).toBeGreaterThanOrEqual(0);
      expect(blip.angle).toBeLessThan(360);
    }
  });

  it('o hash espalha os IDs pela volta (não amontoa num ponto)', () => {
    const values = ids(200).map(hashUnit);
    expect(Math.min(...values)).toBeLessThan(0.1);
    expect(Math.max(...values)).toBeGreaterThan(0.9);
    expect(new Set(values.map((value) => Math.floor(value * 4))).size).toBe(4);
  });
});

describe('distância pela idade', () => {
  const since = Date.parse(SINCE);
  const until = Date.parse(NOW);

  it('agora fica no raio mínimo, o começo da janela no anel de fora, e cresce pela raiz da idade', () => {
    const span = RADAR_RADIUS - RADAR_MIN_RADIUS;
    expect(radiusOf(until, since, until)).toBe(RADAR_MIN_RADIUS);
    expect(radiusOf(since, since, until)).toBe(RADAR_RADIUS);
    // 6 horas de 24: a metade do caminho (as horas recentes ganham espaço); 1 hora, um quinto.
    expect(radiusOf(until - 6 * HOUR, since, until)).toBeCloseTo(RADAR_MIN_RADIUS + span / 2);
    expect(radiusOf(until - HOUR, since, until)).toBeCloseTo(RADAR_MIN_RADIUS + span * Math.sqrt(1 / 24));
    // Sempre crescente: mais velha, mais longe.
    const radii = Array.from({ length: 25 }, (_, hours) => radiusOf(until - hours * HOUR, since, until));
    for (let index = 1; index < radii.length; index += 1) {
      expect(radii[index]).toBeGreaterThan(radii[index - 1] ?? Infinity);
    }
  });

  it('fora da janela fica na borda mais próxima (relógio adiantado no centro, mais velha no anel de fora)', () => {
    expect(radiusOf(until + HOUR, since, until)).toBe(RADAR_MIN_RADIUS);
    expect(radiusOf(since - HOUR, since, until)).toBe(RADAR_RADIUS);
  });

  it('os anéis marcam 1, 3, 6, 12 e 24 horas atrás, no raio da mesma escala dos pontos', () => {
    const rings = radarRings(24);
    expect(rings.map((ring) => ring.hours)).toEqual([1, 3, 6, 12, 24]);
    for (const ring of rings) {
      expect(ring.radius).toBeCloseTo(radiusOf(until - ring.hours * HOUR, since, until));
    }
    expect(rings.at(-1)?.radius).toBe(RADAR_RADIUS);
  });
});

describe('coordenadas polares', () => {
  it('0 grau é o topo e o sentido é horário', () => {
    const top = pointAt(0, 100);
    expect(top.x).toBeCloseTo(RADAR_CENTER);
    expect(top.y).toBeCloseTo(RADAR_CENTER - 100);
    const right = pointAt(90, 100);
    expect(right.x).toBeCloseTo(RADAR_CENTER + 100);
    expect(right.y).toBeCloseTo(RADAR_CENTER);
  });

  it('cada detecção vira um ponto na distância da idade, na ordem recebida', () => {
    const [first, second] = ids(2);
    const blips = radarBlips(
      {
        since: SINCE,
        detections: [
          detection({ id: first, source: 'gcp_audit', occurredAt: NOW }),
          detection({ id: second, source: 'cloudflare_waf', occurredAt: SINCE }),
        ],
      },
      NOW,
    );
    expect(blips.map((blip) => blip.detection.id)).toEqual([first, second]);
    const [recent, old] = blips;
    expect(recent?.radius).toBe(RADAR_MIN_RADIUS);
    expect(old?.radius).toBe(RADAR_RADIUS);
    for (const blip of blips) {
      const { x, y } = pointAt(blip.angle, blip.radius);
      expect(blip.x).toBeCloseTo(x);
      expect(blip.y).toBeCloseTo(y);
    }
  });
});

describe('teto, pulso e brilho', () => {
  it('avisa quando o total da janela passa das detecções desenhadas', () => {
    expect(capNotice({ total: 134, detections: Array.from({ length: 100 }, () => detection()) })).toEqual({
      shown: 100,
      total: 134,
    });
    expect(capNotice({ total: 2, detections: [detection(), detection()] })).toBeNull();
    expect(capNotice({ total: 0, detections: [] })).toBeNull();
  });

  it('pulsa, na primeira leitura, só as dos últimos 15 minutos; depois, só as que chegaram', () => {
    const [a = '', b = '', c = ''] = ids(3);
    const recent = detection({ id: a, occurredAt: new Date(Date.parse(NOW) - 5 * 60_000).toISOString() });
    const older = detection({ id: b, occurredAt: new Date(Date.parse(NOW) - 40 * 60_000).toISOString() });
    expect([...freshIds([recent, older], null, NOW)]).toEqual([a]);
    const arrived = detection({ id: c, occurredAt: new Date(Date.parse(NOW) - 50 * 60_000).toISOString() });
    expect([...freshIds([recent, older, arrived], new Set([a, b]), NOW)]).toEqual([c]);
    expect(freshIds([recent, older], new Set([a, b]), NOW).size).toBe(0);
  });

  it('o brilho começa quando a varredura passa pelo ângulo do ponto (atraso negativo, dentro de uma volta)', () => {
    expect(echoDelay(0)).toBe(-SWEEP_PERIOD_MS);
    expect(echoDelay(90)).toBe(-0.75 * SWEEP_PERIOD_MS);
    expect(echoDelay(180, 8_000)).toBe(-4_000);
    for (const angle of [10, 100, 200, 350]) {
      const delay = echoDelay(angle);
      expect(delay).toBeLessThanOrEqual(0);
      expect(delay).toBeGreaterThan(-SWEEP_PERIOD_MS);
      // A varredura chega ao ângulo em `angle / 360` do período; com o atraso negativo, a animação anda `-delay` à
      // frente do relógio: ali, ela está no começo (0%) de uma volta.
      const phase = ((angle / 360) * SWEEP_PERIOD_MS - delay) % SWEEP_PERIOD_MS;
      expect(Math.min(phase, SWEEP_PERIOD_MS - phase)).toBeLessThan(1);
    }
  });
});

describe('pontos dos casos', () => {
  const item = (overrides: Partial<RadarCase> = {}): RadarCase => ({
    id: ids(1)[0] ?? '',
    title: 'Caso',
    severity: 'high',
    sources: ['cloudtrail'],
    sector: 'aws',
    total: 1,
    pending: 1,
    recent: 1,
    lastActivityAt: NOW,
    incident: null,
    ...overrides,
  });

  it('a distância é a da última atividade; o ângulo não depende da origem nem muda quando chega outro caso', () => {
    const [a = '', b = '', c = '', d = ''] = ids(4);
    const items = [
      item({ id: a, sector: 'agents', sources: [] }),
      item({ id: b, sector: 'gcp', sources: ['gcp_audit'], lastActivityAt: SINCE }),
      // Mais velho que a janela (não deveria vir): na borda.
      item({
        id: c,
        sector: 'cloudflare',
        sources: ['cloudflare_waf'],
        lastActivityAt: '2020-01-01T00:00:00.000Z',
      }),
    ];
    const blips = radarCaseBlips({ items }, { since: SINCE }, NOW);
    expect(blips.map((blip) => blip.item.id)).toEqual([a, b, c]);
    expect(blips.map((blip) => blip.radius)).toEqual([RADAR_MIN_RADIUS, RADAR_RADIUS, RADAR_RADIUS]);
    const angles = blips.map((blip) => blip.angle);
    // As mesmas origens trocadas: os mesmos lugares.
    const swapped = radarCaseBlips(
      {
        items: items.map((entry) => ({ ...entry, sector: 'aws' as const, sources: ['cloudtrail' as const] })),
      },
      { since: SINCE },
      NOW,
    );
    expect(swapped.map((blip) => blip.angle)).toEqual(angles);
    // Um caso novo (ID maior) se acomoda; os outros ficam onde estavam.
    const later = radarCaseBlips(
      { items: [item({ id: d, lastActivityAt: SINCE }), ...items] },
      { since: SINCE },
      NOW,
    );
    expect(later.slice(1).map((blip) => blip.angle)).toEqual(angles);
    // O caso grande não encosta no vizinho: o tamanho entra na conta.
    const big = radarCaseBlips(
      {
        items: [
          item({ id: b, total: 20_000, lastActivityAt: SINCE }),
          item({ id: c, total: 20_000, lastActivityAt: SINCE }),
        ],
      },
      { since: SINCE },
      NOW,
    );
    const [first, second] = big;
    if (!first || !second) throw new Error('sem os casos');
    const extent = (blip: CaseBlip) => blipExtent(caseSeverity(blip.item), blip.scale, false);
    expect(Math.hypot(first.x - second.x, first.y - second.y)).toBeGreaterThanOrEqual(
      extent(first) + extent(second) + BLIP_GAP,
    );
  });

  it('o tamanho cresce com os alertas, sem passar do teto', () => {
    expect(caseScale(0)).toBe(1);
    expect(caseScale(1)).toBe(1);
    expect(caseScale(10)).toBeCloseTo(1.32);
    expect(caseScale(100)).toBeCloseTo(1.64);
    const sizes = [1, 2, 10, 50, 100, 1_000, 5_000].map(caseScale);
    expect([...sizes].sort((x, y) => x - y)).toEqual(sizes);
    expect(new Set(sizes).size).toBe(sizes.length);
    expect(caseScale(20_000)).toBe(MAX_CASE_SCALE);
    expect(caseScale(2_000_000_000)).toBe(MAX_CASE_SCALE);
    expect(radarCaseBlips({ items: [item({ total: 100 })] }, { since: SINCE }, NOW)[0]?.scale).toBe(
      caseScale(100),
    );
  });
});
