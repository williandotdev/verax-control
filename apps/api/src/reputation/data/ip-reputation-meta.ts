import type { IpReputationMeta } from '../ip-reputation.js';

/** GERADO por `scripts/update-ip-reputation.mjs` junto com `ip-reputation.bin.gz`; não editar à mão. Fontes e licenças: README.md. */
export const IP_REPUTATION_META: IpReputationMeta = {
  formatVersion: 1,
  generatedAt: '2026-12-04T00:31:49.910Z',
  sources: [
    {
      name: 'origin-asn-ipv4.csv',
      sha256: 'a2d8540a270b7f9fa111e5753e5e0901f88fa860e76cee5274f556924d18288d',
      entries: 447891,
    },
    {
      name: 'origin-asn-ipv6.csv',
      sha256: '6161bec3f8f7935712221257e7130aff845df81f921f66b0036f63c5e8cf5f04',
      entries: 128651,
    },
    {
      name: 'drop_v4.json',
      sha256: 'f41e5081321af4d27b443ee1e8dc1f9e5ed936bc4510b31ce6a24580a79720dd',
      entries: 1759,
    },
    {
      name: 'drop_v6.json',
      sha256: 'ba741078acaecc97a4ea50a213c651a838f8f2f7277405863081f2832073bc6d',
      entries: 90,
    },
    {
      name: 'torbulkexitlist',
      sha256: '1dbf74471cad49d0a777e3ab4909edca6eb307873946ad31a7709918cb1080d3',
      entries: 1284,
    },
  ],
  lists: [
    {
      id: 'spamhaus_drop',
      publishedAt: '2026-12-02T09:26:44.000Z',
      copyright: '(c) 2026 The Spamhaus Project SLU',
    },
    { id: 'tor_exit', publishedAt: '2026-12-04T00:31:49.910Z', copyright: null },
  ],
  counts: {
    asns: 96699,
    asnV4Boundaries: 479100,
    asnV6Boundaries: 190761,
    listV4Boundaries: 4221,
    listV6Boundaries: 161,
  },
  sha256: '3f3e8c41bba84f776c345b522b4c9a34b6c919cb0210064617891711f626f504',
  contentSha256: '37b90a7f8bd0e15b21a9df9a735b9e34b99a393ed7f11ed031f89194b6a5fee6',
};
