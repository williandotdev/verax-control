import type { IpCityMeta } from '../ip-city.js';

/**
 * GERADO por `scripts/update-ip-city.mjs` junto com `ip-city.bin.gz`; não editar à mão. Fonte, licença (CC BY 4.0, com o
 * crédito à DB-IP na tela) e como atualizar: README.md. O arquivo não vai no git: o Dockerfile da API o baixa de `url`, com
 * o mesmo SHA-256.
 */
export const IP_CITY_META: IpCityMeta = {
  formatVersion: 1,
  generatedAt: '2026-12-10T12:41:33.441Z',
  dataMonth: '2026-12',
  sources: [
    {
      name: 'dbip-city-ipv4.csv.gz',
      sha256: 'd7420a58a685067028aea93614d99c5d1f3fc3b18538d556142f3e1898f8e325',
      ranges: 3599291,
    },
    {
      name: 'dbip-city-ipv6.csv.gz',
      sha256: 'b37caaac7e2f52f4e8dd97ce1d69fb827826f5c9c548d9bd2b31476e5507b898',
      ranges: 3924963,
    },
  ],
  counts: { states: 3906, places: 195948, v4Boundaries: 3397043, v6Boundaries: 3608006 },
  url: 'https://github.com/williandotdev/verax-control/releases/download/dados-ip-city-2026-12/ip-city.bin.gz',
  sha256: '3f8b54e248a05a64b21cf7a0335a01e88188a7e51e370475d62d404fe8f3a45f',
  contentSha256: '8ceb349a10ec4d612001b7cc24d337c51a58a34f86e58e0e6d05aad1245c6f03',
};
