import { describe, expect, it } from 'vitest';
import { AWS_SOURCE_STATE_CODES } from './aws-onboarding.js';
import {
  AWS_MAX_ACCOUNT_REGIONS_LISTED,
  AWS_REGION_EXCLUDED_STATE_CODE,
  awsAccountRegionsSchema,
  awsRegionParamSchema,
  isAwsSourceRegionExcluded,
} from './aws-regions.js';

const ACCOUNT_ID = '0190a3a0-0000-7000-8000-000000000001';

describe('regiões da leitura de uma conta AWS', () => {
  it('a região do caminho é uma região da AWS, nunca a "conta inteira"', () => {
    expect(awsRegionParamSchema.safeParse('sa-east-1').success).toBe(true);
    expect(awsRegionParamSchema.safeParse('ap-southeast-7').success).toBe(true);
    for (const invalid of ['global', 'SA-EAST-1', 'sa-east', '', 'sa-east-1/../x', 'a'.repeat(40)]) {
      expect(awsRegionParamSchema.safeParse(invalid).success, invalid).toBe(false);
    }
  });

  it('o motivo gravado na fonte que sai com a região faz parte dos motivos do contrato', () => {
    expect(AWS_SOURCE_STATE_CODES).toContain(AWS_REGION_EXCLUDED_STATE_CODE);
  });

  it('só a fonte revogada com o motivo da região saiu junto com ela', () => {
    expect(isAwsSourceRegionExcluded({ state: 'revoked', stateCode: 'region_excluded' })).toBe(true);
    // Tirada por alguém, antes ou depois: continua fora, e não volta com a região.
    expect(isAwsSourceRegionExcluded({ state: 'revoked', stateCode: null })).toBe(false);
    expect(isAwsSourceRegionExcluded({ state: 'authorized', stateCode: 'region_excluded' })).toBe(false);
  });

  it('a lista de regiões aceita a região lida e a fora da leitura, e recusa campo a mais', () => {
    const regions = {
      cloudAccountId: ACCOUNT_ID,
      regions: [
        { region: 'sa-east-1', read: true, excludedAt: null, sources: 12, readSources: 9 },
        {
          region: 'eu-west-1',
          read: false,
          excludedAt: '2026-12-08T12:00:00.000Z',
          sources: 3,
          readSources: 0,
        },
      ],
    };
    expect(awsAccountRegionsSchema.parse(regions)).toEqual(regions);
    expect(
      awsAccountRegionsSchema.safeParse({
        ...regions,
        regions: [{ ...regions.regions[0], extra: true }],
      }).success,
    ).toBe(false);
    expect(
      awsAccountRegionsSchema.safeParse({
        ...regions,
        regions: Array.from({ length: AWS_MAX_ACCOUNT_REGIONS_LISTED + 1 }, () => regions.regions[0]),
      }).success,
    ).toBe(false);
  });
});
