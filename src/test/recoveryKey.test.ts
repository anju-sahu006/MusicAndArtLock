import { describe, expect, it } from 'vitest';
import {
  generateOfflineRecoveryBlocks,
  pickVerificationIndices,
  verifySelectedBlocks,
} from '@/utils/recoveryKey';

describe('Zero-Knowledge Offline Recovery Key Utilities', () => {
  it('generates 6 unambiguous 4-character blocks (24 chars total)', () => {
    const blocks = generateOfflineRecoveryBlocks();
    expect(blocks).toHaveLength(6);
    for (const block of blocks) {
      expect(block).toMatch(/^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}$/);
    }
  });

  it('picks two distinct verification block indices in ascending order', () => {
    const [a, b] = pickVerificationIndices(6);
    expect(a).toBeGreaterThanOrEqual(0);
    expect(b).toBeLessThan(6);
    expect(a).toBeLessThan(b);
  });

  it('verifies matching blocks case-insensitively and rejects wrong blocks', () => {
    const sample = ['A7KP', 'B8LM', 'C9NP', 'D2QR', 'E3ST', 'F4UV'];
    expect(verifySelectedBlocks(sample, [1, 4], ['b8lm', ' E3ST '])).toBe(true);
    expect(verifySelectedBlocks(sample, [1, 4], ['XXXX', 'E3ST'])).toBe(false);
    expect(verifySelectedBlocks(sample, [1, 4], ['B8L', 'E3ST'])).toBe(false);
  });
});
