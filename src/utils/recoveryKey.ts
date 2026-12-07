/**
 * Unambiguous 32-character alphabet (omits 0, O, 1, I) for human-friendly
 * 24-character offline recovery keys (~120 bits of CSPRNG entropy).
 */
const RECOVERY_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';

export function generateOfflineRecoveryBlocks(): string[] {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);

  const chars: string[] = [];
  for (let i = 0; i < 24; i += 1) {
    chars.push(RECOVERY_ALPHABET[bytes[i] % RECOVERY_ALPHABET.length]);
  }
  bytes.fill(0);

  const blocks: string[] = [];
  for (let i = 0; i < 24; i += 4) {
    blocks.push(chars.slice(i, i + 4).join(''));
  }
  return blocks;
}

export function pickVerificationIndices(blockCount = 6): [number, number] {
  const random = new Uint32Array(2);
  crypto.getRandomValues(random);
  const first = random[0] % blockCount;
  let second = random[1] % blockCount;
  if (second === first) {
    second = (first + 1) % blockCount;
  }
  return first < second ? [first, second] : [second, first];
}

export function verifySelectedBlocks(
  expectedBlocks: string[],
  indices: [number, number],
  answers: [string, string],
): boolean {
  const normA = answers[0].trim().toUpperCase();
  const normB = answers[1].trim().toUpperCase();
  return (
    normA.length === 4 &&
    normB.length === 4 &&
    normA === expectedBlocks[indices[0]] &&
    normB === expectedBlocks[indices[1]]
  );
}
