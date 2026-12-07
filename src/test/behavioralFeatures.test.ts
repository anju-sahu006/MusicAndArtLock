import { describe, expect, it } from 'vitest';
import {
  detectPitchHz,
  extractDrawFeatures,
  extractMelodyFeatures,
  extractRhythmFeatures,
  type DrawPoint,
  type MelodyNoteEvent,
  type TapEvent,
} from '@/utils/behavioralFeatures';

function cosine(a: number[], b: number[]): number {
  let dot = 0;
  let na = 0;
  let nb = 0;
  for (let i = 0; i < a.length; i += 1) {
    dot += a[i] * b[i];
    na += a[i] * a[i];
    nb += b[i] * b[i];
  }
  return dot / (Math.sqrt(na) * Math.sqrt(nb));
}

function makeSampleStroke(offsetX = 0, offsetY = 0, scale = 1): DrawPoint[] {
  const pts: DrawPoint[] = [];
  let t = 100;
  for (let i = 0; i < 20; i += 1) {
    const dt = 22 + (i % 4) * 7; // natural human micro-jitter
    t += dt;
    pts.push({
      x: offsetX + scale * (i * 8),
      y: offsetY + scale * Math.sin(i * 0.4) * 40,
      t,
      pressure: 0.45 + (i % 5) * 0.08,
      strokeId: i < 10 ? 1 : 2,
    });
  }
  return pts;
}

describe('Phase 3A Frontend Behavioral Feature Extraction & Normalization', () => {
  it('extracts 32-dim L2-normalized draw features invariant to translation and scale', () => {
    const base = extractDrawFeatures(makeSampleStroke(20, 30, 1));
    const shiftedScaled = extractDrawFeatures(makeSampleStroke(240, 180, 2.2));

    expect(base.modality).toBe('DRAW_KINEMATIC');
    expect(base.featureVector).toHaveLength(32);
    const norm = Math.sqrt(base.featureVector.reduce((s, v) => s + v * v, 0));
    expect(norm).toBeCloseTo(1, 3);
    expect(cosine(base.featureVector, shiftedScaled.featureVector)).toBeGreaterThan(0.95);
  });

  it('rejects synthetic instant or insufficient drawings', () => {
    expect(() => extractDrawFeatures(makeSampleStroke().slice(0, 5))).toThrow();

    const instant: DrawPoint[] = Array.from({ length: 15 }, (_, i) => ({
      x: i * 10,
      y: i * 5,
      t: 100 + i * 2,
      pressure: 0.5,
      strokeId: 1,
    }));
    expect(() => extractDrawFeatures(instant)).toThrow(/too brief/i);
  });

  it('extracts tempo-invariant 24-dim tap rhythm features and rejects robotic taps', () => {
    const tapsNormal: TapEvent[] = [
      { downMs: 0, upMs: 80 },
      { downMs: 310, upMs: 385 },
      { downMs: 625, upMs: 710 },
      { downMs: 1120, upMs: 1230 },
      { downMs: 1450, upMs: 1540 },
    ];
    const tapsFaster: TapEvent[] = tapsNormal.map((t) => ({
      downMs: t.downMs * 0.78,
      upMs: t.upMs * 0.78,
    }));

    const f1 = extractRhythmFeatures(tapsNormal);
    const f2 = extractRhythmFeatures(tapsFaster);

    expect(f1.modality).toBe('RHYTHM_TAP');
    expect(f1.featureVector).toHaveLength(24);
    expect(cosine(f1.featureVector, f2.featureVector)).toBeGreaterThan(0.96);

    const robotic: TapEvent[] = [
      { downMs: 0, upMs: 50 },
      { downMs: 250, upMs: 300 },
      { downMs: 500, upMs: 550 },
      { downMs: 750, upMs: 800 },
    ];
    expect(() => extractRhythmFeatures(robotic)).toThrow(/zero-variance/i);
  });

  it('extracts transposition-invariant melody features and detects 440Hz pitch', () => {
    const phraseA: MelodyNoteEvent[] = [
      { onsetMs: 0, midiNote: 60, confidence: 0.9 },
      { onsetMs: 320, midiNote: 64, confidence: 0.92 },
      { onsetMs: 680, midiNote: 67, confidence: 0.91 },
      { onsetMs: 1080, midiNote: 72, confidence: 0.94 },
    ];
    const phraseOctaveUp = phraseA.map((n) => ({
      ...n,
      midiNote: n.midiNote + 12,
    }));

    const m1 = extractMelodyFeatures(phraseA);
    const m2 = extractMelodyFeatures(phraseOctaveUp);
    expect(m1.modality).toBe('MELODY_PITCH');
    expect(m1.featureVector).toHaveLength(24);
    expect(cosine(m1.featureVector, m2.featureVector)).toBeCloseTo(1, 4);

    // Test local autocorrelation pitch detector on 440 Hz sine wave
    const sampleRate = 16000;
    const pcm = new Float32Array(1024);
    for (let i = 0; i < pcm.length; i += 1) {
      pcm[i] = 0.5 * Math.sin((2 * Math.PI * 440 * i) / sampleRate);
    }
    const detected = detectPitchHz(pcm, sampleRate);
    expect(detected).not.toBeNull();
    expect(detected!.midiNote).toBe(69);

    // Silent frame must return null
    expect(detectPitchHz(new Float32Array(1024), sampleRate)).toBeNull();
  });
});
