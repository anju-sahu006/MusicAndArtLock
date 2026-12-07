export type BehavioralModality = 'DRAW_KINEMATIC' | 'RHYTHM_TAP' | 'MELODY_PITCH';

export interface BehavioralSamplePayload {
  modality: BehavioralModality;
  featureVector: number[];
  durationMs: number;
  eventCount: number;
  timingStdMs: number;
}

export interface DrawPoint {
  x: number;
  y: number;
  t: number;
  pressure: number;
  strokeId: number;
}

export interface TapEvent {
  downMs: number;
  upMs: number;
}

export interface MelodyNoteEvent {
  onsetMs: number;
  midiNote: number;
  confidence: number;
}

function stdDev(values: number[]): number {
  if (values.length < 2) return 0;
  const mean = values.reduce((a, b) => a + b, 0) / values.length;
  const variance =
    values.reduce((acc, v) => acc + (v - mean) * (v - mean), 0) / values.length;
  return Math.sqrt(variance);
}

function l2Normalize(vec: number[]): number[] {
  const norm = Math.sqrt(vec.reduce((sum, v) => sum + v * v, 0));
  if (norm <= 1e-6) return vec.map(() => 0);
  return vec.map((v) => Number((v / norm).toFixed(6)));
}

/**
 * Extracts a 32-dimensional translation- and scale-invariant kinematic feature vector
 * from raw pointer points without persisting raw coordinates.
 */
export function extractDrawFeatures(points: DrawPoint[]): BehavioralSamplePayload {
  if (points.length < 12) {
    throw new Error('Draw a fuller pattern (at least 12 pointer samples).');
  }

  const ordered = [...points].sort((a, b) => a.t - b.t);
  const durationMs = ordered[ordered.length - 1].t - ordered[0].t;
  if (durationMs < 250) {
    throw new Error('Drawing was too brief. Draw naturally over at least 0.3 seconds.');
  }

  const dts: number[] = [];
  const speeds: number[] = [];
  const curvatures: number[] = [];

  for (let i = 1; i < ordered.length; i += 1) {
    const prev = ordered[i - 1];
    const curr = ordered[i];
    const dt = Math.max(0.5, curr.t - prev.t);
    dts.push(dt);

    if (curr.strokeId === prev.strokeId) {
      const dist = Math.hypot(curr.x - prev.x, curr.y - prev.y);
      speeds.push(dist / dt);
    }

    if (i >= 2 && curr.strokeId === prev.strokeId && prev.strokeId === ordered[i - 2].strokeId) {
      const p0 = ordered[i - 2];
      const a1 = Math.atan2(prev.y - p0.y, prev.x - p0.x);
      const a2 = Math.atan2(curr.y - prev.y, curr.x - prev.x);
      let dAngle = Math.abs(a2 - a1);
      if (dAngle > Math.PI) dAngle = 2 * Math.PI - dAngle;
      curvatures.push(dAngle / Math.PI);
    }
  }

  const timingStdMs = stdDev(dts);
  if (timingStdMs <= 0.05) {
    throw new Error('Synthetic constant-timing input rejected.');
  }

  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  let sumX = 0;
  let sumY = 0;

  for (const p of ordered) {
    if (p.x < minX) minX = p.x;
    if (p.x > maxX) maxX = p.x;
    if (p.y < minY) minY = p.y;
    if (p.y > maxY) maxY = p.y;
    sumX += p.x;
    sumY += p.y;
  }

  const cx = sumX / ordered.length;
  const cy = sumY / ordered.length;
  const width = Math.max(1, maxX - minX);
  const height = Math.max(1, maxY - minY);
  const scale = Math.max(width, height, 1);

  // 12 resampled normalized coordinates -> 24 features
  const resampled: number[] = [];
  const sampleCount = 12;
  for (let i = 0; i < sampleCount; i += 1) {
    const idx = Math.min(
      ordered.length - 1,
      Math.round((i / (sampleCount - 1)) * (ordered.length - 1)),
    );
    const p = ordered[idx];
    resampled.push((p.x - cx) / scale);
    resampled.push((p.y - cy) / scale);
  }

  const strokeCount = new Set(ordered.map((p) => p.strokeId)).size;
  const meanSpeed = speeds.length > 0 ? speeds.reduce((a, b) => a + b, 0) / speeds.length : 0;
  const peakSpeed = speeds.length > 0 ? Math.max(...speeds) : 0;
  const meanCurvature =
    curvatures.length > 0 ? curvatures.reduce((a, b) => a + b, 0) / curvatures.length : 0;
  const meanPressure =
    ordered.reduce((sum, p) => sum + (Number.isFinite(p.pressure) ? p.pressure : 0.5), 0) /
    ordered.length;

  const summary = [
    Math.min(3, width / height) / 3,
    Math.min(1, strokeCount / 8),
    Math.min(1, durationMs / 6000),
    Math.min(1, meanSpeed / 2.5),
    Math.min(1, peakSpeed / 6),
    Math.min(1, meanCurvature),
    Math.min(1, Math.max(0, meanPressure)),
    Math.min(1, ordered.length / 240),
  ];

  return {
    modality: 'DRAW_KINEMATIC',
    featureVector: l2Normalize([...resampled, ...summary]),
    durationMs,
    eventCount: ordered.length,
    timingStdMs,
  };
}

/**
 * Extracts a 24-dimensional tempo-invariant rhythm feature vector
 * from tap onset and dwell intervals.
 */
export function extractRhythmFeatures(taps: TapEvent[]): BehavioralSamplePayload {
  if (taps.length < 4) {
    throw new Error('Tap at least 4 beats to capture your rhythm signature.');
  }

  const ordered = [...taps].sort((a, b) => a.downMs - b.downMs);
  const durationMs = ordered[ordered.length - 1].downMs - ordered[0].downMs;
  if (durationMs < 350) {
    throw new Error('Rhythm sequence was too short. Tap naturally.');
  }

  const iois: number[] = [];
  for (let i = 1; i < ordered.length; i += 1) {
    iois.push(Math.max(20, ordered[i].downMs - ordered[i - 1].downMs));
  }
  const dwells = ordered.map((t) => Math.max(10, t.upMs - t.downMs));
  const ioiStd = stdDev(iois);
  const dwellStd = stdDev(dwells);
  const timingStdMs = Math.max(ioiStd, dwellStd);

  if (ioiStd <= 0.5 && dwellStd <= 0.5) {
    throw new Error('Robotic zero-variance tap timing rejected.');
  }

  const ioiSlots = new Array<number>(12).fill(0);
  for (let i = 0; i < Math.min(12, iois.length); i += 1) {
    ioiSlots[i] = iois[i] / durationMs;
  }

  const meanDwell = dwells.reduce((a, b) => a + b, 0) / dwells.length;
  const dwellSlots = new Array<number>(8).fill(0);
  for (let i = 0; i < Math.min(8, dwells.length); i += 1) {
    dwellSlots[i] = Math.min(2.5, dwells[i] / Math.max(10, meanDwell)) / 2.5;
  }

  const meanIoi = iois.reduce((a, b) => a + b, 0) / iois.length;
  const ioiCv = stdDev(iois) / Math.max(1, meanIoi);

  const summary = [
    Math.min(1, ordered.length / 16),
    Math.min(1, meanDwell / 400),
    Math.min(1, ioiCv),
    Math.min(1, durationMs / 8000),
  ];

  return {
    modality: 'RHYTHM_TAP',
    featureVector: l2Normalize([...ioiSlots, ...dwellSlots, ...summary]),
    durationMs,
    eventCount: ordered.length,
    timingStdMs,
  };
}

/**
 * Extracts a 24-dimensional transposition-invariant melody feature vector
 * using relative semitone intervals and normalized note IOIs.
 */
export function extractMelodyFeatures(notes: MelodyNoteEvent[]): BehavioralSamplePayload {
  if (notes.length < 3) {
    throw new Error('Hum or play at least 3 distinct notes.');
  }

  const ordered = [...notes].sort((a, b) => a.onsetMs - b.onsetMs);
  const durationMs = Math.max(1, ordered[ordered.length - 1].onsetMs - ordered[0].onsetMs);
  if (durationMs < 450) {
    throw new Error('Melody phrase was too brief.');
  }

  const intervalSlots = new Array<number>(12).fill(0);
  const ioiSlots = new Array<number>(10).fill(0);
  const iois: number[] = [];

  for (let i = 1; i < ordered.length; i += 1) {
    const semitoneDiff = ordered[i].midiNote - ordered[i - 1].midiNote;
    if (i - 1 < 12) {
      intervalSlots[i - 1] = Math.max(-1, Math.min(1, semitoneDiff / 12));
    }
    const ioi = Math.max(40, ordered[i].onsetMs - ordered[i - 1].onsetMs);
    iois.push(ioi);
    if (i - 1 < 10) {
      ioiSlots[i - 1] = ioi / durationMs;
    }
  }

  const pitches = ordered.map((n) => n.midiNote);
  const pitchRange = Math.max(...pitches) - Math.min(...pitches);
  const summary = [
    Math.min(1, pitchRange / 24),
    Math.min(1, ordered.length / 16),
  ];

  return {
    modality: 'MELODY_PITCH',
    featureVector: l2Normalize([...intervalSlots, ...ioiSlots, ...summary]),
    durationMs,
    eventCount: ordered.length,
    timingStdMs: Math.max(5, stdDev(iois)),
  };
}

/**
 * Lightweight local autocorrelation pitch detector (80 Hz - 1000 Hz)
 * executed strictly in memory on transient microphone frames.
 */
export function detectPitchHz(
  buffer: Float32Array,
  sampleRate: number,
): { frequencyHz: number; midiNote: number; confidence: number } | null {
  let rms = 0;
  for (let i = 0; i < buffer.length; i += 1) {
    rms += buffer[i] * buffer[i];
  }
  rms = Math.sqrt(rms / buffer.length);
  if (rms < 0.015) return null;

  const minLag = Math.floor(sampleRate / 1000);
  const maxLag = Math.min(Math.floor(sampleRate / 80), Math.floor(buffer.length / 2));
  if (maxLag <= minLag) return null;

  let bestCorr = 0;
  const corrs = new Float32Array(maxLag + 1);

  for (let lag = minLag; lag <= maxLag; lag += 1) {
    let num = 0;
    let denA = 0;
    let denB = 0;
    for (let i = 0; i < buffer.length - lag; i += 1) {
      const a = buffer[i];
      const b = buffer[i + lag];
      num += a * b;
      denA += a * a;
      denB += b * b;
    }
    const denom = Math.sqrt(denA * denB);
    const corr = denom > 1e-6 ? num / denom : 0;
    corrs[lag] = corr;
    if (corr > bestCorr) {
      bestCorr = corr;
    }
  }

  if (bestCorr < 0.65) return null;

  // Pick the first local correlation peak >= 90% of global peak to avoid
  // octave/subharmonic lag selection (e.g., 2*T0 or 3*T0).
  const threshold = Math.max(0.65, bestCorr * 0.9);
  let bestLag = -1;
  for (let lag = minLag + 1; lag < maxLag; lag += 1) {
    if (
      corrs[lag] >= threshold &&
      corrs[lag] >= corrs[lag - 1] &&
      corrs[lag] >= corrs[lag + 1]
    ) {
      bestLag = lag;
      break;
    }
  }
  if (bestLag <= 0) {
    for (let lag = minLag; lag <= maxLag; lag += 1) {
      if (corrs[lag] === bestCorr) {
        bestLag = lag;
        break;
      }
    }
  }

  if (bestLag <= 0) return null;
  const frequencyHz = sampleRate / bestLag;
  const midiNote = Math.round(69 + 12 * Math.log2(frequencyHz / 440));
  return { frequencyHz, midiNote, confidence: corrs[bestLag] };
}
