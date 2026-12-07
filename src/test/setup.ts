import '@testing-library/jest-dom/vitest';
import { vi } from 'vitest';

// Provide lightweight Canvas 2D stub for jsdom tests so DrawCanvas pointer ink renders cleanly
if (typeof HTMLCanvasElement !== 'undefined') {
  HTMLCanvasElement.prototype.getContext = vi.fn(() => ({
    clearRect: vi.fn(),
    beginPath: vi.fn(),
    moveTo: vi.fn(),
    lineTo: vi.fn(),
    stroke: vi.fn(),
    createLinearGradient: vi.fn(() => ({
      addColorStop: vi.fn(),
    })),
    strokeStyle: '',
    lineWidth: 1,
    lineCap: 'round',
    lineJoin: 'round',
    shadowColor: '',
    shadowBlur: 0,
  })) as unknown as HTMLCanvasElement['getContext'];
}
