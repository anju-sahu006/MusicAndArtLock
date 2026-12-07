import { useEffect, useRef, useState } from 'react';
import { AlertCircle, KeyRound, PenTool, RotateCcw, X } from 'lucide-react';
import { useAppStore } from '@/stores/appStore';
import {
  extractDrawFeatures,
  type BehavioralSamplePayload,
  type DrawPoint,
} from '@/utils/behavioralFeatures';

interface DrawCanvasProps {
  title?: string;
  subtitle?: string;
  submitLabel?: string;
  timeoutSeconds?: number;
  disabled?: boolean;
  onCapture: (sample: BehavioralSamplePayload) => void | Promise<unknown>;
  onCancel?: () => void;
  onFallback?: () => void;
}

export function DrawCanvas({
  title = 'Hand-Drawn Pattern',
  subtitle = 'Draw your signature or pattern naturally inside the pad.',
  submitLabel = 'Verify Drawing',
  timeoutSeconds = 30,
  disabled = false,
  onCapture,
  onCancel,
  onFallback,
}: DrawCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const pointsRef = useRef<DrawPoint[]>([]);
  const strokeIdRef = useRef(0);
  const isDrawingRef = useRef(false);

  const [pointCount, setPointCount] = useState(0);
  const [strokeCount, setStrokeCount] = useState(0);
  const [secondsLeft, setSecondsLeft] = useState(timeoutSeconds);
  const [captureStarted, setCaptureStarted] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const clearCanvas = () => {
    pointsRef.current = [];
    strokeIdRef.current = 0;
    isDrawingRef.current = false;
    setPointCount(0);
    setStrokeCount(0);
    setCaptureStarted(false);
    setSecondsLeft(timeoutSeconds);
    setError(null);

    const canvas = canvasRef.current;
    const ctx = canvas?.getContext('2d');
    if (canvas && ctx) {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
    }
  };

  useEffect(() => {
    if (!captureStarted || disabled) return;
    const timer = window.setInterval(() => {
      setSecondsLeft((prev) => {
        if (prev <= 1) {
          window.clearInterval(timer);
          pointsRef.current = [];
          isDrawingRef.current = false;
          setPointCount(0);
          setStrokeCount(0);
          setCaptureStarted(false);
          setError('Drawing capture timed out. Tap Retry or use Password fallback.');
          const canvas = canvasRef.current;
          canvas?.getContext('2d')?.clearRect(0, 0, canvas.width, canvas.height);
          return timeoutSeconds;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [captureStarted, disabled, timeoutSeconds]);

  const drawSegment = (prev: DrawPoint | null, curr: DrawPoint) => {
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext('2d');
    if (!canvas || !ctx || !prev) return;

    const dt = Math.max(1, curr.t - prev.t);
    const dist = Math.hypot(curr.x - prev.x, curr.y - prev.y);
    const speed = dist / dt;
    const pressureFactor = curr.pressure > 0 ? curr.pressure : 0.5;
    const lineWidth = Math.max(1.8, Math.min(6.5, (4.8 - speed * 1.1) * (0.7 + pressureFactor)));

    const grad = ctx.createLinearGradient(prev.x, prev.y, curr.x, curr.y);
    grad.addColorStop(0, '#22D3EE');
    grad.addColorStop(0.5, '#3B82F6');
    grad.addColorStop(1, '#8B5CF6');

    ctx.strokeStyle = grad;
    ctx.lineWidth = lineWidth;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    ctx.shadowColor = 'rgba(34, 211, 238, 0.45)';
    ctx.shadowBlur = 8;

    ctx.beginPath();
    ctx.moveTo(prev.x, prev.y);
    ctx.lineTo(curr.x, curr.y);
    ctx.stroke();
  };

  const toCanvasPoint = (
    e: React.PointerEvent<HTMLCanvasElement> | PointerEvent,
    strokeId: number,
  ): DrawPoint => {
    const rect = canvasRef.current!.getBoundingClientRect();
    return {
      x: e.clientX - rect.left,
      y: e.clientY - rect.top,
      t: e.timeStamp || performance.now(),
      pressure: typeof e.pressure === 'number' && e.pressure > 0 ? e.pressure : 0.5,
      strokeId,
    };
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (disabled || !canvasRef.current) return;
    useAppStore.getState().interruptVoice();
    e.currentTarget.setPointerCapture?.(e.pointerId);
    setError(null);
    if (!captureStarted) {
      setCaptureStarted(true);
      setSecondsLeft(timeoutSeconds);
    }

    isDrawingRef.current = true;
    strokeIdRef.current += 1;
    setStrokeCount(strokeIdRef.current);

    const pt = toCanvasPoint(e, strokeIdRef.current);
    pointsRef.current.push(pt);
    setPointCount(pointsRef.current.length);
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (!isDrawingRef.current || disabled || !canvasRef.current) return;
    const nativeEvt = e.nativeEvent as PointerEvent & {
      getCoalescedEvents?: () => PointerEvent[];
    };
    const coalesced =
      typeof nativeEvt.getCoalescedEvents === 'function'
        ? nativeEvt.getCoalescedEvents()
        : [nativeEvt];
    const eventsToProcess = coalesced.length > 0 ? coalesced : [nativeEvt];

    for (const evt of eventsToProcess) {
      const prev = pointsRef.current[pointsRef.current.length - 1] ?? null;
      const pt = toCanvasPoint(evt, strokeIdRef.current);
      if (prev && prev.strokeId === pt.strokeId) {
        drawSegment(prev, pt);
      }
      pointsRef.current.push(pt);
    }
    setPointCount(pointsRef.current.length);
  };

  const handlePointerUp = () => {
    isDrawingRef.current = false;
  };

  const handleSubmit = async () => {
    try {
      const sample = extractDrawFeatures(pointsRef.current);
      setError(null);
      await onCapture(sample);
      clearCanvas();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to extract drawing features.');
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <div>
          <p className="font-heading flex items-center gap-2 text-[15px] font-semibold text-[#F8FAFC]">
            <PenTool className="h-4 w-4 text-[#22D3EE]" />
            <span>{title}</span>
          </p>
          <p className="text-[12px] text-[#94A3B8]">{subtitle}</p>
        </div>
        <span className="font-mono-tech rounded-full border border-slate-400/20 bg-[#060B18] px-2.5 py-1 text-[11px] text-[#CBD5E1]">
          {captureStarted ? `${secondsLeft}s` : `${strokeCount} strokes • ${pointCount} pts`}
        </span>
      </div>

      <div className="relative overflow-hidden rounded-2xl border border-[rgba(99,102,241,0.34)] bg-[#060B18]">
        <canvas
          ref={canvasRef}
          width={480}
          height={220}
          aria-label="Hand-Drawn Behavioral Canvas"
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerCancel={handlePointerUp}
          className="h-[220px] w-full touch-none cursor-crosshair"
        />
        {pointCount === 0 && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center text-[13px] text-[#94A3B8]/80">
            Draw your pattern here using mouse, trackpad, touch, or stylus
          </div>
        )}
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/10 p-2.5 text-[12px] text-[#FCA5A5]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EF4444]" />
          <span>{error}</span>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={disabled}
            onClick={clearCanvas}
            className="dt-btn-glass inline-flex items-center gap-1.5 rounded-xl px-3 py-2 text-[12px] font-medium"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Retry / Clear</span>
          </button>
          {onCancel && (
            <button
              type="button"
              disabled={disabled}
              onClick={() => {
                clearCanvas();
                onCancel();
              }}
              className="dt-btn-glass inline-flex items-center gap-1.5 rounded-xl px-3 py-2 text-[12px] font-medium"
            >
              <X className="h-3.5 w-3.5" />
              <span>Cancel</span>
            </button>
          )}
        </div>

        <div className="flex items-center gap-2">
          {onFallback && (
            <button
              type="button"
              onClick={onFallback}
              className="inline-flex items-center gap-1.5 rounded-xl px-2.5 py-2 text-[12px] font-medium text-[#94A3B8] hover:text-[#22D3EE]"
            >
              <KeyRound className="h-3.5 w-3.5" />
              <span>Use Password / Recovery</span>
            </button>
          )}
          <button
            type="button"
            disabled={disabled || pointCount < 12}
            onClick={() => void handleSubmit()}
            className="dt-btn-primary rounded-xl px-4 py-2 text-[13px] font-medium disabled:opacity-50"
          >
            {submitLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
