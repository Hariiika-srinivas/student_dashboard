import { useEffect, useRef, useState } from 'react';
import jsQR from 'jsqr';
import { Camera, CameraOff, Loader2, QrCode } from 'lucide-react';

interface Props {
  onScan: (rawValue: string) => void;
  disabled?: boolean;
}

export function QrScannerPanel({ onScan, disabled = false }: Props) {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);
  const scannedOnceRef = useRef(false);
  const onScanRef = useRef(onScan);
  onScanRef.current = onScan;

  const [cameraActive, setCameraActive] = useState(false);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [manualInput, setManualInput] = useState('');

  const stopCamera = () => {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    setCameraActive(false);
  };

  useEffect(() => {
    return () => stopCamera();
  }, []);

  useEffect(() => {
    if (disabled) {
      stopCamera();
    }
  }, [disabled]);

  const startCamera = async () => {
    if (disabled || starting || cameraActive) return;
    setError(null);
    scannedOnceRef.current = false;
    setStarting(true);

    try {
      if (!navigator.mediaDevices?.getUserMedia) {
        throw new Error('Camera access is not supported in this browser.');
      }
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } },
        audio: false,
      });
      streamRef.current = stream;

      const video = videoRef.current;
      if (!video) {
        stream.getTracks().forEach((t) => t.stop());
        return;
      }
      video.srcObject = stream;
      await video.play();
      setCameraActive(true);

      const scanLoop = () => {
        if (scannedOnceRef.current || !videoRef.current || !canvasRef.current) return;
        const v = videoRef.current;
        const c = canvasRef.current;
        if (v.readyState >= 2 && v.videoWidth > 0 && v.videoHeight > 0) {
          c.width = v.videoWidth;
          c.height = v.videoHeight;
          const ctx = c.getContext('2d', { willReadFrequently: true });
          if (ctx) {
            ctx.drawImage(v, 0, 0, c.width, c.height);
            const img = ctx.getImageData(0, 0, c.width, c.height);
            const code = jsQR(img.data, img.width, img.height, { inversionAttempts: 'dontInvert' });
            if (code?.data && code.data.trim().length >= 16) {
              // Single-scan lock: stop camera immediately so the token is only submitted once
              scannedOnceRef.current = true;
              const value = code.data.trim();
              stopCamera();
              onScanRef.current(value);
              return;
            }
          }
        }
        rafRef.current = requestAnimationFrame(scanLoop);
      };
      rafRef.current = requestAnimationFrame(scanLoop);
    } catch (err) {
      stopCamera();
      const msg = err instanceof Error ? err.message : 'Unable to start camera.';
      setError(
        msg.toLowerCase().includes('permission') || msg.toLowerCase().includes('denied')
          ? 'Camera permission denied. Allow camera access in your browser settings or paste the QR link below.'
          : msg,
      );
    } finally {
      setStarting(false);
    }
  };

  const handleManualSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (disabled || scannedOnceRef.current) return;
    const clean = manualInput.trim();
    if (clean.length < 16) {
      setError('Paste a valid attendance QR link or code displayed by your faculty.');
      return;
    }
    setError(null);
    scannedOnceRef.current = true;
    stopCamera();
    onScanRef.current(clean);
  };

  return (
    <div className="space-y-4">
      <div className="relative rounded-2xl bg-[#070D1A] border border-slate-800 overflow-hidden aspect-[4/3] flex items-center justify-center">
        <video
          ref={videoRef}
          playsInline
          muted
          className={`w-full h-full object-cover ${cameraActive ? 'block' : 'hidden'}`}
        />
        <canvas ref={canvasRef} className="hidden" />

        {cameraActive && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
            <div className="w-52 h-52 sm:w-60 sm:h-60 rounded-2xl border-2 border-blue-400/90 shadow-[0_0_0_9999px_rgba(7,13,26,0.45)]" />
          </div>
        )}

        {!cameraActive && (
          <div className="p-6 text-center space-y-3">
            <QrCode className="w-12 h-12 text-blue-400 mx-auto" />
            <div className="space-y-1">
              <p className="text-sm font-semibold text-white">Scan Classroom Attendance QR</p>
              <p className="text-xs text-slate-400 max-w-xs mx-auto">
                Point your camera at the QR displayed by your faculty. It scans once automatically.
              </p>
            </div>
            <button
              type="button"
              disabled={disabled || starting}
              onClick={() => void startCamera()}
              className="min-h-[44px] px-5 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white text-sm font-semibold inline-flex items-center gap-2 transition-colors"
            >
              {starting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Camera className="w-4 h-4" />}
              {starting ? 'Opening Camera...' : 'Open QR Camera'}
            </button>
          </div>
        )}

        {cameraActive && (
          <button
            type="button"
            onClick={stopCamera}
            className="absolute bottom-3 right-3 min-h-[38px] px-3 rounded-xl bg-slate-900/90 border border-slate-700 text-xs text-slate-200 inline-flex items-center gap-1.5"
          >
            <CameraOff className="w-3.5 h-3.5" />
            Stop
          </button>
        )}
      </div>

      {error && (
        <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/35 text-xs text-rose-200">
          {error}
        </div>
      )}

      <form onSubmit={handleManualSubmit} className="space-y-2">
        <label className="block text-xs text-slate-400">
          Or paste the QR link / token shared by your faculty:
        </label>
        <div className="flex gap-2">
          <input
            type="text"
            value={manualInput}
            onChange={(e) => setManualInput(e.target.value)}
            disabled={disabled}
            placeholder="Paste attendance QR link or token"
            className="flex-1 min-h-[42px] px-3.5 rounded-xl bg-[#0B1325] border border-slate-700 focus:border-blue-500 outline-none text-xs text-white font-mono"
          />
          <button
            type="submit"
            disabled={disabled || !manualInput.trim()}
            className="min-h-[42px] px-4 rounded-xl bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-white text-xs font-semibold whitespace-nowrap transition-colors"
          >
            Verify QR
          </button>
        </div>
      </form>
    </div>
  );
}
