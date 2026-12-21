import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Camera,
  CheckCircle2,
  Loader2,
  ScanFace,
  ShieldCheck,
  X,
} from 'lucide-react';
import { formatHumanError } from '../lib/firebase';
import { encryptFaceTemplateApi } from '../services/apiClient';
import {
  analyzeVideoFrame,
  averageAndNormalizeEmbeddings,
  drawFaceLandmarksOverlay,
  extractBiometricEmbedding,
  getFaceLandmarker,
} from '../services/faceVision';
import { saveEncryptedFaceEmbedding } from '../services/firestoreService';
import type { StudentRecord } from '../types/attendance';

interface Props {
  student: StudentRecord;
  uid: string;
  onClose: () => void;
  onEnrolled: () => void;
}

const STEPS = [
  { label: 'Look Straight', instruction: 'Center your face inside the oval and look straight at the camera.' },
  { label: 'Slight Left Turn', instruction: 'Turn your head slightly to your left while staying visible.' },
  { label: 'Slight Right Turn', instruction: 'Turn your head slightly to your right while staying visible.' },
];

export function BiometricEnrollmentModal({ student, uid, onClose, onEnrolled }: Props) {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const overlayRef = useRef<HTMLCanvasElement | null>(null);
  const offscreenRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);
  const savingRef = useRef(false);
  const lastCaptureRef = useRef(0);
  const samplesRef = useRef<number[][]>([]);

  const [consentAccepted, setConsentAccepted] = useState(false);
  const [stage, setStage] = useState<'consent' | 'loading' | 'capturing' | 'saving' | 'done' | 'error'>('consent');
  const [stepIdx, setStepIdx] = useState(0);
  const [statusMsg, setStatusMsg] = useState('Ready to start biometric enrollment.');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [aligned, setAligned] = useState(false);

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
  };

  useEffect(() => {
    return () => stopCamera();
  }, []);

  const startEnrollment = async () => {
    if (!consentAccepted || savingRef.current) return;
    setErrorMsg(null);
    samplesRef.current = [];
    setStepIdx(0);
    setStage('loading');
    setStatusMsg('Loading face verification model...');

    try {
      if (!offscreenRef.current) {
        offscreenRef.current = document.createElement('canvas');
      }
      const landmarker = await getFaceLandmarker();
      setStatusMsg('Opening front camera...');

      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'user', width: { ideal: 640 }, height: { ideal: 480 } },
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
      setStage('capturing');

      const loop = () => {
        if (!videoRef.current || !offscreenRef.current || savingRef.current) return;
        const v = videoRef.current;
        const now = performance.now();
        const analysis = analyzeVideoFrame(landmarker, v, now, offscreenRef.current);

        if (overlayRef.current) {
          drawFaceLandmarksOverlay(overlayRef.current, v, analysis.landmarks, analysis.alignedInOval);
        }

        const isAligned = analysis.faceCount === 1 && analysis.alignedInOval && analysis.lightingStatus === 'GOOD';
        setAligned(isAligned);

        if (analysis.faceCount !== 1) {
          setStatusMsg(analysis.faceCount === 0 ? 'Position your face inside the oval.' : 'Only one person should be visible.');
          rafRef.current = requestAnimationFrame(loop);
          return;
        }
        if (!analysis.alignedInOval || analysis.lightingStatus !== 'GOOD') {
          setStatusMsg(analysis.guidanceMessage);
          rafRef.current = requestAnimationFrame(loop);
          return;
        }

        const currentStep = samplesRef.current.length;
        let poseOk = false;
        if (currentStep === 0) {
          poseOk = Math.abs(analysis.yaw) <= 0.14;
          setStatusMsg(poseOk ? 'Hold still — capturing frontal view...' : 'Look straight at the camera.');
        } else if (currentStep === 1) {
          poseOk = analysis.yaw <= -0.10 && analysis.yaw >= -0.55;
          setStatusMsg(poseOk ? 'Hold still — capturing left angle...' : 'Turn your head slightly to your LEFT.');
        } else if (currentStep === 2) {
          poseOk = analysis.yaw >= 0.10 && analysis.yaw <= 0.55;
          setStatusMsg(poseOk ? 'Hold still — capturing right angle...' : 'Turn your head slightly to your RIGHT.');
        }

        if (poseOk && analysis.landmarks && now - lastCaptureRef.current >= 950) {
          lastCaptureRef.current = now;
          const vec = extractBiometricEmbedding(v, analysis.landmarks, offscreenRef.current);
          samplesRef.current.push(vec);
          setStepIdx(samplesRef.current.length);

          if (samplesRef.current.length >= 3) {
            savingRef.current = true;
            stopCamera();
            void finalizeEnrollment();
            return;
          }
        }

        rafRef.current = requestAnimationFrame(loop);
      };
      rafRef.current = requestAnimationFrame(loop);
    } catch (err) {
      stopCamera();
      setStage('error');
      setErrorMsg(
        err instanceof Error ? err.message : 'Unable to access camera or load face verification model.',
      );
    }
  };

  const finalizeEnrollment = async () => {
    setStage('saving');
    setStatusMsg('Encrypting and saving your face template...');
    try {
      const avgEmbedding = averageAndNormalizeEmbeddings(samplesRef.current);
      const encrypted = await encryptFaceTemplateApi({
        embedding: avgEmbedding,
        consentAccepted: true,
        sampleCount: samplesRef.current.length,
      });
      await saveEncryptedFaceEmbedding({
        studentId: student.id,
        uid,
        encryptedEmbedding: encrypted.encryptedEmbedding,
        iv: encrypted.iv,
        authTag: encrypted.authTag,
        modelVersion: encrypted.modelVersion,
        sampleCount: samplesRef.current.length,
      });
      setStage('done');
      onEnrolled();
    } catch (err) {
      savingRef.current = false;
      setStage('error');
      setErrorMsg(formatHumanError(err, 'Could not save your face verification profile. Please try again.'));
    }
  };

  const activeStep = STEPS[Math.min(stepIdx, STEPS.length - 1)];

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="biometric-enroll-title"
    >
      <div className="w-full max-w-lg rounded-2xl bg-[#111C33] border border-slate-700 p-5 sm:p-6 space-y-5 shadow-2xl max-h-[92vh] overflow-y-auto">
        <div className="flex items-start justify-between gap-3">
          <div className="space-y-0.5">
            <h2 id="biometric-enroll-title" className="text-lg font-bold text-white flex items-center gap-2">
              <ScanFace className="w-5 h-5 text-blue-400" />
              Enroll Face Biometric
            </h2>
            <p className="text-xs text-slate-400">
              {student.fullName} · <span className="font-mono">{student.usn}</span>
            </p>
          </div>
          <button
            type="button"
            onClick={() => {
              stopCamera();
              onClose();
            }}
            aria-label="Close enrollment modal"
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {stage === 'consent' && (
          <div className="space-y-4">
            <div className="rounded-xl bg-[#0B1325] border border-slate-800 p-4 space-y-2 text-xs text-slate-300 leading-relaxed">
              <div className="flex items-center gap-2 text-blue-300 font-semibold">
                <ShieldCheck className="w-4 h-4" />
                Privacy &amp; Encryption Notice
              </div>
              <p>
                Your raw photos are never saved. Only an AES-256-GCM encrypted numerical face template generated from 3 quick angles is stored for 1:1 attendance verification.
              </p>
            </div>

            <label className="flex items-start gap-3 p-3 rounded-xl bg-[#0B1325] border border-slate-800 cursor-pointer text-xs text-slate-200">
              <input
                type="checkbox"
                checked={consentAccepted}
                onChange={(e) => setConsentAccepted(e.target.checked)}
                className="mt-0.5 w-4 h-4 accent-blue-600"
              />
              <span>
                I consent to capturing my facial landmarks to create an encrypted biometric template solely for classroom attendance verification.
              </span>
            </label>

            <button
              type="button"
              disabled={!consentAccepted}
              onClick={() => void startEnrollment()}
              className="w-full min-h-[44px] px-4 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-sm font-semibold inline-flex items-center justify-center gap-2 transition-colors"
            >
              <Camera className="w-4 h-4" />
              Start 3-Angle Capture
            </button>
          </div>
        )}

        {(stage === 'loading' || stage === 'capturing') && (
          <div className="space-y-3">
            <div className="grid grid-cols-3 gap-2 text-[11px]">
              {STEPS.map((s, idx) => (
                <div
                  key={s.label}
                  className={`px-2 py-1.5 rounded-lg border text-center font-medium ${
                    idx < stepIdx
                      ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                      : idx === stepIdx
                        ? 'bg-blue-500/15 border-blue-500/40 text-blue-200'
                        : 'bg-[#0B1325] border-slate-800 text-slate-500'
                  }`}
                >
                  {idx + 1}. {s.label}
                </div>
              ))}
            </div>

            <div className="relative rounded-2xl bg-[#070D1A] border border-slate-800 overflow-hidden aspect-[4/3]">
              <video
                ref={videoRef}
                playsInline
                muted
                className="w-full h-full object-cover scale-x-[-1]"
              />
              <canvas
                ref={overlayRef}
                className="pointer-events-none absolute inset-0 w-full h-full object-cover scale-x-[-1]"
              />
              <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
                <div
                  className={`w-48 h-60 rounded-[50%] border-2 transition-colors ${
                    aligned ? 'border-emerald-400' : 'border-blue-400/75'
                  }`}
                />
              </div>
              {stage === 'loading' && (
                <div className="absolute inset-0 bg-[#070D1A]/85 flex flex-col items-center justify-center gap-2 text-xs text-slate-200">
                  <Loader2 className="w-6 h-6 animate-spin text-blue-400" />
                  <span>{statusMsg}</span>
                </div>
              )}
            </div>

            <div className="p-3 rounded-xl bg-[#0B1325] border border-slate-800 text-center space-y-0.5">
              <p className="text-xs font-semibold text-white">{activeStep.label}</p>
              <p className="text-xs text-slate-300">{statusMsg}</p>
            </div>
          </div>
        )}

        {stage === 'saving' && (
          <div className="py-10 flex flex-col items-center gap-3 text-sm text-slate-200">
            <Loader2 className="w-7 h-7 animate-spin text-blue-400" />
            <span>{statusMsg}</span>
          </div>
        )}

        {stage === 'done' && (
          <div className="py-6 text-center space-y-4">
            <CheckCircle2 className="w-12 h-12 text-emerald-400 mx-auto" />
            <div className="space-y-1">
              <h3 className="text-lg font-bold text-white">Face Template Enrolled</h3>
              <p className="text-xs text-slate-300">
                Your encrypted face biometric template is saved. You can now scan classroom QR codes and mark attendance.
              </p>
            </div>
            <button
              type="button"
              onClick={onClose}
              className="w-full min-h-[44px] rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold"
            >
              Done
            </button>
          </div>
        )}

        {stage === 'error' && (
          <div className="space-y-4">
            <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/35 text-xs text-rose-200 flex items-start gap-2.5">
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <p>{errorMsg || 'Biometric enrollment failed.'}</p>
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={onClose}
                className="flex-1 min-h-[42px] rounded-xl border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium"
              >
                Close
              </button>
              <button
                type="button"
                onClick={() => {
                  savingRef.current = false;
                  setStage('consent');
                  setErrorMsg(null);
                }}
                className="flex-1 min-h-[42px] rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold"
              >
                Try Again
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
