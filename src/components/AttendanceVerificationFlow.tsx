import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  MapPin,
  QrCode,
  ScanFace,
  ShieldAlert,
  X,
} from 'lucide-react';
import { formatHumanError } from '../lib/firebase';
import {
  markAttendanceApi,
  startLivenessApi,
  validateQrApi,
  verifyFaceApi,
  verifyLivenessApi,
  verifyLocationApi,
  type ValidateQrResponse,
} from '../services/apiClient';
import {
  analyzeVideoFrame,
  averageAndNormalizeEmbeddings,
  drawFaceLandmarksOverlay,
  extractBiometricEmbedding,
  getFaceLandmarker,
} from '../services/faceVision';
import { getStudentFaceEmbedding } from '../services/firestoreService';
import { getFreshGpsReading, LOCATION_SECURITY_NOTE } from '../services/geoService';
import type {
  LivenessChallengeStepResult,
  LivenessChallengeType,
  StudentRecord,
} from '../types/attendance';
import { QrScannerPanel } from './QrScannerPanel';

interface Props {
  student: StudentRecord;
  initialQrToken?: string | null;
  onClose: () => void;
  onAttendanceMarked: () => void;
}

type FlowStage = 'qr' | 'qr_checking' | 'gps' | 'face' | 'marking' | 'success' | 'error';

const CHALLENGE_LABEL: Record<LivenessChallengeType, string> = {
  BLINK_EYES: 'Blink your eyes twice',
  LOOK_STRAIGHT: 'Look straight at the camera',
  TURN_LEFT: 'Turn your head slightly LEFT',
  TURN_RIGHT: 'Turn your head slightly RIGHT',
};

export function AttendanceVerificationFlow({
  student,
  initialQrToken = null,
  onClose,
  onAttendanceMarked,
}: Props) {
  const [stage, setStage] = useState<FlowStage>('qr');
  const [qrData, setQrData] = useState<ValidateQrResponse | null>(null);
  const [gpsMeta, setGpsMeta] = useState<{ distance?: number; allowed?: number; accuracy?: number }>({});
  const [errorStage, setErrorStage] = useState<string>('');
  const [errorMsg, setErrorMsg] = useState<string>('');
  const [successMsg, setSuccessMsg] = useState<string>('');
  const [facePrompt, setFacePrompt] = useState<string>('Preparing live face check...');
  const [sequence, setSequence] = useState<LivenessChallengeType[]>([]);
  const [stepIdx, setStepIdx] = useState(0);
  const [aligned, setAligned] = useState(false);

  const busyRef = useRef(false);
  const initialRanRef = useRef(false);
  const locationTokenRef = useRef<string | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const overlayRef = useRef<HTMLCanvasElement | null>(null);
  const offscreenRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);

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

  const fail = (failedStage: string, message: string) => {
    stopCamera();
    busyRef.current = false;
    setErrorStage(failedStage);
    setErrorMsg(message);
    setStage('error');
  };

  const resetToScan = () => {
    stopCamera();
    busyRef.current = false;
    locationTokenRef.current = null;
    setQrData(null);
    setGpsMeta({});
    setErrorStage('');
    setErrorMsg('');
    setSequence([]);
    setStepIdx(0);
    setStage('qr');
  };

  const runQrAndGps = async (rawToken: string) => {
    // Single-execution lock so a QR scan or initial URL param never fires twice
    if (busyRef.current) return;
    busyRef.current = true;
    setStage('qr_checking');

    try {
      const qrRes = await validateQrApi(rawToken);
      if (!qrRes.valid || !qrRes.qrProofToken || !qrRes.sessionId) {
        if (qrRes.alreadyMarked) {
          setSuccessMsg(qrRes.error || 'You have already marked attendance for this lecture.');
          setStage('success');
          busyRef.current = false;
          return;
        }
        fail(qrRes.failedStage || 'QR_INVALID', qrRes.error || 'Invalid or expired attendance QR code.');
        return;
      }
      setQrData(qrRes);
      setGpsMeta({ allowed: qrRes.allowedRadiusMeters });

      // Stage 2: Fresh GPS check
      setStage('gps');
      const gps = await getFreshGpsReading(15_000);
      const locRes = await verifyLocationApi({
        qrProofToken: qrRes.qrProofToken,
        latitude: gps.latitude,
        longitude: gps.longitude,
        accuracy: gps.accuracy,
        timestamp: gps.timestamp,
      });

      setGpsMeta({
        distance: locRes.distanceMeters,
        allowed: locRes.allowedRadiusMeters ?? qrRes.allowedRadiusMeters,
        accuracy: locRes.accuracyMeters ?? gps.accuracy,
      });

      if (!locRes.verified || !locRes.locationToken) {
        fail(
          locRes.failedStage || 'GPS_FAILED',
          locRes.error || 'You are outside the designated classroom GPS range.',
        );
        return;
      }

      locationTokenRef.current = locRes.locationToken;
      await startFaceVerification(qrRes);
    } catch (err) {
      fail('VERIFICATION_ERROR', formatHumanError(err, 'Verification could not be completed. Please try again.'));
    }
  };

  useEffect(() => {
    if (initialQrToken && !initialRanRef.current) {
      initialRanRef.current = true;
      void runQrAndGps(initialQrToken);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialQrToken]);

  const startFaceVerification = async (qrRes: ValidateQrResponse) => {
    setStage('face');
    setFacePrompt('Loading enrolled face profile & camera...');

    const stored = await getStudentFaceEmbedding(student.id);
    if (!stored || stored.enrollmentStatus !== 'ENROLLED') {
      fail(
        'FACE_NOT_ENROLLED',
        'No active face biometric template found. Please enroll your face from the Student Dashboard first.',
      );
      return;
    }

    const challenge = await startLivenessApi({
      studentId: student.id,
      sessionId: qrRes.sessionId || '',
      classroomId: qrRes.classroomId || '',
    });
    setSequence(challenge.sequence);
    setStepIdx(0);

    if (!offscreenRef.current) {
      offscreenRef.current = document.createElement('canvas');
    }
    const landmarker = await getFaceLandmarker();
    const stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: 'user', width: { ideal: 640 }, height: { ideal: 480 } },
      audio: false,
    });
    streamRef.current = stream;

    const video = videoRef.current;
    if (!video) {
      stopCamera();
      fail('CAMERA_ERROR', 'Unable to attach front camera stream.');
      return;
    }
    video.srcObject = stream;
    await video.play();

    // Liveness tracking state
    let currentIdx = 0;
    let stepStartMs = performance.now();
    let earMin = 1;
    let earMax = 0;
    let blinkDipCount = 0;
    let blinkClosed = false;
    let yawPeak = 0;
    let lookStraightFrames = 0;
    let maxFaces = 1;
    let qualitySum = 0;
    let qualityCount = 0;
    let depthMax = 0;
    let prevYaw = 0;
    let motionAccum = 0;
    const stepResults: LivenessChallengeStepResult[] = [];
    const frontalEmbeddings: number[][] = [];
    let finished = false;

    const loop = () => {
      if (finished || !videoRef.current || !offscreenRef.current) return;
      const v = videoRef.current;
      const now = performance.now();
      const analysis = analyzeVideoFrame(landmarker, v, now, offscreenRef.current);

      if (overlayRef.current) {
        drawFaceLandmarksOverlay(overlayRef.current, v, analysis.landmarks, analysis.alignedInOval);
      }

      if (analysis.faceCount > maxFaces) maxFaces = analysis.faceCount;
      if (analysis.faceCount !== 1) {
        setAligned(false);
        setFacePrompt(analysis.faceCount === 0 ? 'Center your face inside the oval.' : 'Only one person should be in frame.');
        rafRef.current = requestAnimationFrame(loop);
        return;
      }

      setAligned(analysis.alignedInOval);
      qualitySum += analysis.qualityScore;
      qualityCount += 1;
      if (analysis.depthParallaxRatio > depthMax) depthMax = analysis.depthParallaxRatio;
      motionAccum += Math.abs(analysis.yaw - prevYaw);
      prevYaw = analysis.yaw;

      const activeType = challenge.sequence[currentIdx];
      setFacePrompt(CHALLENGE_LABEL[activeType]);

      if (analysis.ear > 0) {
        if (analysis.ear < earMin) earMin = analysis.ear;
        if (analysis.ear > earMax) earMax = analysis.ear;
      }

      // Collect frontal embeddings whenever looking straight with good alignment
      if (
        analysis.alignedInOval &&
        Math.abs(analysis.yaw) <= 0.14 &&
        analysis.landmarks &&
        frontalEmbeddings.length < 4
      ) {
        frontalEmbeddings.push(extractBiometricEmbedding(v, analysis.landmarks, offscreenRef.current));
      }

      let stepCompleted = false;
      if (activeType === 'BLINK_EYES') {
        const closedNow = analysis.blinkScore >= 0.45 || analysis.ear < 0.21;
        const openNow = analysis.blinkScore <= 0.25 && analysis.ear > 0.23;
        if (closedNow && !blinkClosed) {
          blinkClosed = true;
        } else if (openNow && blinkClosed) {
          blinkClosed = false;
          blinkDipCount += 1;
        }
        if (blinkDipCount >= 1) stepCompleted = true;
      } else if (activeType === 'LOOK_STRAIGHT') {
        if (analysis.alignedInOval && Math.abs(analysis.yaw) <= 0.14) {
          lookStraightFrames += 1;
        }
        if (lookStraightFrames >= 8) stepCompleted = true;
      } else if (activeType === 'TURN_LEFT') {
        if (analysis.yaw < yawPeak) yawPeak = analysis.yaw;
        if (analysis.yaw <= -0.15) stepCompleted = true;
      } else if (activeType === 'TURN_RIGHT') {
        if (analysis.yaw > yawPeak) yawPeak = analysis.yaw;
        if (analysis.yaw >= 0.15) stepCompleted = true;
      }

      if (stepCompleted) {
        stepResults.push({
          challenge: activeType,
          startedAt: Math.round(stepStartMs),
          completedAt: Math.round(now),
          metrics: {
            earMin,
            earMax,
            yawPeak,
            depthParallaxRatio: depthMax,
            temporalVariance: Math.min(1, motionAccum / Math.max(1, qualityCount)),
            qualityScore: analysis.qualityScore,
          },
        });
        currentIdx += 1;
        setStepIdx(currentIdx);
        stepStartMs = now;
        earMin = 1;
        earMax = 0;
        blinkDipCount = 0;
        blinkClosed = false;
        yawPeak = 0;
        lookStraightFrames = 0;

        if (currentIdx >= challenge.sequence.length) {
          finished = true;
          stopCamera();
          void finalizeAttendance(
            qrRes,
            stored,
            challenge,
            stepResults,
            maxFaces,
            qualityCount > 0 ? qualitySum / qualityCount : 0.5,
            Math.max(0.01, Math.min(1, motionAccum / Math.max(1, qualityCount) * 4)),
            Math.max(0.04, depthMax),
            frontalEmbeddings,
          );
          return;
        }
      }

      rafRef.current = requestAnimationFrame(loop);
    };
    rafRef.current = requestAnimationFrame(loop);
  };

  const finalizeAttendance = async (
    qrRes: ValidateQrResponse,
    stored: NonNullable<Awaited<ReturnType<typeof getStudentFaceEmbedding>>>,
    challenge: Awaited<ReturnType<typeof startLivenessApi>>,
    stepResults: LivenessChallengeStepResult[],
    maxFaces: number,
    averageQualityScore: number,
    temporalMotionScore: number,
    depthParallaxScore: number,
    frontalEmbeddings: number[][],
  ) => {
    setStage('marking');
    try {
      const livenessRes = await verifyLivenessApi({
        challengeId: challenge.challengeId,
        challengeToken: challenge.challengeToken || null,
        studentId: student.id,
        sessionId: qrRes.sessionId || '',
        classroomId: qrRes.classroomId || '',
        stepResults,
        maxFacesDetected: maxFaces,
        averageQualityScore,
        temporalMotionScore,
        depthParallaxScore,
      });

      if (!livenessRes.verified || !livenessRes.livenessToken) {
        fail(
          livenessRes.failedStage || 'LIVENESS_FAILED',
          livenessRes.error || 'Live face liveness check failed. Please try again in good lighting.',
        );
        return;
      }

      if (frontalEmbeddings.length === 0) {
        fail('NO_FRONTAL_FRAME', 'Could not capture a clear straight-on face frame. Please try again.');
        return;
      }

      const liveEmbedding = averageAndNormalizeEmbeddings(frontalEmbeddings);
      const faceRes = await verifyFaceApi({
        studentId: student.id,
        session: {
          id: qrRes.sessionId || '',
          classroomId: qrRes.classroomId || '',
          sessionDate: qrRes.session?.sessionDate || '',
          startTime: qrRes.session?.startTime || '',
          endTime: qrRes.session?.endTime || '',
          status: qrRes.session?.status || 'OPEN',
        },
        livenessToken: livenessRes.livenessToken,
        liveEmbedding,
        storedTemplate: {
          encryptedEmbedding: stored.encryptedEmbedding,
          iv: stored.iv,
          authTag: stored.authTag,
          modelVersion: stored.modelVersion,
        },
      });

      if (!faceRes.verified || !faceRes.verificationReceipt) {
        fail(
          faceRes.failedStage || 'FACE_MISMATCH',
          faceRes.error || 'Face verification did not match your enrolled biometric profile.',
        );
        return;
      }

      if (!locationTokenRef.current) {
        fail('LOCATION_TOKEN_MISSING', 'Location proof expired. Please scan the QR again.');
        return;
      }

      const markRes = await markAttendanceApi(locationTokenRef.current, faceRes.verificationReceipt);
      if (!markRes.marked) {
        if (markRes.alreadyMarked) {
          setSuccessMsg(markRes.error || 'You have already marked attendance for this lecture.');
          setStage('success');
          busyRef.current = false;
          onAttendanceMarked();
          return;
        }
        fail(
          markRes.failedStage || 'ATTENDANCE_MARK_FAILED',
          markRes.error || 'Could not record attendance. Please try again.',
        );
        return;
      }

      busyRef.current = false;
      setSuccessMsg(
        `Attendance marked PRESENT${markRes.date && markRes.time ? ` on ${markRes.date} at ${markRes.time}` : ''}.`,
      );
      setStage('success');
      onAttendanceMarked();
    } catch (err) {
      fail('ATTENDANCE_MARK_FAILED', formatHumanError(err, 'Could not record attendance. Please try again.'));
    }
  };

  const stepIndexDisplay =
    stage === 'qr' || stage === 'qr_checking' ? 0 : stage === 'gps' ? 1 : stage === 'face' ? 2 : 3;

  return (
    <div
      className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="mark-attendance-title"
    >
      <div className="w-full max-w-lg rounded-2xl bg-[#111C33] border border-slate-700 p-5 sm:p-6 space-y-5 shadow-2xl max-h-[92vh] overflow-y-auto">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 id="mark-attendance-title" className="text-lg font-bold text-white">
              Mark Attendance
            </h2>
            {qrData?.sessionId && (
              <p className="text-[11px] font-mono text-slate-400 mt-0.5 truncate max-w-[300px]">
                {qrData.classroomName || qrData.sessionId}
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={() => {
              stopCamera();
              onClose();
            }}
            aria-label="Close attendance modal"
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* 4-stage indicator */}
        <div className="grid grid-cols-4 gap-1.5 text-[11px]">
          {['1. QR', '2. GPS', '3. Face', '4. Mark'].map((label, i) => (
            <div
              key={label}
              className={`py-1.5 rounded-lg border text-center font-medium ${
                stage === 'success' || i < stepIndexDisplay
                  ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                  : i === stepIndexDisplay && stage !== 'error'
                    ? 'bg-blue-500/15 border-blue-500/40 text-blue-200'
                    : 'bg-[#0B1325] border-slate-800 text-slate-500'
              }`}
            >
              {label}
            </div>
          ))}
        </div>

        {stage === 'qr' && (
          <QrScannerPanel onScan={(raw) => void runQrAndGps(raw)} />
        )}

        {stage === 'qr_checking' && (
          <div className="py-12 flex flex-col items-center gap-3 text-sm text-slate-200">
            <QrCode className="w-8 h-8 text-blue-400" />
            <Loader2 className="w-5 h-5 animate-spin text-blue-400" />
            <span>Validating classroom QR code...</span>
          </div>
        )}

        {stage === 'gps' && (
          <div className="py-12 flex flex-col items-center gap-3 text-sm text-slate-200 text-center">
            <MapPin className="w-8 h-8 text-blue-400" />
            <Loader2 className="w-5 h-5 animate-spin text-blue-400" />
            <span>Checking fresh GPS location inside classroom range...</span>
          </div>
        )}

        {stage === 'face' && (
          <div className="space-y-3">
            {sequence.length > 0 && (
              <div className="flex items-center justify-between text-xs text-slate-300">
                <span className="inline-flex items-center gap-1.5 font-medium text-blue-300">
                  <ScanFace className="w-4 h-4" />
                  Step {Math.min(stepIdx + 1, sequence.length)} of {sequence.length}
                </span>
                <span className="font-mono text-[11px] text-slate-400">
                  {stepIdx}/{sequence.length} passed
                </span>
              </div>
            )}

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
            </div>

            <div className="p-3 rounded-xl bg-[#0B1325] border border-slate-800 text-center">
              <p className="text-sm font-semibold text-white">{facePrompt}</p>
            </div>
          </div>
        )}

        {stage === 'marking' && (
          <div className="py-12 flex flex-col items-center gap-3 text-sm text-slate-200">
            <Loader2 className="w-7 h-7 animate-spin text-blue-400" />
            <span>Verifying face match and recording attendance...</span>
          </div>
        )}

        {stage === 'success' && (
          <div className="py-6 text-center space-y-4">
            <CheckCircle2 className="w-12 h-12 text-emerald-400 mx-auto" />
            <div className="space-y-1">
              <h3 className="text-xl font-bold text-white">Attendance Verified</h3>
              <p className="text-sm text-emerald-200">{successMsg}</p>
              {typeof gpsMeta.distance === 'number' && (
                <p className="text-[11px] font-mono text-slate-400">
                  Distance: {gpsMeta.distance.toFixed(1)}m · Allowed: {gpsMeta.allowed ?? 50}m · Accuracy: ±{Math.round(gpsMeta.accuracy ?? 0)}m
                </p>
              )}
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
            <div className="p-5 rounded-xl bg-rose-500/10 border border-rose-500/35 text-center space-y-2">
              <ShieldAlert className="w-10 h-10 text-rose-400 mx-auto" />
              <h3 className="text-base font-bold text-white">Attendance Not Marked</h3>
              {errorStage && (
                <p className="text-[11px] font-mono text-rose-300">Stage: {errorStage}</p>
              )}
              <p className="text-xs text-rose-100 leading-relaxed">{errorMsg}</p>
              {typeof gpsMeta.distance === 'number' && (
                <p className="text-[11px] font-mono text-slate-300">
                  Measured distance: {gpsMeta.distance.toFixed(1)}m · Allowed: {gpsMeta.allowed ?? 50}m · Accuracy: ±{Math.round(gpsMeta.accuracy ?? 0)}m
                </p>
              )}
            </div>

            <div className="flex gap-2.5">
              <button
                type="button"
                onClick={onClose}
                className="flex-1 min-h-[44px] rounded-xl border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium"
              >
                Close
              </button>
              <button
                type="button"
                onClick={resetToScan}
                className="flex-1 min-h-[44px] rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold inline-flex items-center justify-center gap-1.5"
              >
                <QrCode className="w-3.5 h-3.5" />
                Scan Again
              </button>
            </div>
          </div>
        )}

        <div className="flex items-start gap-2 text-[11px] text-slate-400 leading-relaxed pt-1 border-t border-slate-800">
          <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
          <p>{LOCATION_SECURITY_NOTE}</p>
        </div>
      </div>
    </div>
  );
}
