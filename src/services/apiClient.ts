import firebaseConfig from '../../firebase-applet-config.json';
import { auth, authFetch } from '../lib/firebase';
import { getSecurityConfig } from './firestoreService';
import type {
  AttendanceRecord,
  AttendanceSession,
  LivenessChallengeStepResult,
  LivenessChallengeType,
  ServerTimeInfo,
  StudentRecord,
  VerificationLog,
} from '../types/attendance';

type BackendCallResult<T> =
  | { kind: 'backend'; ok: boolean; status: number; data: T & { error?: string; failedStage?: string } }
  | { kind: 'static_fallback' };

function isHtmlOrNotFoundText(text: string): boolean {
  const trimmed = text.trimStart().toLowerCase();
  return (
    trimmed.startsWith('<!doctype') ||
    trimmed.startsWith('<html') ||
    trimmed.startsWith('the page could not be found') ||
    trimmed.startsWith('not found') ||
    trimmed.startsWith('cannot post') ||
    trimmed.startsWith('cannot get')
  );
}

async function callBackendJson<T extends Record<string, unknown>>(
  url: string,
  init: RequestInit = {},
  authenticated = true,
): Promise<BackendCallResult<T>> {
  try {
    const res = authenticated ? await authFetch(url, init) : await fetch(url, init);
    const contentType = (res.headers.get('content-type') || '').toLowerCase();
    const rawText = await res.text();

    if (contentType.includes('application/json')) {
      try {
        const parsed = JSON.parse(rawText) as T & { error?: string; failedStage?: string };
        return { kind: 'backend', ok: res.ok, status: res.status, data: parsed };
      } catch {
        // fall through to non-JSON handling
      }
    }

    if (res.status === 404 || res.status === 405 || isHtmlOrNotFoundText(rawText)) {
      return { kind: 'static_fallback' };
    }

    const trimmedError = rawText.trim();
    if (trimmedError.includes('FUNCTION_INVOCATION_FAILED')) {
      return {
        kind: 'backend',
        ok: false,
        status: res.status,
        data: {
          error:
            'The deployed API function failed to start. Please redeploy with the updated api/index.ts and vercel.json.',
        } as T & { error?: string },
      };
    }

    return {
      kind: 'backend',
      ok: false,
      status: res.status,
      data: {
        error: trimmedError.slice(0, 180) || `Server request failed (HTTP ${res.status}).`,
      } as T & { error?: string },
    };
  } catch (err) {
    if (err instanceof Error && err.message === 'User must be signed in.') {
      throw err;
    }
    const detail = err instanceof Error && err.message ? err.message : 'Network error.';
    return {
      kind: 'backend',
      ok: false,
      status: 0,
      data: {
        error: `Unable to reach the verification API (${detail}). Check your internet connection and retry.`,
      } as T & { error?: string },
    };
  }
}

// --- Web Crypto helpers (byte-for-byte compatible with Node server.ts for password/biometric utilities) ---

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const clean = hex.trim();
  const buf = new ArrayBuffer(clean.length / 2);
  const out = new Uint8Array(buf);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const buf = new ArrayBuffer(binary.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function toBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(str: string): Uint8Array<ArrayBuffer> {
  const padLen = (4 - (str.length % 4)) % 4;
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
  return base64ToBytes(padded);
}

function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function deriveProjectKeyBytes(purpose: 'vericampus-biometric' | 'vericampus-token'): Promise<ArrayBuffer> {
  const material = `${purpose}:${firebaseConfig.projectId}:${firebaseConfig.firestoreDatabaseId}:${firebaseConfig.appId || ''}`;
  const encoded = new TextEncoder().encode(material);
  return crypto.subtle.digest('SHA-256', encoded);
}

async function signStaticToken(payload: Record<string, unknown>): Promise<string> {
  const body = toBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  const keyBytes = await deriveProjectKeyBytes('vericampus-token');
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(body)),
  );
  return `${body}.${toBase64Url(sig)}`;
}

async function verifyStaticToken<T extends Record<string, unknown>>(token: string): Promise<T | null> {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  const keyBytes = await deriveProjectKeyBytes('vericampus-token');
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const expectedSig = new Uint8Array(
    await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(body)),
  );
  const actualSig = fromBase64Url(sig);
  if (!timingSafeEqualBytes(actualSig, expectedSig)) return null;
  try {
    const decoded = JSON.parse(new TextDecoder().decode(fromBase64Url(body))) as T;
    if (typeof decoded.expiresAt === 'number' && Date.now() > decoded.expiresAt) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

async function hashPasswordPbkdf2(password: string): Promise<string> {
  const saltBuf = new ArrayBuffer(16);
  const salt = new Uint8Array(saltBuf);
  crypto.getRandomValues(salt);
  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const derivedBits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100_000, hash: 'SHA-256' },
    baseKey,
    512,
  );
  return `pbkdf2$${bytesToHex(salt)}$${bytesToHex(new Uint8Array(derivedBits))}`;
}

async function verifyPasswordPbkdf2(password: string, passwordHash: string): Promise<{ valid: boolean; error?: string }> {
  const parts = passwordHash.split('$');
  if (parts.length !== 3) {
    return { valid: false, error: 'Unsupported password hash format.' };
  }
  const [scheme, saltHex, storedHex] = parts;
  if (scheme !== 'pbkdf2') {
    return {
      valid: false,
      error:
        'This account password requires the backend API server (scrypt). Redeploy Vercel with the updated api/ folder or ask Admin to reset the password.',
    };
  }
  const salt = hexToBytes(saltHex);
  const stored = hexToBytes(storedHex);
  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const derivedBits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100_000, hash: 'SHA-256' },
    baseKey,
    512,
  );
  const match = timingSafeEqualBytes(new Uint8Array(derivedBits), stored);
  return match ? { valid: true } : { valid: false, error: 'Incorrect password.' };
}

function getLocalKolkataTimeInfo(): ServerTimeInfo {
  const now = new Date();
  const dateParts = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Kolkata',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).formatToParts(now);

  const timeParts = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Kolkata',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).formatToParts(now);

  const weekdayStr = new Intl.DateTimeFormat('en-US', {
    timeZone: 'Asia/Kolkata',
    weekday: 'short',
  }).format(now);

  const weekdayMap: Record<string, number> = {
    Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6,
  };
  const getPart = (parts: Intl.DateTimeFormatPart[], type: string) =>
    parts.find((p) => p.type === type)?.value || '00';

  const date = `${getPart(dateParts, 'year')}-${getPart(dateParts, 'month')}-${getPart(dateParts, 'day')}`;
  const hh = getPart(timeParts, 'hour');
  const mm = getPart(timeParts, 'minute');
  const ss = getPart(timeParts, 'second');

  return {
    timezone: 'Asia/Kolkata',
    date,
    time: `${hh}:${mm}`,
    timeWithSeconds: `${hh}:${mm}:${ss}`,
    dayOfWeek: weekdayMap[weekdayStr] ?? now.getDay(),
    iso: now.toISOString(),
    epochMs: now.getTime(),
  };
}

function cosineSimilarity(a: number[], b: number[]): number {
  if (a.length !== b.length || a.length === 0) return 0;
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    normA += a[i] * a[i];
    normB += b[i] * b[i];
  }
  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  return denom === 0 ? 0 : dot / denom;
}

const staticConsumedNonces = new Set<string>();

async function loadStaticThresholds() {
  const defaults = {
    faceSimilarityThreshold: 0.78,
    minTemporalVariance: 0.005,
    minDepthParallax: 0.03,
    minQualityScore: 0.25,
    qrValiditySeconds: 30 as 10 | 30,
    maxGpsAccuracyMeters: 50,
  };
  try {
    const cfg = await getSecurityConfig();
    if (cfg) {
      return {
        faceSimilarityThreshold: cfg.faceSimilarityThreshold ?? defaults.faceSimilarityThreshold,
        minTemporalVariance: cfg.minTemporalVariance ?? defaults.minTemporalVariance,
        minDepthParallax: cfg.minDepthParallax ?? defaults.minDepthParallax,
        minQualityScore: cfg.minQualityScore ?? defaults.minQualityScore,
        qrValiditySeconds: (cfg.qrValiditySeconds === 10 || cfg.qrValiditySeconds === 30 ? cfg.qrValiditySeconds : 30) as 10 | 30,
        maxGpsAccuracyMeters: cfg.maxGpsAccuracyMeters ?? defaults.maxGpsAccuracyMeters,
      };
    }
  } catch {
    // use defaults
  }
  return defaults;
}

// =========================================================================
// TIME, PASSWORD & SECURITY CONFIG APIs
// =========================================================================

export async function fetchServerTimeApi(): Promise<ServerTimeInfo> {
  const result = await callBackendJson<ServerTimeInfo & Record<string, unknown>>(
    '/api/time/server',
    {},
    false,
  );
  if (result.kind === 'backend' && result.ok && result.data.date && result.data.time) {
    return result.data as ServerTimeInfo;
  }
  return getLocalKolkataTimeInfo();
}

export async function hashPasswordApi(password: string): Promise<string> {
  if (password.length < 6 || password.length > 128) {
    throw new Error('Password must be between 6 and 128 characters.');
  }
  const result = await callBackendJson<{ passwordHash?: string }>('/api/auth/hash-password', {
    method: 'POST',
    body: JSON.stringify({ password }),
  });
  if (result.kind === 'backend') {
    if (!result.ok || !result.data.passwordHash) {
      throw new Error(result.data.error || 'Could not secure password.');
    }
    return result.data.passwordHash;
  }
  return hashPasswordPbkdf2(password);
}

export async function verifyPasswordApi(password: string, passwordHash: string): Promise<boolean> {
  const result = await callBackendJson<{ valid?: boolean }>('/api/auth/verify-password', {
    method: 'POST',
    body: JSON.stringify({ password, passwordHash }),
  });
  if (result.kind === 'backend') {
    if (!result.ok || !result.data.valid) {
      throw new Error(result.data.error || 'Incorrect password.');
    }
    return true;
  }
  const local = await verifyPasswordPbkdf2(password, passwordHash);
  if (!local.valid) {
    throw new Error(local.error || 'Incorrect password.');
  }
  return true;
}

export async function getSecurityConfigApi(): Promise<{
  faceSimilarityThreshold: number;
  padThresholds: {
    minTemporalVariance: number;
    minDepthParallax: number;
    minQualityScore: number;
  };
  qrValiditySeconds: 10 | 30;
  maxGpsAccuracyMeters: number;
}> {
  const result = await callBackendJson<{
    faceSimilarityThreshold?: number;
    padThresholds?: {
      minTemporalVariance: number;
      minDepthParallax: number;
      minQualityScore?: number;
    };
    qrValiditySeconds?: 10 | 30;
    maxGpsAccuracyMeters?: number;
  }>('/api/config/security');

  if (result.kind === 'backend' && result.ok && typeof result.data.faceSimilarityThreshold === 'number' && result.data.padThresholds) {
    return {
      faceSimilarityThreshold: result.data.faceSimilarityThreshold,
      padThresholds: {
        minTemporalVariance: result.data.padThresholds.minTemporalVariance,
        minDepthParallax: result.data.padThresholds.minDepthParallax,
        minQualityScore: result.data.padThresholds.minQualityScore ?? 0.25,
      },
      qrValiditySeconds: result.data.qrValiditySeconds === 10 ? 10 : 30,
      maxGpsAccuracyMeters: result.data.maxGpsAccuracyMeters ?? 50,
    };
  }
  const fallback = await loadStaticThresholds();
  return {
    faceSimilarityThreshold: fallback.faceSimilarityThreshold,
    padThresholds: {
      minTemporalVariance: fallback.minTemporalVariance,
      minDepthParallax: fallback.minDepthParallax,
      minQualityScore: fallback.minQualityScore,
    },
    qrValiditySeconds: fallback.qrValiditySeconds,
    maxGpsAccuracyMeters: fallback.maxGpsAccuracyMeters,
  };
}

export async function syncSecurityConfigApi(payload: {
  faceSimilarityThreshold: number;
  padThresholds: {
    minTemporalVariance: number;
    minDepthParallax: number;
    minQualityScore: number;
  };
  qrValiditySeconds?: 10 | 30;
  maxGpsAccuracyMeters?: number;
}): Promise<void> {
  const result = await callBackendJson<Record<string, unknown>>('/api/config/security', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  if (result.kind === 'backend' && !result.ok) {
    throw new Error(result.data.error || 'Failed to synchronize thresholds to server.');
  }
}

// =========================================================================
// MODULE 2: FACULTY DYNAMIC QR APIs (STRICT BACKEND — ZERO FAKE FALLBACKS)
// =========================================================================

export interface GeneratedQrPayload {
  qrSessionId: string;
  token: string;
  shareUrl: string;
  attendanceSessionId: string;
  validitySeconds: 10 | 30;
  createdAtMs: number;
  expiresAtMs: number;
  serverNowMs: number;
  regenerated: boolean;
  isActive: boolean;
}

const BACKEND_REQUIRED_MSG =
  'Secure backend verification server is unreachable. Please ensure the API server is running and try again.';

export async function generateQrApi(
  sessionId: string,
  validitySeconds?: 10 | 30,
): Promise<GeneratedQrPayload> {
  const sendRequest = () =>
    callBackendJson<GeneratedQrPayload & Record<string, unknown>>(
      '/api/attendance/qr/generate',
      {
        method: 'POST',
        body: JSON.stringify({ sessionId, validitySeconds }),
      },
    );

  let result = await sendRequest();
  // Brief retry in case a newly created session has not propagated to Firestore REST yet
  if (
    result.kind === 'backend' &&
    !result.ok &&
    result.status === 404 &&
    (result.data.error || '').toLowerCase().includes('session not found')
  ) {
    await new Promise((resolve) => setTimeout(resolve, 250));
    result = await sendRequest();
  }

  if (result.kind === 'static_fallback') {
    throw new Error(BACKEND_REQUIRED_MSG);
  }
  if (!result.ok || !result.data.token) {
    throw new Error(result.data.error || 'Failed to generate attendance QR code.');
  }
  return result.data as GeneratedQrPayload;
}

export async function regenerateQrApi(
  sessionId: string,
  validitySeconds?: 10 | 30,
): Promise<GeneratedQrPayload> {
  const result = await callBackendJson<GeneratedQrPayload & Record<string, unknown>>(
    '/api/attendance/qr/regenerate',
    {
      method: 'POST',
      body: JSON.stringify({ sessionId, validitySeconds }),
    },
  );
  if (result.kind === 'static_fallback') {
    throw new Error(BACKEND_REQUIRED_MSG);
  }
  if (!result.ok || !result.data.token) {
    throw new Error(result.data.error || 'Failed to regenerate attendance QR code.');
  }
  return result.data as GeneratedQrPayload;
}

export async function revokeQrApi(sessionId: string, qrSessionId?: string): Promise<void> {
  const result = await callBackendJson<Record<string, unknown>>('/api/attendance/qr/revoke', {
    method: 'POST',
    body: JSON.stringify({ sessionId, qrSessionId }),
  });
  if (result.kind === 'static_fallback') {
    throw new Error(BACKEND_REQUIRED_MSG);
  }
  if (!result.ok) {
    throw new Error(result.data.error || 'Failed to revoke attendance QR code.');
  }
}

export async function getQrStatusApi(sessionId: string): Promise<{
  active: boolean;
  status: 'ACTIVE' | 'EXPIRED' | 'REVOKED' | 'NONE' | 'MISSING';
  qrSessionId?: string;
  createdAtMs?: number;
  expiresAtMs?: number;
  validitySeconds?: number;
  remainingMs?: number;
  serverNowMs: number;
}> {
  const result = await callBackendJson<{
    active: boolean;
    status: 'ACTIVE' | 'EXPIRED' | 'REVOKED' | 'NONE' | 'MISSING';
    qrSessionId?: string;
    createdAtMs?: number;
    expiresAtMs?: number;
    validitySeconds?: number;
    remainingMs?: number;
    serverNowMs: number;
  }>(`/api/attendance/qr/status?sessionId=${encodeURIComponent(sessionId)}`);
  if (result.kind === 'static_fallback') {
    throw new Error(BACKEND_REQUIRED_MSG);
  }
  if (!result.ok) {
    throw new Error(result.data.error || 'Could not fetch QR status.');
  }
  return result.data;
}

export async function getFacultyLiveAttendanceApi(sessionId: string): Promise<{
  sessionId: string;
  serverNowMs: number;
  counts: {
    totalEnrolled: number;
    marked?: number;
    present: number;
    excused: number;
    absent?: number;
    notMarked: number;
    verificationFailures?: number;
    completionPercentage: number;
  };
  students: StudentRecord[];
  records: AttendanceRecord[];
  verificationLogs: VerificationLog[];
}> {
  const result = await callBackendJson<{
    sessionId: string;
    serverNowMs: number;
    counts: {
      totalEnrolled: number;
      marked?: number;
      present: number;
      excused: number;
      absent?: number;
      notMarked: number;
      verificationFailures?: number;
      completionPercentage: number;
    };
    students: StudentRecord[];
    records: AttendanceRecord[];
    verificationLogs: VerificationLog[];
  }>(`/api/faculty/attendance/live?sessionId=${encodeURIComponent(sessionId)}`);
  if (result.kind === 'static_fallback') {
    throw new Error(BACKEND_REQUIRED_MSG);
  }
  if (!result.ok) {
    throw new Error(result.data.error || 'Could not fetch live attendance data.');
  }
  return result.data;
}

// =========================================================================
// MODULE 3, 4 & 5: STUDENT QR VALIDATION, GPS GEOFENCE & ATTENDANCE MARKING
// =========================================================================

export interface ValidateQrResponse {
  valid: boolean;
  alreadyMarked?: boolean;
  qrSessionId?: string;
  sessionId?: string;
  classId?: string;
  subjectId?: string;
  classroomId?: string;
  classroomName?: string;
  buildingName?: string;
  allowedRadiusMeters?: number;
  maxGpsAccuracyMeters?: number;
  expiresAtMs?: number;
  serverNowMs?: number;
  qrProofToken?: string;
  session?: AttendanceSession;
  failedStage?: string;
  error?: string;
}

export async function validateQrApi(qrToken: string): Promise<ValidateQrResponse> {
  const result = await callBackendJson<ValidateQrResponse & Record<string, unknown>>(
    '/api/attendance/qr/validate',
    {
      method: 'POST',
      body: JSON.stringify({ qrToken }),
    },
  );
  if (result.kind === 'static_fallback') {
    return {
      valid: false,
      failedStage: 'BACKEND_UNAVAILABLE',
      error: BACKEND_REQUIRED_MSG,
    };
  }
  return {
    ...result.data,
    valid: Boolean(result.ok && result.data.valid && result.data.qrProofToken),
  };
}

export interface VerifyLocationResponse {
  verified: boolean;
  message?: string;
  distanceMeters?: number;
  allowedRadiusMeters?: number;
  accuracyMeters?: number;
  maxAccuracyMeters?: number;
  verifiedAtMs?: number;
  locationToken?: string;
  failedStage?: string;
  error?: string;
}

export async function verifyLocationApi(payload: {
  qrProofToken: string;
  latitude: number;
  longitude: number;
  accuracy: number;
  timestamp: number;
}): Promise<VerifyLocationResponse> {
  const result = await callBackendJson<VerifyLocationResponse & Record<string, unknown>>(
    '/api/attendance/verify-location',
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
  );
  if (result.kind === 'static_fallback') {
    return {
      verified: false,
      failedStage: 'BACKEND_UNAVAILABLE',
      error: BACKEND_REQUIRED_MSG,
    };
  }
  return {
    ...result.data,
    verified: Boolean(result.ok && result.data.verified && result.data.locationToken),
  };
}

export interface MarkAttendanceResponse {
  marked: boolean;
  alreadyMarked?: boolean;
  message?: string;
  recordId?: string;
  sessionId?: string;
  subjectId?: string;
  classId?: string;
  distanceMeters?: number;
  accuracyMeters?: number;
  verificationStatus?: string;
  markedAtIso?: string;
  date?: string;
  time?: string;
  failedStage?: string;
  error?: string;
}

export async function markAttendanceApi(
  locationToken: string,
  faceReceipt: string,
): Promise<MarkAttendanceResponse> {
  const result = await callBackendJson<MarkAttendanceResponse & Record<string, unknown>>(
    '/api/attendance/mark',
    {
      method: 'POST',
      body: JSON.stringify({ locationToken, faceReceipt }),
    },
  );
  if (result.kind === 'static_fallback') {
    return {
      marked: false,
      failedStage: 'BACKEND_UNAVAILABLE',
      error: BACKEND_REQUIRED_MSG,
    };
  }
  return {
    ...result.data,
    marked: Boolean(result.ok && result.data.marked),
  };
}

export async function getStudentHistoryApi(): Promise<{
  studentId: string;
  records: AttendanceRecord[];
  sessions: AttendanceSession[];
}> {
  const result = await callBackendJson<{
    studentId: string;
    records: AttendanceRecord[];
    sessions: AttendanceSession[];
  }>('/api/student/attendance/history');
  if (result.kind === 'static_fallback' || !result.ok) {
    throw new Error(
      result.kind === 'static_fallback'
        ? BACKEND_REQUIRED_MSG
        : result.data.error || 'Could not load attendance history.',
    );
  }
  return result.data;
}

export async function getStudentPercentageApi(): Promise<{
  totalConducted: number;
  classesAttended: number;
  classesMissed: number;
  overallPercentage: number;
  subjectWise: Array<{
    subjectId: string;
    total: number;
    present: number;
    missed: number;
    percentage: number;
  }>;
}> {
  const result = await callBackendJson<{
    totalConducted: number;
    classesAttended: number;
    classesMissed: number;
    overallPercentage: number;
    subjectWise: Array<{
      subjectId: string;
      total: number;
      present: number;
      missed: number;
      percentage: number;
    }>;
  }>('/api/student/attendance/percentage');
  if (result.kind === 'static_fallback' || !result.ok) {
    throw new Error(
      result.kind === 'static_fallback'
        ? BACKEND_REQUIRED_MSG
        : result.data.error || 'Could not load attendance percentage.',
    );
  }
  return result.data;
}

// =========================================================================
// MODULE 8 & 10: ADMIN CLASSROOM GEOFENCE / REPORTS / LOGS APIs
// =========================================================================

export async function createAdminClassroomApi(payload: {
  roomName: string;
  buildingName?: string;
  floor?: string;
  departmentId?: string;
  classId?: string;
  latitude: number;
  longitude: number;
  allowedRadiusMeters: number;
  maxGpsAccuracyMeters?: number;
}) {
  const result = await callBackendJson<Record<string, unknown>>('/api/admin/classrooms', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  if (result.kind === 'static_fallback') {
    throw new Error(BACKEND_REQUIRED_MSG);
  }
  if (!result.ok) {
    throw new Error(result.data.error || 'Failed to create classroom geofence.');
  }
  return result.data;
}

export async function updateClassroomGeofenceApi(
  classroomId: string,
  payload: {
    latitude: number;
    longitude: number;
    allowedRadiusMeters: number;
    maxGpsAccuracyMeters?: number;
  },
) {
  const result = await callBackendJson<Record<string, unknown>>(
    `/api/admin/classrooms/${encodeURIComponent(classroomId)}/geofence`,
    {
      method: 'PUT',
      body: JSON.stringify(payload),
    },
  );
  if (result.kind === 'static_fallback') {
    throw new Error(BACKEND_REQUIRED_MSG);
  }
  if (!result.ok) {
    throw new Error(result.data.error || 'Failed to update classroom geofence.');
  }
  return result.data;
}

export async function getAdminReportsApi(): Promise<{
  records: AttendanceRecord[];
  sessions: AttendanceSession[];
}> {
  const result = await callBackendJson<{
    records: AttendanceRecord[];
    sessions: AttendanceSession[];
  }>('/api/admin/attendance/reports');
  if (result.kind === 'static_fallback' || !result.ok) {
    throw new Error(
      result.kind === 'static_fallback'
        ? BACKEND_REQUIRED_MSG
        : result.data.error || 'Could not load admin reports.',
    );
  }
  return result.data;
}

export async function getAdminVerificationLogsApi(): Promise<{ logs: VerificationLog[] }> {
  const result = await callBackendJson<{ logs: VerificationLog[] }>('/api/admin/verification-logs');
  if (result.kind === 'static_fallback' || !result.ok) {
    throw new Error(
      result.kind === 'static_fallback'
        ? BACKEND_REQUIRED_MSG
        : result.data.error || 'Could not load verification logs.',
    );
  }
  return result.data;
}

// =========================================================================
// PRESERVED BIOMETRIC ENCRYPTION, LIVENESS & 1:1 FACE MATCH APIs
// =========================================================================

export async function encryptFaceTemplateApi(payload: {
  embedding: number[];
  consentAccepted: boolean;
  sampleCount: number;
}): Promise<{
  encryptedEmbedding: string;
  iv: string;
  authTag: string;
  modelVersion: string;
}> {
  const result = await callBackendJson<{
    encryptedEmbedding?: string;
    iv?: string;
    authTag?: string;
    modelVersion?: string;
  }>('/api/face/encrypt-template', {
    method: 'POST',
    body: JSON.stringify(payload),
  });

  if (result.kind === 'backend') {
    if (!result.ok || !result.data.encryptedEmbedding || !result.data.iv || !result.data.authTag) {
      throw new Error(result.data.error || 'Failed to encrypt biometric template.');
    }
    return {
      encryptedEmbedding: result.data.encryptedEmbedding,
      iv: result.data.iv,
      authTag: result.data.authTag,
      modelVersion: result.data.modelVersion || 'mediapipe-arcface-hybrid-v1.0',
    };
  }

  if (payload.consentAccepted !== true) {
    throw new Error('Explicit biometric consent is required before enrollment.');
  }
  if (!Array.isArray(payload.embedding) || payload.embedding.length < 64 || payload.embedding.length > 1024) {
    throw new Error('Valid normalized facial embedding vector is required.');
  }
  if (payload.sampleCount < 3) {
    throw new Error('At least 3 clear face angle samples are required.');
  }

  const keyBytes = await deriveProjectKeyBytes('vericampus-biometric');
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
  const ivBuf = new ArrayBuffer(12);
  const iv = new Uint8Array(ivBuf);
  crypto.getRandomValues(iv);
  const plaintext = new TextEncoder().encode(JSON.stringify(payload.embedding));
  const combined = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, plaintext),
  );
  const ciphertext = combined.slice(0, combined.length - 16);
  const authTag = combined.slice(combined.length - 16);

  return {
    encryptedEmbedding: bytesToBase64(ciphertext),
    iv: bytesToBase64(iv),
    authTag: bytesToBase64(authTag),
    modelVersion: 'mediapipe-arcface-hybrid-v1.0',
  };
}

export async function startLivenessApi(payload: {
  studentId: string;
  sessionId: string;
  classroomId: string;
}): Promise<{
  challengeId: string;
  challengeToken?: string;
  sequence: LivenessChallengeType[];
  expiresAt: number;
}> {
  const result = await callBackendJson<{
    challengeId?: string;
    challengeToken?: string;
    sequence?: LivenessChallengeType[];
    expiresAt?: number;
  }>('/api/liveness/start', {
    method: 'POST',
    body: JSON.stringify(payload),
  });

  if (result.kind === 'backend') {
    if (!result.ok || !result.data.challengeId || !result.data.sequence) {
      throw new Error(result.data.error || 'Could not initialize liveness challenge.');
    }
    return {
      challengeId: result.data.challengeId,
      challengeToken: result.data.challengeToken,
      sequence: result.data.sequence,
      expiresAt: result.data.expiresAt || Date.now() + 90_000,
    };
  }

  const uid = auth.currentUser?.uid;
  if (!uid) throw new Error('Authentication required. Please sign in.');
  const sequence: LivenessChallengeType[] = ['BLINK_EYES', 'TURN_LEFT', 'TURN_RIGHT', 'LOOK_STRAIGHT'];
  for (let i = sequence.length - 1; i > 0; i--) {
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    const j = arr[0] % (i + 1);
    [sequence[i], sequence[j]] = [sequence[j], sequence[i]];
  }
  const challengeId = `chl_${crypto.randomUUID()}`;
  const issuedAt = Date.now();
  const expiresAt = issuedAt + 90_000;
  const challengeToken = await signStaticToken({
    type: 'LIVENESS_CHALLENGE',
    challengeId,
    uid,
    studentId: payload.studentId,
    sessionId: payload.sessionId,
    classroomId: payload.classroomId,
    sequence,
    issuedAt,
    expiresAt,
  });
  return { challengeId, challengeToken, sequence, expiresAt };
}

export async function verifyLivenessApi(payload: {
  challengeId: string;
  challengeToken: string | null;
  studentId: string;
  sessionId: string;
  classroomId: string;
  stepResults: LivenessChallengeStepResult[];
  maxFacesDetected: number;
  averageQualityScore: number;
  temporalMotionScore: number;
  depthParallaxScore: number;
}): Promise<{
  verified: boolean;
  livenessToken?: string;
  error?: string;
  failedStage?: string;
}> {
  const result = await callBackendJson<{
    verified?: boolean;
    livenessToken?: string;
  }>('/api/liveness/verify', {
    method: 'POST',
    body: JSON.stringify(payload),
  });

  if (result.kind === 'backend') {
    return {
      verified: Boolean(result.ok && result.data.verified && result.data.livenessToken),
      livenessToken: result.data.livenessToken,
      error: result.data.error,
      failedStage: result.data.failedStage,
    };
  }

  const uid = auth.currentUser?.uid;
  if (!uid) return { verified: false, error: 'Authentication required.' };
  if (!payload.challengeToken) return { verified: false, error: 'Liveness challenge not found or expired.' };
  const challenge = await verifyStaticToken<{
    type: string;
    challengeId: string;
    uid: string;
    studentId: string;
    sessionId: string;
    classroomId: string;
    sequence: LivenessChallengeType[];
  }>(payload.challengeToken);
  if (!challenge || challenge.type !== 'LIVENESS_CHALLENGE' || challenge.challengeId !== payload.challengeId || challenge.uid !== uid) {
    return { verified: false, error: 'Liveness challenge invalid or expired.' };
  }
  if (staticConsumedNonces.has(payload.challengeId)) {
    return { verified: false, error: 'Liveness challenge already used.' };
  }
  staticConsumedNonces.add(payload.challengeId);
  const thresholds = await loadStaticThresholds();
  if (payload.maxFacesDetected !== 1 || payload.stepResults.length !== challenge.sequence.length) {
    return { verified: false, failedStage: 'LIVENESS_FAILED', error: 'Single face must complete all challenges.' };
  }
  if (
    payload.averageQualityScore < thresholds.minQualityScore ||
    payload.temporalMotionScore < thresholds.minTemporalVariance ||
    payload.depthParallaxScore < thresholds.minDepthParallax
  ) {
    return { verified: false, failedStage: 'PRESENTATION_ATTACK_SUSPECTED', error: 'Liveness anti-spoofing check failed.' };
  }
  const livenessToken = await signStaticToken({
    type: 'LIVENESS_VERIFIED',
    uid,
    studentId: payload.studentId,
    sessionId: payload.sessionId,
    classroomId: payload.classroomId,
    challengeId: payload.challengeId,
    nonce: crypto.randomUUID(),
    expiresAt: Date.now() + 120_000,
  });
  return { verified: true, livenessToken };
}

export async function verifyFaceApi(payload: {
  studentId: string;
  session: {
    id: string;
    classroomId: string;
    sessionDate: string;
    startTime: string;
    endTime: string;
    status: string;
  };
  livenessToken: string;
  liveEmbedding: number[];
  storedTemplate: {
    encryptedEmbedding: string;
    iv: string;
    authTag: string;
    modelVersion: string;
  };
}): Promise<{
  verified: boolean;
  similarityScore?: number;
  threshold?: number;
  modelVersion?: string;
  verifiedAt?: string;
  verificationReceipt?: string;
  error?: string;
  failedStage?: string;
}> {
  const result = await callBackendJson<{
    verified?: boolean;
    similarityScore?: number;
    threshold?: number;
    modelVersion?: string;
    verifiedAt?: string;
    verificationReceipt?: string;
  }>('/api/face/verify', {
    method: 'POST',
    body: JSON.stringify(payload),
  });

  if (result.kind === 'backend') {
    return {
      verified: Boolean(result.ok && result.data.verified && result.data.verificationReceipt),
      similarityScore: result.data.similarityScore,
      threshold: result.data.threshold,
      modelVersion: result.data.modelVersion,
      verifiedAt: result.data.verifiedAt,
      verificationReceipt: result.data.verificationReceipt,
      error: result.data.error,
      failedStage: result.data.failedStage,
    };
  }

  const uid = auth.currentUser?.uid;
  if (!uid) return { verified: false, error: 'Authentication required.' };
  const decodedLiveness = await verifyStaticToken<{
    type: string;
    uid: string;
    studentId: string;
    challengeId: string;
    nonce: string;
  }>(payload.livenessToken);
  if (!decodedLiveness || decodedLiveness.type !== 'LIVENESS_VERIFIED' || decodedLiveness.uid !== uid) {
    return { verified: false, failedStage: 'LIVENESS_TOKEN_INVALID', error: 'Liveness token invalid or expired.' };
  }
  if (staticConsumedNonces.has(decodedLiveness.nonce)) {
    return { verified: false, failedStage: 'TOKEN_REUSE_BLOCKED', error: 'Verification token already consumed.' };
  }
  staticConsumedNonces.add(decodedLiveness.nonce);
  let registeredEmbedding: number[];
  try {
    const keyBytes = await deriveProjectKeyBytes('vericampus-biometric');
    const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
    const iv = base64ToBytes(payload.storedTemplate.iv);
    const enc = base64ToBytes(payload.storedTemplate.encryptedEmbedding);
    const tag = base64ToBytes(payload.storedTemplate.authTag);
    const combinedBuf = new ArrayBuffer(enc.length + tag.length);
    const combined = new Uint8Array(combinedBuf);
    combined.set(enc, 0);
    combined.set(tag, enc.length);
    const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, combined);
    registeredEmbedding = JSON.parse(new TextDecoder().decode(decrypted)) as number[];
  } catch {
    return { verified: false, failedStage: 'TEMPLATE_DECRYPT_ERROR', error: 'Biometric template could not be decrypted.' };
  }
  const thresholds = await loadStaticThresholds();
  const similarityScore = Number(cosineSimilarity(payload.liveEmbedding, registeredEmbedding).toFixed(4));
  const verifiedAt = getLocalKolkataTimeInfo().iso;
  if (similarityScore < thresholds.faceSimilarityThreshold) {
    return {
      verified: false,
      similarityScore,
      threshold: thresholds.faceSimilarityThreshold,
      modelVersion: payload.storedTemplate.modelVersion,
      verifiedAt,
      failedStage: 'FACE_MISMATCH',
      error: `Face verification failed (similarity ${similarityScore.toFixed(2)} below threshold ${thresholds.faceSimilarityThreshold.toFixed(2)}).`,
    };
  }
  const verificationReceipt = await signStaticToken({
    type: 'ATTENDANCE_RECEIPT',
    uid,
    studentId: payload.studentId,
    sessionId: payload.session.id,
    classroomId: payload.session.classroomId,
    challengeId: decodedLiveness.challengeId,
    similarityScore,
    nonce: crypto.randomUUID(),
    expiresAt: Date.now() + 60_000,
  });
  return {
    verified: true,
    similarityScore,
    threshold: thresholds.faceSimilarityThreshold,
    modelVersion: payload.storedTemplate.modelVersion,
    verifiedAt,
    verificationReceipt,
  };
}
