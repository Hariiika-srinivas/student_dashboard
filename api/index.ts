import express, { type Request, type Response, type NextFunction } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const IS_PROD = process.env.NODE_ENV === 'production' || Boolean(process.env.VERCEL);

const PUBLIC_FIREBASE_FALLBACK = {
  projectId: 'ornate-arch-sfx4d',
  firestoreDatabaseId: 'ai-studio-ec656a7c-4c99-4bea-9084-23effe2088a3',
  appId: '1:287260923470:web:aab10280060b1fbbc5d51f',
};

function loadFirebaseConfig(): {
  projectId: string;
  firestoreDatabaseId: string;
  appId: string;
} {
  const candidates = [
    path.resolve(__dirname, '../firebase-applet-config.json'),
    path.resolve(process.cwd(), 'firebase-applet-config.json'),
  ];
  for (const configPath of candidates) {
    try {
      if (fs.existsSync(configPath)) {
        const parsed = JSON.parse(fs.readFileSync(configPath, 'utf8')) as {
          projectId?: string;
          firestoreDatabaseId?: string;
          appId?: string;
        };
        if (parsed.projectId && parsed.firestoreDatabaseId) {
          return {
            projectId: parsed.projectId,
            firestoreDatabaseId: parsed.firestoreDatabaseId,
            appId: parsed.appId || PUBLIC_FIREBASE_FALLBACK.appId,
          };
        }
      }
    } catch {
      // fall through to next candidate / public fallback
    }
  }
  return PUBLIC_FIREBASE_FALLBACK;
}

const firebaseConfig = loadFirebaseConfig();
const FIRESTORE_DOC_ROOT = `projects/${firebaseConfig.projectId}/databases/${firebaseConfig.firestoreDatabaseId}/documents`;
const FIRESTORE_REST_BASE = `https://firestore.googleapis.com/v1/${FIRESTORE_DOC_ROOT}`;

// Deterministic project-scoped fallback keys when env vars are unset so deploys & multi-instance Cloud Run
// keep existing AES-256-GCM biometric templates decryptable and HMAC tokens verifiable across instances.
const DETERMINISTIC_TOKEN_SECRET = crypto
  .createHash('sha256')
  .update(`vericampus-token:${firebaseConfig.projectId}:${firebaseConfig.firestoreDatabaseId}:${firebaseConfig.appId}`)
  .digest();
const DETERMINISTIC_BIOMETRIC_KEY = crypto
  .createHash('sha256')
  .update(`vericampus-biometric:${firebaseConfig.projectId}:${firebaseConfig.firestoreDatabaseId}:${firebaseConfig.appId}`)
  .digest();

function getTokenSecret(): Buffer {
  const configured = process.env.VERIFICATION_TOKEN_SECRET;
  if (configured && configured.trim().length >= 16) {
    return crypto.createHash('sha256').update(configured).digest();
  }
  return DETERMINISTIC_TOKEN_SECRET;
}

function getBiometricKey(): Buffer {
  const configured = process.env.BIOMETRIC_ENCRYPTION_KEY;
  if (configured && configured.trim().length >= 8) {
    return crypto.createHash('sha256').update(configured).digest();
  }
  return DETERMINISTIC_BIOMETRIC_KEY;
}

// =========================================================================
// LIGHTWEIGHT ZERO-DEPENDENCY FIREBASE ID TOKEN VERIFIER (NO firebase-admin)
// Verifies RS256 signatures against Google's official x509 public certs so
// Vercel serverless cold starts stay fast and never crash with ESM init errors.
// =========================================================================

const GOOGLE_CERTS_URL =
  'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';
const EXPECTED_ISSUER = `https://securetoken.google.com/${firebaseConfig.projectId}`;

export interface VerifiedFirebaseUser {
  uid: string;
  email?: string;
  email_verified: boolean;
  name?: string;
  iss: string;
  aud: string;
  sub: string;
  iat: number;
  exp: number;
  auth_time: number;
}

export interface AuthRequest extends Request {
  user?: VerifiedFirebaseUser;
  rawToken?: string;
}

let cachedCerts: { certs: Record<string, string>; expiresAtMs: number } | null = null;
let inflightCertFetch: Promise<Record<string, string>> | null = null;

async function fetchGooglePublicCerts(forceRefresh = false): Promise<Record<string, string>> {
  const now = Date.now();
  if (!forceRefresh && cachedCerts && now < cachedCerts.expiresAtMs) {
    return cachedCerts.certs;
  }
  if (inflightCertFetch) return inflightCertFetch;

  inflightCertFetch = (async () => {
    try {
      const res = await fetch(GOOGLE_CERTS_URL);
      if (!res.ok) {
        if (cachedCerts) return cachedCerts.certs;
        throw new Error(`Failed to fetch Firebase signing certificates (HTTP ${res.status}).`);
      }
      const certs = (await res.json()) as Record<string, string>;
      const cacheControl = res.headers.get('cache-control') || '';
      const maxAgeMatch = /max-age=(\d+)/i.exec(cacheControl);
      const ttlSeconds = maxAgeMatch ? Math.max(60, Math.min(86_400, Number(maxAgeMatch[1]))) : 3600;
      cachedCerts = { certs, expiresAtMs: Date.now() + ttlSeconds * 1000 };
      return certs;
    } finally {
      inflightCertFetch = null;
    }
  })();

  return inflightCertFetch;
}

function decodeBase64UrlJson<T>(segment: string): T {
  const text = Buffer.from(segment, 'base64url').toString('utf8');
  return JSON.parse(text) as T;
}

export async function verifyFirebaseIdToken(token: string): Promise<VerifiedFirebaseUser> {
  if (!token || typeof token !== 'string') {
    throw new Error('Missing Firebase ID token.');
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed Firebase ID token.');
  }
  const [headerB64, payloadB64, sigB64] = parts;
  if (!headerB64 || !payloadB64 || !sigB64) {
    throw new Error('Malformed Firebase ID token segments.');
  }

  let header: { alg?: string; kid?: string };
  let payload: Record<string, unknown>;
  try {
    header = decodeBase64UrlJson<{ alg?: string; kid?: string }>(headerB64);
    payload = decodeBase64UrlJson<Record<string, unknown>>(payloadB64);
  } catch {
    throw new Error('Unable to parse Firebase ID token.');
  }

  if (header.alg !== 'RS256' || typeof header.kid !== 'string' || !header.kid) {
    throw new Error('Unsupported Firebase ID token header.');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const skewSec = 300;
  const iss = typeof payload.iss === 'string' ? payload.iss : '';
  const aud = typeof payload.aud === 'string' ? payload.aud : '';
  const sub = typeof payload.sub === 'string' ? payload.sub : '';
  const exp = typeof payload.exp === 'number' ? payload.exp : 0;
  const iat = typeof payload.iat === 'number' ? payload.iat : 0;
  const authTime = typeof payload.auth_time === 'number' ? payload.auth_time : 0;

  if (iss !== EXPECTED_ISSUER) {
    throw new Error('Invalid Firebase ID token issuer.');
  }
  if (aud !== firebaseConfig.projectId) {
    throw new Error('Invalid Firebase ID token audience.');
  }
  if (!sub || sub.length > 128) {
    throw new Error('Invalid Firebase ID token subject.');
  }
  if (exp <= nowSec - 30) {
    throw new Error('Firebase ID token has expired.');
  }
  if (iat > nowSec + skewSec || authTime > nowSec + skewSec) {
    throw new Error('Firebase ID token timestamp is not valid yet.');
  }

  let certs = await fetchGooglePublicCerts(false);
  let certPem = certs[header.kid];
  if (!certPem) {
    // Handle Google key rotation by refreshing certs once
    certs = await fetchGooglePublicCerts(true);
    certPem = certs[header.kid];
  }
  if (!certPem) {
    throw new Error('Firebase ID token signing key not found.');
  }

  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(`${headerB64}.${payloadB64}`);
  verifier.end();
  const sigBuf = Buffer.from(sigB64, 'base64url');
  const signatureValid = verifier.verify(certPem, sigBuf);
  if (!signatureValid) {
    throw new Error('Firebase ID token signature verification failed.');
  }

  return {
    uid: sub,
    email: typeof payload.email === 'string' ? payload.email : undefined,
    email_verified: Boolean(payload.email_verified),
    name: typeof payload.name === 'string' ? payload.name : undefined,
    iss,
    aud,
    sub,
    iat,
    exp,
    auth_time: authTime,
  };
}

// =========================================================================
// RUNTIME SECURITY CONFIGURATION & FIRESTORE REST v1 HELPERS
// =========================================================================

const MAX_GPS_READING_AGE_MS = 30_000;
const EARTH_RADIUS_METERS = 6_371_000;

let configurableFaceThreshold = Math.min(
  0.95,
  Math.max(0.55, Number(process.env.FACE_SIMILARITY_THRESHOLD) || 0.78),
);
const configurablePadThresholds = {
  minTemporalVariance: 0.005,
  minDepthParallax: 0.03,
  minQualityScore: 0.25,
};
let configurableQrValiditySeconds: 10 | 30 = 30;
let configurableMaxGpsAccuracyMeters = 50;

type FsValue =
  | { stringValue: string }
  | { integerValue: string }
  | { doubleValue: number }
  | { booleanValue: boolean }
  | { timestampValue: string }
  | { nullValue: null };

interface FsDoc {
  name?: string;
  fields?: Record<string, FsValue & Record<string, unknown>>;
}

function toFsValue(val: unknown): FsValue {
  if (typeof val === 'boolean') return { booleanValue: val };
  if (typeof val === 'number') {
    if (Number.isInteger(val)) return { integerValue: String(val) };
    return { doubleValue: val };
  }
  if (typeof val === 'string') return { stringValue: val };
  return { nullValue: null };
}

function toFsFields(obj: Record<string, unknown>): Record<string, FsValue> {
  const out: Record<string, FsValue> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined) continue;
    out[k] = toFsValue(v);
  }
  return out;
}

function readFsString(doc: FsDoc | null, key: string): string {
  const f = doc?.fields?.[key];
  return typeof f?.stringValue === 'string' ? f.stringValue : '';
}

function readFsNumber(doc: FsDoc | null, key: string): number | null {
  const f = doc?.fields?.[key];
  if (!f) return null;
  if (typeof f.doubleValue === 'number' && Number.isFinite(f.doubleValue)) return f.doubleValue;
  if (typeof f.integerValue === 'string' && f.integerValue !== '') {
    const n = Number(f.integerValue);
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

function readFsBool(doc: FsDoc | null, key: string): boolean | null {
  const f = doc?.fields?.[key];
  return typeof f?.booleanValue === 'boolean' ? f.booleanValue : null;
}

function decodeFsDoc(doc: FsDoc): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const name = doc.name || '';
  const id = name.split('/').pop() || '';
  if (id) out.id = id;
  for (const [k, v] of Object.entries(doc.fields || {})) {
    if (typeof v.stringValue === 'string') out[k] = v.stringValue;
    else if (typeof v.booleanValue === 'boolean') out[k] = v.booleanValue;
    else if (typeof v.doubleValue === 'number') out[k] = v.doubleValue;
    else if (typeof v.integerValue === 'string') out[k] = Number(v.integerValue);
    else if (typeof v.timestampValue === 'string') out[k] = v.timestampValue;
    else if ('nullValue' in v) out[k] = null;
  }
  return out;
}

async function fsGetDoc(docPath: string, rawToken: string): Promise<FsDoc | null> {
  try {
    const res = await fetch(`${FIRESTORE_REST_BASE}/${docPath}`, {
      headers: { Authorization: `Bearer ${rawToken}` },
    });
    if (res.status === 404 || res.status === 403) return null;
    if (!res.ok) return null;
    return (await res.json()) as FsDoc;
  } catch {
    return null;
  }
}

async function fsListCollection(
  collectionPath: string,
  rawToken: string,
  pageSize = 200,
): Promise<FsDoc[]> {
  try {
    const res = await fetch(`${FIRESTORE_REST_BASE}/${collectionPath}?pageSize=${pageSize}`, {
      headers: { Authorization: `Bearer ${rawToken}` },
    });
    if (!res.ok) return [];
    const json = (await res.json()) as { documents?: FsDoc[] };
    return json.documents || [];
  } catch {
    return [];
  }
}

async function fsRunQuery(
  collectionId: string,
  fieldPath: string,
  value: string,
  rawToken: string,
  limit = 200,
): Promise<FsDoc[]> {
  try {
    const res = await fetch(`${FIRESTORE_REST_BASE}:runQuery`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${rawToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        structuredQuery: {
          from: [{ collectionId }],
          where: {
            fieldFilter: {
              field: { fieldPath },
              op: 'EQUAL',
              value: { stringValue: value },
            },
          },
          limit,
        },
      }),
    });
    if (!res.ok) return [];
    const rows = (await res.json()) as Array<{ document?: FsDoc }>;
    return rows.map((r) => r.document).filter((d): d is FsDoc => Boolean(d));
  } catch {
    return [];
  }
}

interface FsCommitWrite {
  update?: { name: string; fields: Record<string, FsValue> };
  updateMask?: { fieldPaths: string[] };
  updateTransforms?: Array<{ fieldPath: string; setToServerValue: 'REQUEST_TIME' }>;
  currentDocument?: { exists?: boolean };
}

async function fsCommit(
  writes: FsCommitWrite[],
  rawToken: string,
): Promise<{ ok: boolean; status: number; alreadyExists?: boolean; error?: string }> {
  try {
    const res = await fetch(`${FIRESTORE_REST_BASE}:commit`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${rawToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ writes }),
    });
    if (res.ok) return { ok: true, status: res.status };
    const text = await res.text();
    const alreadyExists =
      res.status === 409 ||
      text.includes('ALREADY_EXISTS') ||
      text.toLowerCase().includes('already exists');
    return {
      ok: false,
      status: res.status,
      alreadyExists,
      error: text.slice(0, 300),
    };
  } catch (err) {
    return {
      ok: false,
      status: 500,
      error: err instanceof Error ? err.message : 'Database commit failed.',
    };
  }
}

function makeDocName(docPath: string): string {
  return `${FIRESTORE_DOC_ROOT}/${docPath}`;
}

function safeId(id: string): boolean {
  return /^[a-zA-Z0-9_-]{1,128}$/.test(id);
}

function hashQrToken(token: string): string {
  return crypto.createHash('sha256').update(token.trim()).digest('hex');
}

function extractTokenFromInput(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  try {
    if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
      const u = new URL(trimmed);
      const q = u.searchParams.get('qr') || u.searchParams.get('token');
      if (q) return q.trim();
    }
  } catch {
    // not a URL
  }
  return trimmed;
}

/**
 * Computes exact great-circle distance in metres between two GPS coordinates
 * using the Haversine formula.
 */
export function haversineDistanceMeters(
  lat1: number,
  lon1: number,
  lat2: number,
  lon2: number,
): number {
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(toRad(lat1)) *
      Math.cos(toRad(lat2)) *
      Math.sin(dLon / 2) *
      Math.sin(dLon / 2);
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return EARTH_RADIUS_METERS * c;
}

async function verifyCallerIsAdmin(
  uid: string,
  email: string | undefined,
  rawToken: string,
): Promise<boolean> {
  if (email?.toLowerCase() === 'harikam500@gmail.com') return true;
  const doc = await fsGetDoc(`admins/${encodeURIComponent(uid)}`, rawToken);
  return readFsString(doc, 'status') === 'ACTIVE';
}

async function resolveCallerRoleIds(
  uid: string,
  email: string | undefined,
  rawToken: string,
): Promise<{ isAdmin: boolean; facultyId: string | null; studentId: string | null; studentClassId: string | null }> {
  const [isAdmin, facLookup, stuLookup] = await Promise.all([
    verifyCallerIsAdmin(uid, email, rawToken),
    fsGetDoc(`faculty_by_uid/${encodeURIComponent(uid)}`, rawToken),
    fsGetDoc(`students_by_uid/${encodeURIComponent(uid)}`, rawToken),
  ]);

  let facultyId = facLookup ? readFsString(facLookup, 'entityId') || null : null;
  let studentId = stuLookup ? readFsString(stuLookup, 'entityId') || null : null;
  let studentClassId = stuLookup ? readFsString(stuLookup, 'classId') || null : null;

  // Fallback: if students_by_uid/{uid} is missing, look up students where uid == caller.uid and self-heal
  if (!studentId) {
    const stuMatches = await fsRunQuery('students', 'uid', uid, rawToken, 1);
    const matched = stuMatches.find((d) => readFsString(d, 'uid') === uid);
    if (matched) {
      const idFromName = (matched.name || '').split('/').pop() || '';
      const clsId = readFsString(matched, 'classId');
      const deptId = readFsString(matched, 'departmentId');
      if (idFromName && safeId(idFromName)) {
        studentId = idFromName;
        studentClassId = clsId || null;
        if (clsId && deptId) {
          await fsCommit(
            [
              {
                update: {
                  name: makeDocName(`students_by_uid/${uid}`),
                  fields: toFsFields({
                    entityId: idFromName,
                    classId: clsId,
                    departmentId: deptId,
                    uid,
                  }),
                },
                updateTransforms: [{ fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' }],
              },
            ],
            rawToken,
          ).catch(() => {});
        }
      }
    }
  } else if (!studentClassId) {
    const stuDoc = await fsGetDoc(`students/${encodeURIComponent(studentId)}`, rawToken);
    if (stuDoc) {
      studentClassId = readFsString(stuDoc, 'classId') || null;
    }
  }

  // Fallback: if faculty_by_uid/{uid} is missing, look up faculty where uid == caller.uid and self-heal
  if (!facultyId) {
    const facMatches = await fsRunQuery('faculty', 'uid', uid, rawToken, 1);
    const matched = facMatches.find((d) => readFsString(d, 'uid') === uid);
    if (matched) {
      const idFromName = (matched.name || '').split('/').pop() || '';
      const deptId = readFsString(matched, 'departmentId');
      if (idFromName && safeId(idFromName)) {
        facultyId = idFromName;
        if (deptId) {
          await fsCommit(
            [
              {
                update: {
                  name: makeDocName(`faculty_by_uid/${uid}`),
                  fields: toFsFields({
                    entityId: idFromName,
                    departmentId: deptId,
                    uid,
                  }),
                },
                updateTransforms: [{ fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' }],
              },
            ],
            rawToken,
          ).catch(() => {});
        }
      }
    }
  }

  return {
    isAdmin,
    facultyId,
    studentId,
    studentClassId,
  };
}

let lastSecuritySyncAt = 0;
async function syncSecurityThresholdsFromFirestore(rawToken: string, force = false): Promise<void> {
  if (!force && Date.now() - lastSecuritySyncAt < 15_000) return;
  try {
    const doc = await fsGetDoc('system_config/security', rawToken);
    if (!doc) return;
    const sim = readFsNumber(doc, 'faceSimilarityThreshold');
    const tv = readFsNumber(doc, 'minTemporalVariance');
    const dp = readFsNumber(doc, 'minDepthParallax');
    const qs = readFsNumber(doc, 'minQualityScore');
    const qrv = readFsNumber(doc, 'qrValiditySeconds');
    const maxAcc = readFsNumber(doc, 'maxGpsAccuracyMeters');
    if (sim !== null && sim >= 0.55 && sim <= 0.96) {
      configurableFaceThreshold = Number(sim.toFixed(3));
    }
    if (tv !== null && tv >= 0.001 && tv <= 0.1) configurablePadThresholds.minTemporalVariance = tv;
    if (dp !== null && dp >= 0.01 && dp <= 0.3) configurablePadThresholds.minDepthParallax = dp;
    if (qs !== null && qs >= 0.15 && qs <= 0.85) configurablePadThresholds.minQualityScore = qs;
    if (qrv === 10 || qrv === 30) configurableQrValiditySeconds = qrv;
    if (maxAcc !== null && maxAcc >= 5 && maxAcc <= 500) configurableMaxGpsAccuracyMeters = maxAcc;
    lastSecuritySyncAt = Date.now();
  } catch {
    // keep current values on transient REST error
  }
}

async function writeVerificationLogBestEffort(
  rawToken: string,
  entry: {
    studentId: string;
    uid: string;
    sessionId: string;
    qrStatus?: 'PASSED' | 'FAILED' | 'EXPIRED' | 'REVOKED' | 'PENDING';
    locationStatus?: 'PASSED' | 'FAILED' | 'PENDING';
    distanceMeters?: number;
    gpsAccuracyMeters?: number;
    livenessStatus: 'PASSED' | 'FAILED' | 'PENDING';
    faceMatchStatus: 'PASSED' | 'FAILED' | 'PENDING';
    similarityScore?: number;
    verificationType: 'QR_SCAN' | 'GPS_GEOFENCE' | 'LIVENESS' | 'FACE_MATCH' | 'ATTENDANCE_MARK' | 'FULL_PIPELINE';
    result: 'SUCCESS' | 'FAILED';
    failureReason?: string;
  },
): Promise<void> {
  if (!safeId(entry.studentId) || !safeId(entry.sessionId)) return;
  const logId = `vlog_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
  const fields = toFsFields({
    studentId: entry.studentId,
    uid: entry.uid,
    sessionId: entry.sessionId,
    qrStatus: entry.qrStatus,
    locationStatus: entry.locationStatus,
    distanceMeters:
      typeof entry.distanceMeters === 'number' ? Number(entry.distanceMeters.toFixed(2)) : undefined,
    gpsAccuracyMeters:
      typeof entry.gpsAccuracyMeters === 'number' ? Number(entry.gpsAccuracyMeters.toFixed(2)) : undefined,
    livenessStatus: entry.livenessStatus,
    faceMatchStatus: entry.faceMatchStatus,
    similarityScore: entry.similarityScore,
    verificationType: entry.verificationType,
    result: entry.result,
    failureReason: entry.failureReason ? entry.failureReason.slice(0, 390) : undefined,
  });
  await fsCommit(
    [
      {
        update: { name: makeDocName(`verification_logs/${logId}`), fields },
        updateTransforms: [{ fieldPath: 'createdAt', setToServerValue: 'REQUEST_TIME' }],
      },
    ],
    rawToken,
  );
}

// Per-(session, student) in-memory mutex to serialize concurrent duplicate attendance requests
const inFlightAttendanceMarks = new Set<string>();

// Sliding-window rate limiter
const rateBuckets = new Map<string, { count: number; resetAt: number }>();
function rateLimit(maxRequests: number, windowMs: number) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const key = `${req.ip || 'unknown'}:${req.path}`;
    const now = Date.now();
    const bucket = rateBuckets.get(key);
    if (!bucket || now > bucket.resetAt) {
      rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }
    if (bucket.count >= maxRequests) {
      res.status(429).json({
        error: 'Too many verification requests. Please wait a moment before retrying.',
      });
      return;
    }
    bucket.count += 1;
    next();
  };
}

// Server-side Asia/Kolkata time helpers
function getKolkataTimeInfo() {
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
    timezone: 'Asia/Kolkata' as const,
    date,
    time: `${hh}:${mm}`,
    timeWithSeconds: `${hh}:${mm}:${ss}`,
    dayOfWeek: weekdayMap[weekdayStr] ?? now.getDay(),
    iso: now.toISOString(),
    epochMs: now.getTime(),
  };
}

function toMinutes(hhmm: string): number {
  const [h, m] = hhmm.split(':').map(Number);
  return h * 60 + m;
}

function validateSessionWindow(session: {
  sessionDate: string;
  startTime: string;
  endTime: string;
  status: string;
}) {
  const server = getKolkataTimeInfo();
  if (session.status === 'CANCELLED') {
    return { permitted: false, state: 'CANCELLED', message: 'This attendance session was cancelled.', server };
  }
  if (session.status === 'CLOSED') {
    return { permitted: false, state: 'CLOSED', message: 'Attendance window is closed by faculty.', server };
  }
  if (session.sessionDate !== server.date) {
    if (session.sessionDate > server.date) {
      return { permitted: false, state: 'NOT_OPEN', message: `Attendance opens on ${session.sessionDate} at ${session.startTime} IST.`, server };
    }
    return { permitted: false, state: 'CLOSED', message: `Attendance window for ${session.sessionDate} has ended.`, server };
  }
  const nowMin = toMinutes(server.time);
  const startMin = toMinutes(session.startTime);
  const endMin = toMinutes(session.endTime);

  if (nowMin < startMin) {
    return {
      permitted: false,
      state: 'NOT_OPEN',
      message: `Attendance not yet open. Window begins at ${session.startTime} IST.`,
      server,
    };
  }
  if (nowMin >= endMin) {
    return {
      permitted: false,
      state: 'CLOSED',
      message: `Attendance closed at ${session.endTime} IST.`,
      server,
    };
  }
  return {
    permitted: true,
    state: 'OPEN',
    message: `Attendance window is open until ${session.endTime} IST.`,
    server,
  };
}

// HMAC-signed short-lived single-use token helpers
function signVerificationToken(payload: Record<string, unknown>): string {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', getTokenSecret())
    .update(body)
    .digest('base64url');
  return `${body}.${sig}`;
}

function verifySignedToken<T extends Record<string, unknown>>(token: string): T | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', getTokenSecret())
    .update(body)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const decoded = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as T;
    if (typeof decoded.expiresAt === 'number' && Date.now() > decoded.expiresAt) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

const usedTokenNonces = new Set<string>();
interface ChallengeSession {
  challengeId: string;
  uid: string;
  studentId: string;
  sessionId: string;
  classroomId: string;
  sequence: Array<'BLINK_EYES' | 'TURN_LEFT' | 'TURN_RIGHT' | 'LOOK_STRAIGHT'>;
  issuedAt: number;
  expiresAt: number;
  consumed: boolean;
}
const activeChallenges = new Map<string, ChallengeSession>();

function shuffleChallenges(): Array<'BLINK_EYES' | 'TURN_LEFT' | 'TURN_RIGHT' | 'LOOK_STRAIGHT'> {
  const items: Array<'BLINK_EYES' | 'TURN_LEFT' | 'TURN_RIGHT' | 'LOOK_STRAIGHT'> = [
    'BLINK_EYES', 'TURN_LEFT', 'TURN_RIGHT', 'LOOK_STRAIGHT',
  ];
  for (let i = items.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [items[i], items[j]] = [items[j], items[i]];
  }
  return items;
}

const requireFirebaseAuth = async (
  req: AuthRequest,
  res: Response,
  next: NextFunction,
): Promise<void> => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    res.status(401).json({ error: 'Empty authentication token.' });
    return;
  }
  try {
    const decoded = await verifyFirebaseIdToken(token);
    const isUsnStudent =
      typeof decoded.email === 'string' &&
      /^[a-z0-9_-]+@student\.vericampus\.edu$/i.test(decoded.email.trim());

    if (!decoded.email_verified) {
      if (!isUsnStudent) {
        res.status(403).json({ error: 'Verified account is required.' });
        return;
      }
      const stuLookup = await fsGetDoc(`students_by_uid/${encodeURIComponent(decoded.uid)}`, token);
      if (!stuLookup || !readFsString(stuLookup, 'entityId')) {
        res.status(403).json({
          error: 'This USN login has not been linked by your administrator yet. Please contact your college office.',
        });
        return;
      }
    }
    req.user = decoded;
    req.rawToken = token;
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired session token. Please sign in again.' });
  }
};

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

function encryptEmbedding(embedding: number[]) {
  const key = getBiometricKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plaintext = Buffer.from(JSON.stringify(embedding), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    encryptedEmbedding: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
  };
}

function decryptEmbedding(encryptedEmbedding: string, ivB64: string, authTagB64: string): number[] {
  const key = getBiometricKey();
  const iv = Buffer.from(ivB64, 'base64');
  const authTag = Buffer.from(authTagB64, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(encryptedEmbedding, 'base64')),
    decipher.final(),
  ]);
  return JSON.parse(decrypted.toString('utf8')) as number[];
}

export function createApiApp() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '2mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      mode: IS_PROD ? 'production' : 'development',
      projectId: firebaseConfig.projectId,
      timezone: 'Asia/Kolkata',
      verificationMode: 'DYNAMIC_QR_GPS_GEOFENCE',
      serverTime: getKolkataTimeInfo(),
    });
  });

  app.get('/api/time/server', (_req, res) => {
    res.json(getKolkataTimeInfo());
  });

  // Password hashing & verification for USN / Faculty ID credentials
  app.post('/api/auth/hash-password', requireFirebaseAuth, rateLimit(30, 60_000), (req: AuthRequest, res) => {
    const { password } = req.body as { password?: string };
    if (typeof password !== 'string' || password.length < 6 || password.length > 128) {
      res.status(400).json({ error: 'Password must be between 6 and 128 characters.' });
      return;
    }
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = crypto.scryptSync(password, salt, 64).toString('hex');
    res.json({ passwordHash: `scrypt$${salt}$${derived}` });
  });

  app.post('/api/auth/verify-password', requireFirebaseAuth, rateLimit(20, 60_000), (req: AuthRequest, res) => {
    const { password, passwordHash } = req.body as { password?: string; passwordHash?: string };
    if (typeof password !== 'string' || typeof passwordHash !== 'string') {
      res.status(400).json({ error: 'Password and hash are required.' });
      return;
    }
    const parts = passwordHash.split('$');
    if (parts.length !== 3 || (parts[0] !== 'scrypt' && parts[0] !== 'pbkdf2')) {
      res.status(400).json({ error: 'Unsupported password hash format.' });
      return;
    }
    const [scheme, salt, storedHex] = parts;
    const derived =
      scheme === 'scrypt'
        ? crypto.scryptSync(password, salt, 64)
        : crypto.pbkdf2Sync(password, Buffer.from(salt, 'hex'), 100_000, 64, 'sha256');
    const stored = Buffer.from(storedHex, 'hex');
    const match = derived.length === stored.length && crypto.timingSafeEqual(derived, stored);
    if (!match) {
      res.status(401).json({ valid: false, error: 'Incorrect password.' });
      return;
    }
    res.json({ valid: true });
  });

  // Security threshold & QR/GPS configuration endpoint
  app.get('/api/config/security', requireFirebaseAuth, async (req: AuthRequest, res) => {
    if (req.rawToken) {
      await syncSecurityThresholdsFromFirestore(req.rawToken, true);
    }
    res.json({
      faceSimilarityThreshold: configurableFaceThreshold,
      padThresholds: configurablePadThresholds,
      qrValiditySeconds: configurableQrValiditySeconds,
      maxGpsAccuracyMeters: configurableMaxGpsAccuracyMeters,
      modelVersion: 'mediapipe-arcface-hybrid-v1.0',
      timezone: 'Asia/Kolkata',
    });
  });

  app.post('/api/config/security', requireFirebaseAuth, async (req: AuthRequest, res) => {
    const isAdminUser = await verifyCallerIsAdmin(
      req.user!.uid,
      req.user!.email,
      req.rawToken || '',
    );
    if (!isAdminUser) {
      res.status(403).json({ error: 'Administrator privileges are required to update security settings.' });
      return;
    }

    const {
      faceSimilarityThreshold,
      padThresholds,
      qrValiditySeconds,
      maxGpsAccuracyMeters,
    } = req.body as {
      faceSimilarityThreshold?: number;
      padThresholds?: Partial<typeof configurablePadThresholds>;
      qrValiditySeconds?: number;
      maxGpsAccuracyMeters?: number;
    };

    if (typeof faceSimilarityThreshold === 'number') {
      if (!Number.isFinite(faceSimilarityThreshold) || faceSimilarityThreshold < 0.55 || faceSimilarityThreshold > 0.96) {
        res.status(400).json({ error: 'Cosine similarity threshold must be between 0.55 and 0.96.' });
        return;
      }
      configurableFaceThreshold = Number(faceSimilarityThreshold.toFixed(3));
    }
    if (padThresholds) {
      if (typeof padThresholds.minTemporalVariance === 'number') {
        if (!Number.isFinite(padThresholds.minTemporalVariance) || padThresholds.minTemporalVariance < 0.001 || padThresholds.minTemporalVariance > 0.1) {
          res.status(400).json({ error: 'PAD motion variance must be between 0.001 and 0.1.' });
          return;
        }
        configurablePadThresholds.minTemporalVariance = padThresholds.minTemporalVariance;
      }
      if (typeof padThresholds.minDepthParallax === 'number') {
        if (!Number.isFinite(padThresholds.minDepthParallax) || padThresholds.minDepthParallax < 0.01 || padThresholds.minDepthParallax > 0.3) {
          res.status(400).json({ error: 'PAD 3D depth parallax must be between 0.01 and 0.3.' });
          return;
        }
        configurablePadThresholds.minDepthParallax = padThresholds.minDepthParallax;
      }
      if (typeof padThresholds.minQualityScore === 'number') {
        if (!Number.isFinite(padThresholds.minQualityScore) || padThresholds.minQualityScore < 0.15 || padThresholds.minQualityScore > 0.85) {
          res.status(400).json({ error: 'Minimum image quality score must be between 0.15 and 0.85.' });
          return;
        }
        configurablePadThresholds.minQualityScore = padThresholds.minQualityScore;
      }
    }
    if (qrValiditySeconds !== undefined) {
      if (qrValiditySeconds !== 10 && qrValiditySeconds !== 30) {
        res.status(400).json({ error: 'QR validity must be either 10 or 30 seconds.' });
        return;
      }
      configurableQrValiditySeconds = qrValiditySeconds;
    }
    if (typeof maxGpsAccuracyMeters === 'number') {
      if (!Number.isFinite(maxGpsAccuracyMeters) || maxGpsAccuracyMeters < 5 || maxGpsAccuracyMeters > 500) {
        res.status(400).json({ error: 'Maximum GPS accuracy must be between 5 and 500 metres.' });
        return;
      }
      configurableMaxGpsAccuracyMeters = maxGpsAccuracyMeters;
    }

    lastSecuritySyncAt = Date.now();
    res.json({
      faceSimilarityThreshold: configurableFaceThreshold,
      padThresholds: configurablePadThresholds,
      qrValiditySeconds: configurableQrValiditySeconds,
      maxGpsAccuracyMeters: configurableMaxGpsAccuracyMeters,
    });
  });

  app.post('/api/attendance/validate-window', requireFirebaseAuth, (req: AuthRequest, res) => {
    const { sessionDate, startTime, endTime, status } = req.body as {
      sessionDate?: string;
      startTime?: string;
      endTime?: string;
      status?: string;
    };
    if (!sessionDate || !startTime || !endTime || !status) {
      res.status(400).json({ error: 'Session date, startTime, endTime, and status are required.' });
      return;
    }
    res.json(validateSessionWindow({ sessionDate, startTime, endTime, status }));
  });

  // =========================================================================
  // MODULE 2: FACULTY DYNAMIC QR GENERATION, REGENERATION, REVOCATION & STATUS
  // =========================================================================

  async function issueQrForSession(req: AuthRequest, res: Response, isRegenerate: boolean) {
    const uid = req.user!.uid;
    const rawToken = req.rawToken!;
    await syncSecurityThresholdsFromFirestore(rawToken);

    const { sessionId, validitySeconds } = req.body as {
      sessionId?: string;
      validitySeconds?: number;
    };
    if (!sessionId || !safeId(sessionId)) {
      res.status(400).json({ error: 'A valid attendance session ID is required.' });
      return;
    }

    const roles = await resolveCallerRoleIds(uid, req.user!.email, rawToken);
    if (!roles.isAdmin && !roles.facultyId) {
      res.status(403).json({ error: 'Only authorized faculty or administrators can generate attendance QR codes.' });
      return;
    }

    const sesDoc = await fsGetDoc(`attendance_sessions/${sessionId}`, rawToken);
    if (!sesDoc) {
      res.status(404).json({ error: 'Attendance session not found.' });
      return;
    }

    const sesFacultyId = readFsString(sesDoc, 'facultyId');
    const sesSubjectId = readFsString(sesDoc, 'subjectId');
    const sesClassId = readFsString(sesDoc, 'classId');
    const sesClassroomId = readFsString(sesDoc, 'classroomId');
    const sesStatus = readFsString(sesDoc, 'status');
    const prevQrId = readFsString(sesDoc, 'activeQrId');

    // Enforce authorization: non-admin faculty must be ACTIVE and assigned to the session
    if (!roles.isAdmin) {
      if (roles.facultyId !== sesFacultyId) {
        res.status(403).json({ error: 'You are not authorized to generate QR codes for this class session.' });
        return;
      }
      const facDoc = roles.facultyId
        ? await fsGetDoc(`faculty/${encodeURIComponent(roles.facultyId)}`, rawToken)
        : null;
      if (facDoc && readFsString(facDoc, 'status') !== 'ACTIVE') {
        res.status(403).json({ error: 'Your faculty account has been restricted by the administrator.' });
        return;
      }
    }
    if (sesStatus !== 'OPEN') {
      res.status(400).json({ error: `Cannot generate QR: session status is ${sesStatus}. Open the session first.` });
      return;
    }

    const finalValidity: 10 | 30 =
      validitySeconds === 10 || validitySeconds === 30
        ? validitySeconds
        : configurableQrValiditySeconds;

    const nowMs = Date.now();
    const expiresAtMs = nowMs + finalValidity * 1000;
    const opaqueToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = hashQrToken(opaqueToken);

    const writes: FsCommitWrite[] = [];

    // Immediately revoke any previously active QR for this session
    if (prevQrId && safeId(prevQrId) && prevQrId !== tokenHash) {
      const prevQrDoc = await fsGetDoc(`qr_sessions/${prevQrId}`, rawToken);
      if (prevQrDoc && readFsBool(prevQrDoc, 'isActive') === true) {
        writes.push({
          update: {
            name: makeDocName(`qr_sessions/${prevQrId}`),
            fields: toFsFields({
              isActive: false,
              revokedAtMs: nowMs,
            }),
          },
          updateMask: { fieldPaths: ['isActive', 'revokedAtMs'] },
          updateTransforms: [{ fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' }],
        });
      }
    }

    writes.push({
      update: {
        name: makeDocName(`qr_sessions/${tokenHash}`),
        fields: toFsFields({
          attendanceSessionId: sessionId,
          tokenHash,
          facultyId: sesFacultyId,
          facultyUid: uid,
          subjectId: sesSubjectId,
          classId: sesClassId,
          classroomId: sesClassroomId,
          validitySeconds: finalValidity,
          createdAtMs: nowMs,
          expiresAtMs,
          isActive: true,
        }),
      },
      updateTransforms: [
        { fieldPath: 'createdAt', setToServerValue: 'REQUEST_TIME' },
        { fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' },
      ],
      currentDocument: { exists: false },
    });

    writes.push({
      update: {
        name: makeDocName(`attendance_sessions/${sessionId}`),
        fields: toFsFields({
          activeQrId: tokenHash,
          activeQrExpiresAt: expiresAtMs,
        }),
      },
      updateMask: { fieldPaths: ['activeQrId', 'activeQrExpiresAt'] },
      updateTransforms: [{ fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' }],
    });

    const commitRes = await fsCommit(writes, rawToken);
    if (!commitRes.ok) {
      res.status(commitRes.status === 403 ? 403 : 500).json({
        error: 'Could not persist QR session to database. Verify Firestore rules and permissions.',
      });
      return;
    }

    const origin =
      req.headers.origin && /^https?:\/\//i.test(String(req.headers.origin))
        ? String(req.headers.origin)
        : '';
    const shareUrl = origin ? `${origin}/?qr=${encodeURIComponent(opaqueToken)}` : opaqueToken;

    res.json({
      qrSessionId: tokenHash,
      token: opaqueToken,
      shareUrl,
      attendanceSessionId: sessionId,
      validitySeconds: finalValidity,
      createdAtMs: nowMs,
      expiresAtMs,
      serverNowMs: nowMs,
      regenerated: isRegenerate,
      isActive: true,
    });
  }

  app.post('/api/attendance/qr/generate', requireFirebaseAuth, rateLimit(30, 60_000), (req: AuthRequest, res) => {
    void issueQrForSession(req, res, false);
  });

  app.post('/api/attendance/qr/regenerate', requireFirebaseAuth, rateLimit(30, 60_000), (req: AuthRequest, res) => {
    void issueQrForSession(req, res, true);
  });

  app.post('/api/attendance/qr/revoke', requireFirebaseAuth, rateLimit(30, 60_000), async (req: AuthRequest, res) => {
    const uid = req.user!.uid;
    const rawToken = req.rawToken!;
    const { sessionId, qrSessionId } = req.body as { sessionId?: string; qrSessionId?: string };

    if (!sessionId || !safeId(sessionId)) {
      res.status(400).json({ error: 'Valid sessionId is required.' });
      return;
    }
    const roles = await resolveCallerRoleIds(uid, req.user!.email, rawToken);
    if (!roles.isAdmin && !roles.facultyId) {
      res.status(403).json({ error: 'Faculty or administrator access required.' });
      return;
    }

    const sesDoc = await fsGetDoc(`attendance_sessions/${sessionId}`, rawToken);
    if (!sesDoc) {
      res.status(404).json({ error: 'Attendance session not found.' });
      return;
    }
    if (!roles.isAdmin && roles.facultyId !== readFsString(sesDoc, 'facultyId')) {
      res.status(403).json({ error: 'Not authorized to revoke QR for this session.' });
      return;
    }

    const targetQrId = qrSessionId && safeId(qrSessionId) ? qrSessionId : readFsString(sesDoc, 'activeQrId');
    const nowMs = Date.now();
    const writes: FsCommitWrite[] = [
      {
        update: {
          name: makeDocName(`attendance_sessions/${sessionId}`),
          fields: toFsFields({ activeQrId: '', activeQrExpiresAt: 0 }),
        },
        updateMask: { fieldPaths: ['activeQrId', 'activeQrExpiresAt'] },
        updateTransforms: [{ fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' }],
      },
    ];

    if (targetQrId && safeId(targetQrId)) {
      writes.push({
        update: {
          name: makeDocName(`qr_sessions/${targetQrId}`),
          fields: toFsFields({ isActive: false, revokedAtMs: nowMs }),
        },
        updateMask: { fieldPaths: ['isActive', 'revokedAtMs'] },
        updateTransforms: [{ fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' }],
      });
    }

    const commitRes = await fsCommit(writes, rawToken);
    if (!commitRes.ok) {
      res.status(500).json({ error: 'Failed to revoke QR session.' });
      return;
    }
    res.json({ revoked: true, sessionId, revokedAtMs: nowMs });
  });

  app.get('/api/attendance/qr/status', requireFirebaseAuth, async (req: AuthRequest, res) => {
    const rawToken = req.rawToken!;
    const sessionId = String(req.query.sessionId || '');
    if (!safeId(sessionId)) {
      res.status(400).json({ error: 'Valid sessionId query param is required.' });
      return;
    }
    const sesDoc = await fsGetDoc(`attendance_sessions/${sessionId}`, rawToken);
    if (!sesDoc) {
      res.status(404).json({ error: 'Attendance session not found.' });
      return;
    }
    const activeQrId = readFsString(sesDoc, 'activeQrId');
    const serverNowMs = Date.now();
    if (!activeQrId || !safeId(activeQrId)) {
      res.json({ active: false, status: 'NONE', serverNowMs });
      return;
    }
    const qrDoc = await fsGetDoc(`qr_sessions/${activeQrId}`, rawToken);
    if (!qrDoc) {
      res.json({ active: false, status: 'MISSING', serverNowMs });
      return;
    }
    const isActiveFlag = readFsBool(qrDoc, 'isActive') === true;
    const expiresAtMs = readFsNumber(qrDoc, 'expiresAtMs') || 0;
    const createdAtMs = readFsNumber(qrDoc, 'createdAtMs') || 0;
    const validitySeconds = readFsNumber(qrDoc, 'validitySeconds') || 30;
    const expired = serverNowMs > expiresAtMs;
    const active = isActiveFlag && !expired;
    res.json({
      active,
      status: !isActiveFlag ? 'REVOKED' : expired ? 'EXPIRED' : 'ACTIVE',
      qrSessionId: activeQrId,
      createdAtMs,
      expiresAtMs,
      validitySeconds,
      remainingMs: Math.max(0, expiresAtMs - serverNowMs),
      serverNowMs,
    });
  });

  app.get('/api/faculty/attendance/live', requireFirebaseAuth, async (req: AuthRequest, res) => {
    const uid = req.user!.uid;
    const rawToken = req.rawToken!;
    const sessionId = String(req.query.sessionId || '');
    if (!safeId(sessionId)) {
      res.status(400).json({ error: 'Valid sessionId query param is required.' });
      return;
    }
    const roles = await resolveCallerRoleIds(uid, req.user!.email, rawToken);
    if (!roles.isAdmin && !roles.facultyId) {
      res.status(403).json({ error: 'Faculty or administrator access required.' });
      return;
    }
    if (!roles.isAdmin && roles.facultyId) {
      const facDoc = await fsGetDoc(`faculty/${encodeURIComponent(roles.facultyId)}`, rawToken);
      if (facDoc && readFsString(facDoc, 'status') !== 'ACTIVE') {
        res.status(403).json({ error: 'Your faculty account has been restricted by the administrator.' });
        return;
      }
    }
    const sesDoc = await fsGetDoc(`attendance_sessions/${sessionId}`, rawToken);
    if (!sesDoc) {
      res.status(404).json({ error: 'Attendance session not found.' });
      return;
    }
    const sessionFacultyId = readFsString(sesDoc, 'facultyId');
    if (!roles.isAdmin && sessionFacultyId && roles.facultyId && sessionFacultyId !== roles.facultyId) {
      res.status(403).json({ error: 'You can only view attendance for your own assigned lecture sessions.' });
      return;
    }
    const classId = readFsString(sesDoc, 'classId');
    const [stuDocs, recDocs] = await Promise.all([
      fsRunQuery('students', 'classId', classId, rawToken, 200),
      fsRunQuery('attendance_records', 'sessionId', sessionId, rawToken, 200),
    ]);
    const students = stuDocs.map(decodeFsDoc);
    const records = recDocs.map(decodeFsDoc);
    const rosterIds = new Set(students.map((s) => String(s.id)));
    const rosterRecords = records.filter((r) => rosterIds.has(String(r.studentId)));
    const presentCount = rosterRecords.filter((r) => r.status === 'PRESENT').length;
    const excusedCount = rosterRecords.filter((r) => r.status === 'EXCUSED').length;
    const markedCount = rosterRecords.length;
    const absentCount = Math.max(0, students.length - presentCount - excusedCount);
    res.json({
      sessionId,
      serverNowMs: Date.now(),
      counts: {
        totalEnrolled: students.length,
        marked: markedCount,
        present: presentCount,
        excused: excusedCount,
        absent: absentCount,
        notMarked: absentCount,
        completionPercentage: students.length > 0 ? Math.round((presentCount / students.length) * 100) : 0,
      },
      students,
      records: rosterRecords,
      verificationLogs: [],
    });
  });

  // =========================================================================
  // MODULE 3, 4 & 5: STUDENT QR VALIDATION, GPS GEOFENCE & ATOMIC MARKING
  // =========================================================================

  app.post('/api/attendance/qr/validate', requireFirebaseAuth, rateLimit(20, 60_000), async (req: AuthRequest, res) => {
    const uid = req.user!.uid;
    const rawToken = req.rawToken!;
    const { qrToken } = req.body as { qrToken?: string };

    const extracted = typeof qrToken === 'string' ? extractTokenFromInput(qrToken) : '';
    if (!extracted || extracted.length < 16) {
      res.status(400).json({
        valid: false,
        failedStage: 'QR_INVALID',
        error: 'Invalid Attendance QR. Please scan the QR displayed by your faculty.',
      });
      return;
    }

    const roles = await resolveCallerRoleIds(uid, req.user!.email, rawToken);
    if (!roles.studentId) {
      res.status(403).json({
        valid: false,
        failedStage: 'NOT_A_STUDENT',
        error: roles.isAdmin
          ? 'No student profile is linked to this session yet. Sign out and sign back in with your USN and password on the Student tab.'
          : 'A registered student account is required to mark attendance. Please sign out and sign back in with your registered USN and password.',
      });
      return;
    }
    const stuStatusDoc = await fsGetDoc(`students/${encodeURIComponent(roles.studentId)}`, rawToken);
    if (stuStatusDoc && readFsString(stuStatusDoc, 'status') !== 'ACTIVE') {
      res.status(403).json({
        valid: false,
        failedStage: 'STUDENT_RESTRICTED',
        error: 'Your student account has been restricted by the administrator. Please contact your college office.',
      });
      return;
    }

    const tokenHash = hashQrToken(extracted);
    const qrDoc = await fsGetDoc(`qr_sessions/${tokenHash}`, rawToken);
    if (!qrDoc) {
      res.status(404).json({
        valid: false,
        failedStage: 'QR_INVALID',
        error: 'Invalid Attendance QR. Please scan the QR displayed by your faculty.',
      });
      return;
    }

    const attendanceSessionId = readFsString(qrDoc, 'attendanceSessionId');
    const isActiveFlag = readFsBool(qrDoc, 'isActive') === true;
    const expiresAtMs = readFsNumber(qrDoc, 'expiresAtMs') || 0;
    const serverNowMs = Date.now();

    if (!isActiveFlag) {
      await writeVerificationLogBestEffort(rawToken, {
        studentId: roles.studentId,
        uid,
        sessionId: attendanceSessionId,
        qrStatus: 'REVOKED',
        locationStatus: 'PENDING',
        livenessStatus: 'PENDING',
        faceMatchStatus: 'PENDING',
        verificationType: 'QR_SCAN',
        result: 'FAILED',
        failureReason: 'Scanned a revoked/regenerated QR token.',
      });
      res.status(403).json({
        valid: false,
        failedStage: 'QR_REVOKED',
        error: 'QR Code Expired. Please scan the newly generated classroom QR.',
      });
      return;
    }

    if (serverNowMs > expiresAtMs) {
      await writeVerificationLogBestEffort(rawToken, {
        studentId: roles.studentId,
        uid,
        sessionId: attendanceSessionId,
        qrStatus: 'EXPIRED',
        locationStatus: 'PENDING',
        livenessStatus: 'PENDING',
        faceMatchStatus: 'PENDING',
        verificationType: 'QR_SCAN',
        result: 'FAILED',
        failureReason: 'Scanned an expired QR code.',
      });
      res.status(403).json({
        valid: false,
        failedStage: 'QR_EXPIRED',
        error: 'QR Code Expired. Please scan the newly generated classroom QR.',
      });
      return;
    }

    const [sesDoc, stuDoc, existingRecord] = await Promise.all([
      fsGetDoc(`attendance_sessions/${attendanceSessionId}`, rawToken),
      fsGetDoc(`students/${roles.studentId}`, rawToken),
      fsGetDoc(`attendance_records/${attendanceSessionId}_${roles.studentId}`, rawToken),
    ]);

    if (!sesDoc || readFsString(sesDoc, 'status') !== 'OPEN') {
      res.status(403).json({
        valid: false,
        failedStage: 'SESSION_CLOSED',
        error: 'This attendance session is no longer open.',
      });
      return;
    }

    const sesClassId = readFsString(sesDoc, 'classId');
    const sesSubjectId = readFsString(sesDoc, 'subjectId');
    const sesClassroomId = readFsString(sesDoc, 'classroomId');
    const stuClassId = readFsString(stuDoc, 'classId');
    const stuStatus = readFsString(stuDoc, 'status');

    if (stuStatus !== 'ACTIVE') {
      res.status(403).json({
        valid: false,
        failedStage: 'STUDENT_INACTIVE',
        error: 'Your student account is inactive. Contact your administrator.',
      });
      return;
    }

    if (stuClassId !== sesClassId) {
      await writeVerificationLogBestEffort(rawToken, {
        studentId: roles.studentId,
        uid,
        sessionId: attendanceSessionId,
        qrStatus: 'FAILED',
        locationStatus: 'PENDING',
        livenessStatus: 'PENDING',
        faceMatchStatus: 'PENDING',
        verificationType: 'QR_SCAN',
        result: 'FAILED',
        failureReason: 'Student is not enrolled in this class section.',
      });
      res.status(403).json({
        valid: false,
        failedStage: 'CLASS_MISMATCH',
        error: 'You are not enrolled in the class associated with this QR code.',
      });
      return;
    }

    if (existingRecord) {
      res.status(409).json({
        valid: false,
        alreadyMarked: true,
        failedStage: 'ALREADY_MARKED',
        error: 'You have already marked attendance for this lecture.',
      });
      return;
    }

    const roomDoc = await fsGetDoc(`classrooms/${sesClassroomId}`, rawToken);
    if (!roomDoc) {
      res.status(404).json({
        valid: false,
        failedStage: 'CLASSROOM_MISSING',
        error: 'Registered classroom geofence configuration not found.',
      });
      return;
    }

    const qrProofToken = signVerificationToken({
      type: 'QR_VALIDATED',
      uid,
      studentId: roles.studentId,
      sessionId: attendanceSessionId,
      qrSessionId: tokenHash,
      classId: sesClassId,
      subjectId: sesSubjectId,
      classroomId: sesClassroomId,
      nonce: crypto.randomUUID(),
      expiresAt: expiresAtMs,
    });

    res.json({
      valid: true,
      qrSessionId: tokenHash,
      sessionId: attendanceSessionId,
      classId: sesClassId,
      subjectId: sesSubjectId,
      classroomId: sesClassroomId,
      classroomName: readFsString(roomDoc, 'roomName'),
      buildingName: readFsString(roomDoc, 'buildingName'),
      allowedRadiusMeters: readFsNumber(roomDoc, 'allowedRadiusMeters') ?? 50,
      maxGpsAccuracyMeters: readFsNumber(roomDoc, 'maxGpsAccuracyMeters') ?? configurableMaxGpsAccuracyMeters,
      expiresAtMs,
      serverNowMs,
      qrProofToken,
      session: decodeFsDoc(sesDoc),
    });
  });

  app.post('/api/attendance/verify-location', requireFirebaseAuth, rateLimit(25, 60_000), async (req: AuthRequest, res) => {
    const uid = req.user!.uid;
    const rawToken = req.rawToken!;
    await syncSecurityThresholdsFromFirestore(rawToken);

    const { qrProofToken, latitude, longitude, accuracy, timestamp } = req.body as {
      qrProofToken?: string;
      latitude?: number;
      longitude?: number;
      accuracy?: number;
      timestamp?: number;
    };

    if (!qrProofToken) {
      res.status(400).json({ verified: false, error: 'Validated QR token is required before location check.' });
      return;
    }

    const proof = verifySignedToken<{
      type: string;
      uid: string;
      studentId: string;
      sessionId: string;
      qrSessionId: string;
      classId: string;
      subjectId: string;
      classroomId: string;
      expiresAt: number;
    }>(qrProofToken);

    if (!proof || proof.type !== 'QR_VALIDATED' || proof.uid !== uid) {
      res.status(403).json({
        verified: false,
        failedStage: 'QR_EXPIRED',
        error: 'QR Code Expired. Please scan the newly generated classroom QR.',
      });
      return;
    }

    const qrDoc = await fsGetDoc(`qr_sessions/${proof.qrSessionId}`, rawToken);
    const serverNowMs = Date.now();
    if (!qrDoc || readFsBool(qrDoc, 'isActive') !== true || serverNowMs > (readFsNumber(qrDoc, 'expiresAtMs') || 0)) {
      res.status(403).json({
        verified: false,
        failedStage: 'QR_EXPIRED',
        error: 'QR Code Expired. Please scan the newly generated classroom QR.',
      });
      return;
    }

    if (
      typeof latitude !== 'number' || !Number.isFinite(latitude) || latitude < -90 || latitude > 90 ||
      typeof longitude !== 'number' || !Number.isFinite(longitude) || longitude < -180 || longitude > 180 ||
      typeof accuracy !== 'number' || !Number.isFinite(accuracy) || accuracy < 0
    ) {
      res.status(400).json({
        verified: false,
        failedStage: 'INVALID_GPS',
        error: 'Invalid GPS reading received. Enable high-accuracy location and try again.',
      });
      return;
    }

    if (
      typeof timestamp !== 'number' ||
      !Number.isFinite(timestamp) ||
      serverNowMs - timestamp > MAX_GPS_READING_AGE_MS ||
      timestamp - serverNowMs > 10_000
    ) {
      await writeVerificationLogBestEffort(rawToken, {
        studentId: proof.studentId,
        uid,
        sessionId: proof.sessionId,
        qrStatus: 'PASSED',
        locationStatus: 'FAILED',
        gpsAccuracyMeters: accuracy,
        livenessStatus: 'PENDING',
        faceMatchStatus: 'PENDING',
        verificationType: 'GPS_GEOFENCE',
        result: 'FAILED',
        failureReason: 'Stale or invalid GPS reading timestamp rejected.',
      });
      res.status(403).json({
        verified: false,
        failedStage: 'STALE_GPS',
        error: 'Unable to verify a fresh location reading. Move to an open area and try again.',
      });
      return;
    }

    const roomDoc = await fsGetDoc(`classrooms/${proof.classroomId}`, rawToken);
    if (!roomDoc) {
      res.status(404).json({
        verified: false,
        failedStage: 'CLASSROOM_MISSING',
        error: 'Classroom geofence configuration not found.',
      });
      return;
    }

    const roomLat = readFsNumber(roomDoc, 'latitude');
    const roomLng = readFsNumber(roomDoc, 'longitude');
    const allowedRadius = readFsNumber(roomDoc, 'allowedRadiusMeters') ?? 50;
    const maxAccuracy = readFsNumber(roomDoc, 'maxGpsAccuracyMeters') ?? configurableMaxGpsAccuracyMeters;

    if (roomLat === null || roomLng === null || (roomLat === 0 && roomLng === 0)) {
      res.status(400).json({
        verified: false,
        failedStage: 'GEOFENCE_NOT_CONFIGURED',
        error: 'GPS coordinates are not configured for this classroom yet. Contact your administrator.',
      });
      return;
    }

    if (accuracy > maxAccuracy) {
      await writeVerificationLogBestEffort(rawToken, {
        studentId: proof.studentId,
        uid,
        sessionId: proof.sessionId,
        qrStatus: 'PASSED',
        locationStatus: 'FAILED',
        gpsAccuracyMeters: accuracy,
        livenessStatus: 'PENDING',
        faceMatchStatus: 'PENDING',
        verificationType: 'GPS_GEOFENCE',
        result: 'FAILED',
        failureReason: `GPS accuracy too poor (±${Math.round(accuracy)}m > max ±${maxAccuracy}m).`,
      });
      res.status(403).json({
        verified: false,
        failedStage: 'POOR_GPS_ACCURACY',
        accuracyMeters: Number(accuracy.toFixed(1)),
        maxAccuracyMeters: maxAccuracy,
        error: 'Unable to verify your location accurately. Move to an open area and try again.',
      });
      return;
    }

    const distanceMeters = haversineDistanceMeters(latitude, longitude, roomLat, roomLng);
    const roundedDist = Number(distanceMeters.toFixed(1));

    if (distanceMeters > allowedRadius) {
      await writeVerificationLogBestEffort(rawToken, {
        studentId: proof.studentId,
        uid,
        sessionId: proof.sessionId,
        qrStatus: 'PASSED',
        locationStatus: 'FAILED',
        distanceMeters: roundedDist,
        gpsAccuracyMeters: accuracy,
        livenessStatus: 'PENDING',
        faceMatchStatus: 'PENDING',
        verificationType: 'GPS_GEOFENCE',
        result: 'FAILED',
        failureReason: `Outside geofence (${roundedDist}m away; allowed ${allowedRadius}m).`,
      });
      res.status(403).json({
        verified: false,
        failedStage: 'OUTSIDE_GEOFENCE',
        distanceMeters: roundedDist,
        allowedRadiusMeters: allowedRadius,
        accuracyMeters: Number(accuracy.toFixed(1)),
        error: 'Attendance Denied. You are outside the permitted classroom location.',
      });
      return;
    }

    // Grant a short 2-minute window after live QR + GPS verification to complete live face authentication
    const locationToken = signVerificationToken({
      type: 'LOCATION_VERIFIED',
      uid,
      studentId: proof.studentId,
      sessionId: proof.sessionId,
      qrSessionId: proof.qrSessionId,
      classId: proof.classId,
      subjectId: proof.subjectId,
      classroomId: proof.classroomId,
      distanceMeters: roundedDist,
      accuracyMeters: Number(accuracy.toFixed(1)),
      nonce: crypto.randomUUID(),
      expiresAt: serverNowMs + 120_000,
    });

    res.json({
      verified: true,
      message: 'Location Verified. You are within the permitted classroom area.',
      distanceMeters: roundedDist,
      allowedRadiusMeters: allowedRadius,
      accuracyMeters: Number(accuracy.toFixed(1)),
      verifiedAtMs: serverNowMs,
      locationToken,
    });
  });

  app.post('/api/attendance/mark', requireFirebaseAuth, rateLimit(20, 60_000), async (req: AuthRequest, res) => {
    const uid = req.user!.uid;
    const rawToken = req.rawToken!;
    const { locationToken, faceReceipt, clientStudentId } = req.body as {
      locationToken?: string;
      faceReceipt?: string;
      clientStudentId?: string;
    };

    if (!locationToken) {
      res.status(400).json({ marked: false, error: 'Location verification token is required.' });
      return;
    }

    if (!faceReceipt) {
      res.status(400).json({
        marked: false,
        failedStage: 'FACE_VERIFICATION_REQUIRED',
        error: 'Face authentication is required after QR and GPS verification before marking attendance.',
      });
      return;
    }

    const loc = verifySignedToken<{
      type: string;
      uid: string;
      studentId: string;
      sessionId: string;
      qrSessionId: string;
      classId: string;
      subjectId: string;
      classroomId: string;
      distanceMeters: number;
      accuracyMeters: number;
      nonce: string;
      expiresAt: number;
    }>(locationToken);

    if (!loc || loc.type !== 'LOCATION_VERIFIED' || loc.uid !== uid) {
      res.status(403).json({
        marked: false,
        failedStage: 'QR_OR_LOCATION_EXPIRED',
        error: 'QR Code Expired. Please scan the newly generated classroom QR.',
      });
      return;
    }

    const face = verifySignedToken<{
      type: string;
      uid: string;
      studentId: string;
      sessionId: string;
      classroomId: string;
      challengeId: string;
      similarityScore: number;
      nonce: string;
      expiresAt: number;
    }>(faceReceipt);

    if (
      !face ||
      face.type !== 'ATTENDANCE_RECEIPT' ||
      face.uid !== uid ||
      face.studentId !== loc.studentId ||
      face.sessionId !== loc.sessionId ||
      face.classroomId !== loc.classroomId
    ) {
      res.status(403).json({
        marked: false,
        failedStage: 'FACE_RECEIPT_INVALID',
        error: 'Face verification token is invalid, expired, or does not match this QR session. Please scan again.',
      });
      return;
    }

    const roles = await resolveCallerRoleIds(uid, req.user!.email, rawToken);
    if (!roles.studentId || roles.studentId !== loc.studentId) {
      res.status(403).json({
        marked: false,
        failedStage: 'IDENTITY_MISMATCH',
        error: 'Authenticated student identity does not match verification token.',
      });
      return;
    }
    if (clientStudentId && clientStudentId !== roles.studentId) {
      res.status(403).json({
        marked: false,
        failedStage: 'PROXY_ATTEMPT_BLOCKED',
        error: 'Cannot mark attendance on behalf of another student account.',
      });
      return;
    }

    if (usedTokenNonces.has(loc.nonce) || usedTokenNonces.has(face.nonce)) {
      res.status(409).json({
        marked: false,
        failedStage: 'TOKEN_REPLAY',
        error: 'You have already marked attendance for this lecture.',
      });
      return;
    }

    const mutexKey = `${loc.sessionId}_${roles.studentId}`;
    if (inFlightAttendanceMarks.has(mutexKey)) {
      res.status(409).json({
        marked: false,
        failedStage: 'CONCURRENT_REQUEST',
        error: 'Attendance marking is already in progress for this lecture.',
      });
      return;
    }
    inFlightAttendanceMarks.add(mutexKey);

    try {
      const [qrDoc, sesDoc] = await Promise.all([
        fsGetDoc(`qr_sessions/${loc.qrSessionId}`, rawToken),
        fsGetDoc(`attendance_sessions/${loc.sessionId}`, rawToken),
      ]);
      const serverNowMs = Date.now();
      if (!qrDoc || readFsBool(qrDoc, 'isActive') !== true || serverNowMs > loc.expiresAt) {
        await writeVerificationLogBestEffort(rawToken, {
          studentId: roles.studentId,
          uid,
          sessionId: loc.sessionId,
          qrStatus: 'EXPIRED',
          locationStatus: 'PASSED',
          distanceMeters: loc.distanceMeters,
          gpsAccuracyMeters: loc.accuracyMeters,
          livenessStatus: 'PASSED',
          faceMatchStatus: 'PASSED',
          similarityScore: face.similarityScore,
          verificationType: 'ATTENDANCE_MARK',
          result: 'FAILED',
          failureReason: 'QR was revoked or verification window expired before attendance could be committed.',
        });
        res.status(403).json({
          marked: false,
          failedStage: 'QR_EXPIRED',
          error: 'QR Code Expired. Please scan the newly generated classroom QR.',
        });
        return;
      }
      if (!sesDoc || readFsString(sesDoc, 'status') !== 'OPEN') {
        res.status(403).json({
          marked: false,
          failedStage: 'SESSION_CLOSED',
          error: 'This attendance session has been closed by faculty.',
        });
        return;
      }

      const recordId = `${loc.sessionId}_${roles.studentId}`;
      const receiptNonce = crypto.randomBytes(12).toString('hex');
      const receiptCanonical = [
        'QR_GPS_FACE_RECEIPT',
        uid,
        roles.studentId,
        loc.sessionId,
        loc.qrSessionId,
        loc.distanceMeters,
        loc.accuracyMeters,
        face.similarityScore,
        receiptNonce,
        serverNowMs,
      ].join('|');
      const receiptHmac = crypto
        .createHmac('sha256', getTokenSecret())
        .update(receiptCanonical)
        .digest('base64url');
      // Compact 85-char HMAC-SHA256 receipt — always passes firestore.rules (16 <= size <= 512)
      const verificationReceipt = `v1.${serverNowMs}.${receiptNonce}.${receiptHmac}`;

      const commitRes = await fsCommit(
        [
          {
            update: {
              name: makeDocName(`attendance_records/${recordId}`),
              fields: toFsFields({
                studentId: roles.studentId,
                uid,
                sessionId: loc.sessionId,
                classId: loc.classId,
                subjectId: loc.subjectId,
                status: 'PRESENT',
                verificationStatus: 'VERIFIED',
                qrSessionId: loc.qrSessionId,
                locationVerified: true,
                distanceFromClassroomMeters: Math.max(0, Number(loc.distanceMeters.toFixed(2))),
                gpsAccuracyMeters: Math.max(0, Number(loc.accuracyMeters.toFixed(2))),
                verificationReceipt,
              }),
            },
            updateTransforms: [
              { fieldPath: 'markedAt', setToServerValue: 'REQUEST_TIME' },
              { fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' },
            ],
            currentDocument: { exists: false },
          },
        ],
        rawToken,
      );

      if (!commitRes.ok) {
        if (commitRes.alreadyExists) {
          res.status(409).json({
            marked: false,
            alreadyMarked: true,
            failedStage: 'ALREADY_MARKED',
            error: 'You have already marked attendance for this lecture.',
          });
          return;
        }
        console.error('[attendance/mark] fsCommit failed:', commitRes.status, commitRes.error);
        res.status(commitRes.status === 403 ? 403 : 500).json({
          marked: false,
          failedStage: 'ATTENDANCE_MARK_FAILED',
          error:
            commitRes.status === 403
              ? 'Attendance could not be saved because the session closed, QR expired, or your student enrollment changed. Please scan the latest QR and try again.'
              : 'Could not record attendance. Please try again.',
        });
        return;
      }

      usedTokenNonces.add(loc.nonce);
      usedTokenNonces.add(face.nonce);

      await writeVerificationLogBestEffort(rawToken, {
        studentId: roles.studentId,
        uid,
        sessionId: loc.sessionId,
        qrStatus: 'PASSED',
        locationStatus: 'PASSED',
        distanceMeters: loc.distanceMeters,
        gpsAccuracyMeters: loc.accuracyMeters,
        livenessStatus: 'PASSED',
        faceMatchStatus: 'PASSED',
        similarityScore: face.similarityScore,
        verificationType: 'ATTENDANCE_MARK',
        result: 'SUCCESS',
      });

      const serverTime = getKolkataTimeInfo();
      res.json({
        marked: true,
        message: 'Attendance Successfully Marked!',
        recordId,
        sessionId: loc.sessionId,
        subjectId: loc.subjectId,
        classId: loc.classId,
        distanceMeters: loc.distanceMeters,
        accuracyMeters: loc.accuracyMeters,
        similarityScore: face.similarityScore,
        verificationStatus: 'VERIFIED',
        markedAtIso: serverTime.iso,
        date: serverTime.date,
        time: serverTime.timeWithSeconds,
      });
    } finally {
      inFlightAttendanceMarks.delete(mutexKey);
    }
  });

  // Student history & percentage endpoints
  app.get('/api/student/attendance/history', requireFirebaseAuth, async (req: AuthRequest, res) => {
    const uid = req.user!.uid;
    const rawToken = req.rawToken!;
    const roles = await resolveCallerRoleIds(uid, req.user!.email, rawToken);
    if (!roles.studentId) {
      res.status(403).json({ error: 'Registered student account required.' });
      return;
    }
    const [recDocs, sesDocs] = await Promise.all([
      fsRunQuery('attendance_records', 'uid', uid, rawToken, 200),
      roles.studentClassId ? fsRunQuery('attendance_sessions', 'classId', roles.studentClassId, rawToken, 200) : Promise.resolve([]),
    ]);
    res.json({
      studentId: roles.studentId,
      records: recDocs.map(decodeFsDoc),
      sessions: sesDocs.map(decodeFsDoc),
    });
  });

  app.get('/api/student/attendance/percentage', requireFirebaseAuth, async (req: AuthRequest, res) => {
    const uid = req.user!.uid;
    const rawToken = req.rawToken!;
    const roles = await resolveCallerRoleIds(uid, req.user!.email, rawToken);
    if (!roles.studentId || !roles.studentClassId) {
      res.status(403).json({ error: 'Registered student account required.' });
      return;
    }
    const [recDocs, sesDocs] = await Promise.all([
      fsRunQuery('attendance_records', 'uid', uid, rawToken, 200),
      fsRunQuery('attendance_sessions', 'classId', roles.studentClassId, rawToken, 200),
    ]);
    const records = recDocs.map(decodeFsDoc);
    const sessions = sesDocs.map(decodeFsDoc).filter((s) => s.status !== 'CANCELLED');
    const bySubject = new Map<string, { subjectId: string; total: number; present: number }>();
    for (const s of sessions) {
      const subId = String(s.subjectId || '');
      if (!bySubject.has(subId)) bySubject.set(subId, { subjectId: subId, total: 0, present: 0 });
      bySubject.get(subId)!.total += 1;
    }
    for (const r of records) {
      if (r.status !== 'PRESENT') continue;
      const subId = String(r.subjectId || '');
      if (bySubject.has(subId)) bySubject.get(subId)!.present += 1;
    }
    const totalConducted = sessions.length;
    const totalAttended = records.filter((r) => r.status === 'PRESENT').length;
    res.json({
      totalConducted,
      classesAttended: totalAttended,
      classesMissed: Math.max(0, totalConducted - totalAttended),
      overallPercentage: totalConducted > 0 ? Math.round((totalAttended / totalConducted) * 100) : 0,
      subjectWise: Array.from(bySubject.values()).map((item) => ({
        ...item,
        missed: Math.max(0, item.total - item.present),
        percentage: item.total > 0 ? Math.round((item.present / item.total) * 100) : 0,
      })),
    });
  });

  // =========================================================================
  // MODULE 8 & 10: ADMIN CLASSROOMS / GEOFENCE / REPORTS / LOGS
  // =========================================================================

  app.post('/api/admin/classrooms', requireFirebaseAuth, async (req: AuthRequest, res) => {
    const isAdminUser = await verifyCallerIsAdmin(req.user!.uid, req.user!.email, req.rawToken!);
    if (!isAdminUser) {
      res.status(403).json({ error: 'Administrator privileges required.' });
      return;
    }
    const {
      roomName,
      buildingName,
      floor,
      departmentId,
      classId,
      latitude,
      longitude,
      allowedRadiusMeters,
      maxGpsAccuracyMeters,
    } = req.body as Record<string, unknown>;

    const cleanRoom = String(roomName || '').trim().toUpperCase();
    const lat = Number(latitude);
    const lng = Number(longitude);
    const radius = Number(allowedRadiusMeters ?? 50);
    const maxAcc = Number(maxGpsAccuracyMeters ?? 50);
    if (!cleanRoom || !Number.isFinite(lat) || lat < -90 || lat > 90 || !Number.isFinite(lng) || lng < -180 || lng > 180) {
      res.status(400).json({ error: 'Valid roomName, latitude (-90..90), and longitude (-180..180) are required.' });
      return;
    }
    if (!Number.isFinite(radius) || radius < 5 || radius > 2000) {
      res.status(400).json({ error: 'Allowed geofence radius must be between 5 and 2000 metres.' });
      return;
    }
    const id = `room_${cleanRoom.replace(/[^A-Z0-9_-]/g, '_')}`;
    const commitRes = await fsCommit(
      [
        {
          update: {
            name: makeDocName(`classrooms/${id}`),
            fields: toFsFields({
              roomName: cleanRoom,
              buildingName: String(buildingName || '').trim(),
              floor: String(floor || 'Ground Floor').trim(),
              departmentId: departmentId ? String(departmentId) : undefined,
              classId: classId ? String(classId) : undefined,
              latitude: Number(lat.toFixed(6)),
              longitude: Number(lng.toFixed(6)),
              allowedRadiusMeters: radius,
              maxGpsAccuracyMeters: maxAcc,
              status: 'ACTIVE',
            }),
          },
          updateTransforms: [
            { fieldPath: 'createdAt', setToServerValue: 'REQUEST_TIME' },
            { fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' },
          ],
          currentDocument: { exists: false },
        },
      ],
      req.rawToken!,
    );
    if (!commitRes.ok) {
      res.status(commitRes.alreadyExists ? 409 : 500).json({
        error: commitRes.alreadyExists ? `Classroom ${cleanRoom} already exists.` : 'Failed to create classroom.',
      });
      return;
    }
    res.status(201).json({ id, roomName: cleanRoom, latitude: lat, longitude: lng, allowedRadiusMeters: radius });
  });

  app.put('/api/admin/classrooms/:id/geofence', requireFirebaseAuth, async (req: AuthRequest, res) => {
    const isAdminUser = await verifyCallerIsAdmin(req.user!.uid, req.user!.email, req.rawToken!);
    if (!isAdminUser) {
      res.status(403).json({ error: 'Administrator privileges required.' });
      return;
    }
    const classroomId = req.params.id;
    if (!safeId(classroomId)) {
      res.status(400).json({ error: 'Invalid classroom ID.' });
      return;
    }
    const { latitude, longitude, allowedRadiusMeters, maxGpsAccuracyMeters } = req.body as Record<string, unknown>;
    const lat = Number(latitude);
    const lng = Number(longitude);
    const radius = Number(allowedRadiusMeters);
    const maxAcc = Number(maxGpsAccuracyMeters ?? 50);
    if (!Number.isFinite(lat) || lat < -90 || lat > 90 || !Number.isFinite(lng) || lng < -180 || lng > 180) {
      res.status(400).json({ error: 'Valid latitude and longitude are required.' });
      return;
    }
    if (!Number.isFinite(radius) || radius < 5 || radius > 2000) {
      res.status(400).json({ error: 'Allowed geofence radius must be between 5 and 2000 metres.' });
      return;
    }
    const existing = await fsGetDoc(`classrooms/${classroomId}`, req.rawToken!);
    if (!existing) {
      res.status(404).json({ error: 'Classroom not found.' });
      return;
    }
    const commitRes = await fsCommit(
      [
        {
          update: {
            name: makeDocName(`classrooms/${classroomId}`),
            fields: toFsFields({
              latitude: Number(lat.toFixed(6)),
              longitude: Number(lng.toFixed(6)),
              allowedRadiusMeters: radius,
              maxGpsAccuracyMeters: maxAcc,
            }),
          },
          updateMask: { fieldPaths: ['latitude', 'longitude', 'allowedRadiusMeters', 'maxGpsAccuracyMeters'] },
          updateTransforms: [{ fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' }],
        },
      ],
      req.rawToken!,
    );
    if (!commitRes.ok) {
      res.status(500).json({ error: 'Failed to update classroom geofence.' });
      return;
    }
    res.json({ ok: true, id: classroomId, latitude: lat, longitude: lng, allowedRadiusMeters: radius, maxGpsAccuracyMeters: maxAcc });
  });

  app.get('/api/admin/attendance/reports', requireFirebaseAuth, async (req: AuthRequest, res) => {
    const isAdminUser = await verifyCallerIsAdmin(req.user!.uid, req.user!.email, req.rawToken!);
    if (!isAdminUser) {
      res.status(403).json({ error: 'Administrator privileges required.' });
      return;
    }
    const [recDocs, sesDocs] = await Promise.all([
      fsListCollection('attendance_records', req.rawToken!, 300),
      fsListCollection('attendance_sessions', req.rawToken!, 200),
    ]);
    res.json({
      records: recDocs.map(decodeFsDoc),
      sessions: sesDocs.map(decodeFsDoc),
    });
  });

  app.get('/api/admin/verification-logs', requireFirebaseAuth, async (req: AuthRequest, res) => {
    const isAdminUser = await verifyCallerIsAdmin(req.user!.uid, req.user!.email, req.rawToken!);
    if (!isAdminUser) {
      res.status(403).json({ error: 'Administrator privileges required.' });
      return;
    }
    const logDocs = await fsListCollection('verification_logs', req.rawToken!, 200);
    res.json({ logs: logDocs.map(decodeFsDoc) });
  });

  // =========================================================================
  // PRESERVED BIOMETRIC LIVENESS & 1:1 FACE MATCH ENDPOINTS
  // =========================================================================

  app.post('/api/liveness/start', requireFirebaseAuth, rateLimit(25, 60_000), async (req: AuthRequest, res) => {
    if (req.rawToken) await syncSecurityThresholdsFromFirestore(req.rawToken);
    const uid = req.user!.uid;
    const { studentId, sessionId, classroomId } = req.body as {
      studentId?: string;
      sessionId?: string;
      classroomId?: string;
    };
    if (!studentId || !sessionId || !classroomId) {
      res.status(400).json({ error: 'Student, session, and classroom IDs are required.' });
      return;
    }
    const challengeId = `chl_${crypto.randomUUID()}`;
    const sequence = shuffleChallenges();
    const issuedAt = Date.now();
    const expiresAt = issuedAt + 90_000;
    activeChallenges.set(challengeId, {
      challengeId, uid, studentId, sessionId, classroomId, sequence, issuedAt, expiresAt, consumed: false,
    });
    const challengeToken = signVerificationToken({
      type: 'LIVENESS_CHALLENGE', challengeId, uid, studentId, sessionId, classroomId, sequence, issuedAt, expiresAt,
    });
    res.json({ challengeId, challengeToken, sequence, expiresAt, padThresholds: configurablePadThresholds });
  });

  app.post('/api/liveness/verify', requireFirebaseAuth, rateLimit(20, 60_000), async (req: AuthRequest, res) => {
    if (req.rawToken) await syncSecurityThresholdsFromFirestore(req.rawToken);
    const uid = req.user!.uid;
    const {
      challengeId, challengeToken, studentId, sessionId, classroomId, stepResults,
      maxFacesDetected, averageQualityScore, temporalMotionScore, depthParallaxScore,
    } = req.body as {
      challengeId?: string;
      challengeToken?: string;
      studentId?: string;
      sessionId?: string;
      classroomId?: string;
      stepResults?: Array<{ challenge: string; startedAt: number; completedAt: number; metrics?: { earMin?: number; earMax?: number; yawPeak?: number } }>;
      maxFacesDetected?: number;
      averageQualityScore?: number;
      temporalMotionScore?: number;
      depthParallaxScore?: number;
    };

    if (!challengeId || !studentId || !sessionId || !classroomId || !Array.isArray(stepResults)) {
      res.status(400).json({ error: 'Incomplete liveness verification payload.' });
      return;
    }
    let challenge = activeChallenges.get(challengeId);
    if (!challenge && challengeToken) {
      const dec = verifySignedToken<{
        type: string; challengeId: string; uid: string; studentId: string; sessionId: string; classroomId: string;
        sequence: Array<'BLINK_EYES' | 'TURN_LEFT' | 'TURN_RIGHT' | 'LOOK_STRAIGHT'>; issuedAt: number; expiresAt: number;
      }>(challengeToken);
      if (dec && dec.type === 'LIVENESS_CHALLENGE' && dec.challengeId === challengeId) {
        challenge = { ...dec, consumed: usedTokenNonces.has(challengeId) };
      }
    }
    if (!challenge || challenge.consumed || usedTokenNonces.has(challengeId) || Date.now() > challenge.expiresAt) {
      res.status(403).json({ verified: false, error: 'Liveness challenge invalid, used, or expired.' });
      return;
    }
    if (challenge.uid !== uid || challenge.studentId !== studentId || challenge.sessionId !== sessionId || challenge.classroomId !== classroomId) {
      res.status(403).json({ verified: false, error: 'Challenge binding mismatch.' });
      return;
    }
    challenge.consumed = true;
    usedTokenNonces.add(challengeId);

    if (maxFacesDetected !== 1 || stepResults.length !== challenge.sequence.length) {
      res.status(403).json({ verified: false, failedStage: 'LIVENESS_FAILED', error: 'Single face must complete all challenges.' });
      return;
    }
    if (
      typeof averageQualityScore !== 'number' || averageQualityScore < configurablePadThresholds.minQualityScore ||
      typeof temporalMotionScore !== 'number' || temporalMotionScore < configurablePadThresholds.minTemporalVariance ||
      typeof depthParallaxScore !== 'number' || depthParallaxScore < configurablePadThresholds.minDepthParallax
    ) {
      res.status(403).json({ verified: false, failedStage: 'PRESENTATION_ATTACK_SUSPECTED', error: 'Liveness anti-spoofing check failed.' });
      return;
    }

    const livenessToken = signVerificationToken({
      type: 'LIVENESS_VERIFIED', uid, studentId, sessionId, classroomId, challengeId, nonce: crypto.randomUUID(), expiresAt: Date.now() + 120_000,
    });
    res.json({ verified: true, livenessToken, challengeId, expiresAt: Date.now() + 120_000 });
  });

  app.post('/api/face/encrypt-template', requireFirebaseAuth, rateLimit(20, 60_000), (req: AuthRequest, res) => {
    const { embedding, consentAccepted, sampleCount } = req.body as {
      embedding?: number[]; consentAccepted?: boolean; sampleCount?: number;
    };
    if (consentAccepted !== true) {
      res.status(400).json({ error: 'Explicit biometric consent is required before enrollment.' });
      return;
    }
    if (!Array.isArray(embedding) || embedding.length < 64 || embedding.length > 1024 || typeof sampleCount !== 'number' || sampleCount < 3) {
      res.status(400).json({ error: 'Valid normalized facial embedding vector with at least 3 samples is required.' });
      return;
    }
    if (!embedding.every((v) => typeof v === 'number' && Number.isFinite(v))) {
      res.status(400).json({ error: 'Embedding vector contains invalid numbers.' });
      return;
    }
    res.json({ ...encryptEmbedding(embedding), modelVersion: 'mediapipe-arcface-hybrid-v1.0' });
  });

  app.post('/api/face/verify', requireFirebaseAuth, rateLimit(15, 60_000), async (req: AuthRequest, res) => {
    if (req.rawToken) await syncSecurityThresholdsFromFirestore(req.rawToken);
    const uid = req.user!.uid;
    const { studentId, session, livenessToken, liveEmbedding, storedTemplate } = req.body as {
      studentId?: string;
      session?: { id: string; classroomId: string; sessionDate: string; startTime: string; endTime: string; status: string };
      livenessToken?: string;
      liveEmbedding?: number[];
      storedTemplate?: { encryptedEmbedding: string; iv: string; authTag: string; modelVersion: string };
    };
    if (!studentId || !session || !livenessToken || !Array.isArray(liveEmbedding) || !storedTemplate) {
      res.status(400).json({ error: 'Missing required face verification data.' });
      return;
    }
    const decodedLiveness = verifySignedToken<{
      type: string; uid: string; studentId: string; sessionId: string; classroomId: string; challengeId: string; nonce: string; expiresAt: number;
    }>(livenessToken);
    if (!decodedLiveness || decodedLiveness.type !== 'LIVENESS_VERIFIED' || decodedLiveness.uid !== uid || decodedLiveness.studentId !== studentId) {
      res.status(403).json({ verified: false, failedStage: 'LIVENESS_TOKEN_INVALID', error: 'Liveness verification token is invalid or expired.' });
      return;
    }
    if (usedTokenNonces.has(decodedLiveness.nonce)) {
      res.status(403).json({ verified: false, failedStage: 'TOKEN_REUSE_BLOCKED', error: 'Verification token already consumed.' });
      return;
    }
    usedTokenNonces.add(decodedLiveness.nonce);

    let registeredEmbedding: number[];
    try {
      registeredEmbedding = decryptEmbedding(storedTemplate.encryptedEmbedding, storedTemplate.iv, storedTemplate.authTag);
    } catch {
      res.status(400).json({ verified: false, failedStage: 'TEMPLATE_DECRYPT_ERROR', error: 'Biometric template could not be decrypted.' });
      return;
    }
    const similarityScore = Number(cosineSimilarity(liveEmbedding, registeredEmbedding).toFixed(4));
    const verifiedAt = getKolkataTimeInfo().iso;
    if (similarityScore < configurableFaceThreshold) {
      res.status(403).json({
        verified: false,
        similarityScore,
        threshold: configurableFaceThreshold,
        modelVersion: storedTemplate.modelVersion,
        verifiedAt,
        failedStage: 'FACE_MISMATCH',
        error: `Face verification failed (similarity ${similarityScore.toFixed(2)} below threshold ${configurableFaceThreshold.toFixed(2)}).`,
      });
      return;
    }
    const verificationReceipt = signVerificationToken({
      type: 'ATTENDANCE_RECEIPT', uid, studentId, sessionId: session.id, classroomId: session.classroomId, challengeId: decodedLiveness.challengeId, similarityScore, nonce: crypto.randomUUID(), expiresAt: Date.now() + 60_000,
    });
    res.json({ verified: true, similarityScore, threshold: configurableFaceThreshold, modelVersion: storedTemplate.modelVersion, verifiedAt, verificationReceipt });
  });

  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API route not found.' });
  });

  // Ensure unexpected Express errors always return JSON instead of HTML/plain text
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const message = err instanceof Error ? err.message : 'Internal server error.';
    if (!res.headersSent) {
      res.status(500).json({ error: message });
    }
  });

  return app;
}

const serverlessApp = createApiApp();

type VercelRequest = IncomingMessage & {
  url?: string;
  body?: unknown;
  _body?: boolean;
};

export default function handler(req: VercelRequest, res: ServerResponse): void {
  try {
    const rawUrl = req.url || '/';
    const parsed = new URL(rawUrl, 'http://localhost');
    const pathParam = parsed.searchParams.get('__path');
    if (pathParam !== null && (parsed.pathname === '/api/index' || parsed.pathname === '/api')) {
      parsed.searchParams.delete('__path');
      const cleanPath = pathParam.replace(/^\/+/, '');
      const qs = parsed.searchParams.toString();
      req.url = `/api/${cleanPath}${qs ? `?${qs}` : ''}`;
    } else if (!parsed.pathname.startsWith('/api')) {
      req.url = `/api${parsed.pathname.startsWith('/') ? '' : '/'}${parsed.pathname}${parsed.search}`;
    }

    // If Vercel's Node runtime already parsed JSON into req.body, tell body-parser not to re-read the stream
    if (req.body !== undefined && req._body === undefined) {
      req._body = true;
    }

    serverlessApp(req as Request, res as Response);
  } catch (err) {
    if (!res.headersSent) {
      res.statusCode = 500;
      res.setHeader('Content-Type', 'application/json');
      res.end(
        JSON.stringify({
          error: err instanceof Error ? err.message : 'Unexpected serverless API error.',
        }),
      );
    }
  }
}
