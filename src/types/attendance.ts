export type UserRole = 'student' | 'faculty' | 'admin';

export interface Department {
  id: string;
  departmentName: string;
  departmentCode: string;
  status: 'ACTIVE' | 'INACTIVE';
  createdAt?: unknown;
}

export interface ClassSection {
  id: string;
  departmentId: string;
  year: number;
  semester: number;
  section: string;
  status: 'ACTIVE' | 'INACTIVE';
  createdAt?: unknown;
}

export interface AdminUser {
  id: string;
  uid: string;
  name: string;
  email: string;
  status: 'ACTIVE' | 'INACTIVE';
  createdAt?: unknown;
}

export interface AdminBootstrapSentinel {
  claimedByUid: string;
  claimedEmail: string;
  createdAt?: unknown;
}

export interface SystemSecurityConfig {
  faceSimilarityThreshold: number;
  minTemporalVariance: number;
  minDepthParallax: number;
  minQualityScore: number;
  qrValiditySeconds?: 10 | 30;
  maxGpsAccuracyMeters?: number;
  updatedBy?: string;
  updatedAt?: unknown;
}

export interface Classroom {
  id: string;
  roomName: string;
  buildingName?: string;
  floor: string;
  departmentId?: string;
  classId?: string;
  dimensions?: string;
  latitude: number;
  longitude: number;
  allowedRadiusMeters: number;
  maxGpsAccuracyMeters?: number;
  status: 'ACTIVE' | 'MAINTENANCE' | 'INACTIVE';
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface FacultyMember {
  id: string;
  uid?: string;
  facultyCode?: string;
  fullName: string;
  departmentId: string;
  status: 'ACTIVE' | 'INACTIVE';
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface StudentRecord {
  id: string;
  uid?: string;
  usn: string;
  fullName: string;
  departmentId: string;
  classId: string;
  status: 'ACTIVE' | 'INACTIVE';
  enrollmentStatus: 'NOT_ENROLLED' | 'ENROLLED' | 'REVOKED';
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface SubjectRecord {
  id: string;
  subjectName: string;
  subjectCode: string;
  facultyId: string;
  classId: string;
  createdAt?: unknown;
}

export interface TimetableSlot {
  id: string;
  subjectId: string;
  classroomId: string;
  facultyId: string;
  classId: string;
  dayOfWeek: number; // 0 = Sunday .. 6 = Saturday
  startTime: string; // HH:MM
  endTime: string;   // HH:MM
  createdAt?: unknown;
}

export interface FaceEmbeddingDoc {
  id: string;
  studentId: string;
  uid: string;
  encryptedEmbedding: string;
  iv: string;
  authTag: string;
  modelVersion: string;
  sampleCount: number;
  consentAccepted: boolean;
  consentTimestamp: unknown;
  enrollmentStatus: 'ENROLLED' | 'REVOKED';
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface AttendanceSession {
  id: string;
  timetableId?: string;
  subjectId: string;
  classroomId: string;
  facultyId: string;
  classId: string;
  sessionDate: string; // YYYY-MM-DD (Asia/Kolkata)
  startTime: string;   // HH:MM
  endTime: string;     // HH:MM
  status: 'OPEN' | 'CLOSED' | 'CANCELLED';
  activeQrId?: string;
  activeQrExpiresAt?: number;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface QrSessionDoc {
  id: string; // SHA-256 hex hash of opaque random QR token
  attendanceSessionId: string;
  tokenHash: string;
  facultyId: string;
  facultyUid: string;
  subjectId: string;
  classId: string;
  classroomId: string;
  validitySeconds: 10 | 30;
  createdAtMs: number;
  expiresAtMs: number;
  isActive: boolean;
  revokedAtMs?: number;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface AttendanceRecord {
  id: string;
  studentId: string;
  uid: string;
  sessionId: string;
  classId: string;
  subjectId: string;
  status: 'PRESENT' | 'ABSENT' | 'EXCUSED';
  verificationStatus: 'VERIFIED' | 'MANUAL_OVERRIDE' | 'REJECTED';
  qrSessionId?: string;
  locationVerified?: boolean;
  distanceFromClassroomMeters?: number;
  gpsAccuracyMeters?: number;
  verificationReceipt?: string;
  correctionReason?: string;
  correctedBy?: string;
  markedAt?: unknown;
  updatedAt?: unknown;
}

export interface VerificationLog {
  id: string;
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
  verificationType?: 'QR_SCAN' | 'GPS_GEOFENCE' | 'LIVENESS' | 'FACE_MATCH' | 'ATTENDANCE_MARK' | 'FULL_PIPELINE';
  result?: 'SUCCESS' | 'FAILED';
  failureReason?: string;
  createdAt?: unknown;
}

export interface AuditLog {
  id: string;
  actorUid: string;
  actorEmail?: string;
  action: string;
  entityType: string;
  entityId: string;
  reason: string;
  createdAt?: unknown;
}

export type LivenessChallengeType =
  | 'BLINK_EYES'
  | 'TURN_LEFT'
  | 'TURN_RIGHT'
  | 'LOOK_STRAIGHT';

export interface LivenessChallengeStepResult {
  challenge: LivenessChallengeType;
  startedAt: number;
  completedAt: number;
  metrics: {
    earMin?: number;
    earMax?: number;
    yawPeak?: number;
    depthParallaxRatio?: number;
    temporalVariance?: number;
    qualityScore?: number;
  };
}

export interface ServerTimeInfo {
  timezone: 'Asia/Kolkata';
  date: string;      // YYYY-MM-DD
  time: string;      // HH:MM
  timeWithSeconds: string;
  dayOfWeek: number;
  iso: string;
  epochMs?: number;
}

export interface GpsReading {
  latitude: number;
  longitude: number;
  accuracy: number;
  timestamp: number;
}
