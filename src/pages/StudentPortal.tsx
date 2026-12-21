import { useEffect, useMemo, useState } from 'react';
import {
  collection,
  doc,
  limit,
  onSnapshot,
  query,
  where,
} from 'firebase/firestore';
import {
  AlertTriangle,
  Ban,
  BookOpen,
  CalendarClock,
  CheckCircle2,
  Clock,
  Loader2,
  QrCode,
  ScanFace,
  ShieldCheck,
} from 'lucide-react';
import { AttendanceVerificationFlow } from '../components/AttendanceVerificationFlow';
import { BiometricEnrollmentModal } from '../components/BiometricEnrollmentModal';
import { StudentAuthCard } from '../components/StudentAuthCard';
import { useAuth } from '../context/AuthContext';
import { db, isUsnStudentEmail } from '../lib/firebase';
import type {
  AttendanceRecord,
  ClassSection,
  Classroom,
  Department,
  StudentRecord,
  SubjectRecord,
  TimetableSlot,
} from '../types/attendance';

const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

export function StudentPortal() {
  const {
    user,
    studentProfile,
    serverTime,
    activateStudentSession,
    refreshProfile,
    logout,
  } = useAuth();

  const [liveStudent, setLiveStudent] = useState<StudentRecord | null>(studentProfile);
  const [studentDeleted, setStudentDeleted] = useState(false);
  const [departments, setDepartments] = useState<Department[]>([]);
  const [classes, setClasses] = useState<ClassSection[]>([]);
  const [classrooms, setClassrooms] = useState<Classroom[]>([]);
  const [subjects, setSubjects] = useState<SubjectRecord[]>([]);
  const [timetable, setTimetable] = useState<TimetableSlot[]>([]);
  const [records, setRecords] = useState<AttendanceRecord[]>([]);
  const [loadingData, setLoadingData] = useState(true);

  const [showEnrollModal, setShowEnrollModal] = useState(false);
  const [showScanner, setShowScanner] = useState(false);
  const [urlQrToken, setUrlQrToken] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    setLiveStudent(studentProfile);
    setStudentDeleted(false);
  }, [studentProfile]);

  // Capture shared QR link token once if student opened a QR URL directly
  useEffect(() => {
    try {
      const params = new URLSearchParams(window.location.search);
      const token = params.get('qr') || params.get('token');
      if (token && token.trim().length >= 16) {
        setUrlQrToken(token.trim());
        setShowScanner(true);
        const cleanUrl = window.location.pathname;
        window.history.replaceState({}, '', cleanUrl);
      }
    } catch {
      // ignore URL parsing errors
    }
  }, []);

  // Real-time Firestore sync for the signed-in student's profile & class data
  useEffect(() => {
    if (!user || !studentProfile) {
      setLoadingData(false);
      return;
    }

    setLoadingData(true);
    let active = true;
    const unsubs: (() => void)[] = [];

    unsubs.push(
      onSnapshot(
        doc(db, 'students', studentProfile.id),
        (snap) => {
          if (!active) return;
          if (snap.exists()) {
            setStudentDeleted(false);
            setLiveStudent({ id: snap.id, ...(snap.data() as Omit<StudentRecord, 'id'>) });
          } else {
            setLiveStudent(null);
            setStudentDeleted(true);
            setLoadingData(false);
          }
        },
        () => {
          if (!active) return;
          setLiveStudent(null);
          setStudentDeleted(true);
          setLoadingData(false);
        },
      ),
    );

    unsubs.push(
      onSnapshot(
        query(collection(db, 'departments'), limit(100)),
        (snap) => {
          if (!active) return;
          setDepartments(snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<Department, 'id'>) })));
        },
        () => {},
      ),
    );

    unsubs.push(
      onSnapshot(
        query(collection(db, 'classes'), limit(100)),
        (snap) => {
          if (!active) return;
          setClasses(snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<ClassSection, 'id'>) })));
        },
        () => {},
      ),
    );

    unsubs.push(
      onSnapshot(
        query(collection(db, 'classrooms'), limit(100)),
        (snap) => {
          if (!active) return;
          setClassrooms(snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<Classroom, 'id'>) })));
        },
        () => {},
      ),
    );

    unsubs.push(
      onSnapshot(
        query(collection(db, 'subjects'), limit(200)),
        (snap) => {
          if (!active) return;
          setSubjects(snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<SubjectRecord, 'id'>) })));
        },
        () => {},
      ),
    );

    unsubs.push(
      onSnapshot(
        query(collection(db, 'timetable'), limit(300)),
        (snap) => {
          if (!active) return;
          setTimetable(snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<TimetableSlot, 'id'>) })));
        },
        () => {},
      ),
    );

    unsubs.push(
      onSnapshot(
        query(collection(db, 'attendance_records'), where('uid', '==', user.uid), limit(300)),
        (snap) => {
          if (!active) return;
          setRecords(snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<AttendanceRecord, 'id'>) })));
          setLoadingData(false);
        },
        () => {
          if (active) setLoadingData(false);
        },
      ),
    );

    return () => {
      active = false;
      unsubs.forEach((u) => u());
    };
  }, [user, studentProfile]);

  const activeStu = studentDeleted ? null : liveStudent || studentProfile;

  const classInfo = useMemo(
    () => classes.find((c) => c.id === activeStu?.classId),
    [classes, activeStu?.classId],
  );
  const deptInfo = useMemo(
    () => departments.find((d) => d.id === activeStu?.departmentId),
    [departments, activeStu?.departmentId],
  );

  const mySubjects = useMemo(
    () => subjects.filter((s) => s.classId === activeStu?.classId),
    [subjects, activeStu?.classId],
  );

  const myTimetable = useMemo(
    () =>
      timetable
        .filter((t) => t.classId === activeStu?.classId)
        .sort((a, b) => a.dayOfWeek - b.dayOfWeek || a.startTime.localeCompare(b.startTime)),
    [timetable, activeStu?.classId],
  );

  const todayDow = serverTime?.dayOfWeek ?? new Date().getDay();
  const todaysSlots = useMemo(
    () => myTimetable.filter((t) => t.dayOfWeek === todayDow),
    [myTimetable, todayDow],
  );

  const subMap = useMemo(() => new Map(subjects.map((s) => [s.id, s])), [subjects]);
  const roomMap = useMemo(() => new Map(classrooms.map((r) => [r.id, r])), [classrooms]);

  const summary = useMemo(() => {
    const present = records.filter((r) => r.status === 'PRESENT').length;
    const excused = records.filter((r) => r.status === 'EXCUSED').length;
    const absent = records.filter((r) => r.status === 'ABSENT').length;
    const total = present + excused + absent;
    const pct = total > 0 ? Math.round(((present + excused) / total) * 100) : 0;

    const perSubject = mySubjects.map((sub) => {
      const subRecs = records.filter((r) => r.subjectId === sub.id);
      const sp = subRecs.filter((r) => r.status === 'PRESENT' || r.status === 'EXCUSED').length;
      const st = subRecs.length;
      return {
        subject: sub,
        attended: sp,
        total: st,
        percentage: st > 0 ? Math.round((sp / st) * 100) : 0,
      };
    });

    return { present, excused, absent, total, pct, perSubject };
  }, [records, mySubjects]);

  if (!user) return null;

  // Immediate lockout if Admin deletes the student record or unlinks a USN login
  if (studentDeleted || (!activeStu && isUsnStudentEmail(user.email))) {
    return (
      <div className="max-w-lg mx-auto py-12">
        <div className="rounded-2xl bg-[#111C33] border border-rose-500/40 p-6 sm:p-8 text-center space-y-4">
          <Ban className="w-12 h-12 text-rose-400 mx-auto" />
          <h2 className="text-xl font-bold text-white">Student Account Unavailable</h2>
          <p className="text-sm text-slate-300 leading-relaxed">
            Your student record is not linked or was removed by the administrator. Please contact your college office to verify your USN and password.
          </p>
          <button
            type="button"
            onClick={() => void logout()}
            className="w-full min-h-[44px] px-4 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold transition-colors"
          >
            Return to Sign In
          </button>
        </div>
      </div>
    );
  }

  // Fallback for pre-existing verified email accounts not yet linked to an Admin-registered USN
  if (!activeStu) {
    return (
      <StudentAuthCard
        uid={user.uid}
        email={user.email || ''}
        onAuthenticated={(stu) => {
          setStudentDeleted(false);
          setLiveStudent(stu);
          activateStudentSession(stu);
        }}
        onSignOut={() => void logout()}
      />
    );
  }

  // Real-time restriction enforcement if Admin toggles student to INACTIVE
  if (activeStu.status !== 'ACTIVE') {
    return (
      <div className="max-w-lg mx-auto py-12">
        <div className="rounded-2xl bg-[#111C33] border border-rose-500/40 p-6 sm:p-8 text-center space-y-4">
          <Ban className="w-12 h-12 text-rose-400 mx-auto" />
          <h2 className="text-xl font-bold text-white">Account Restricted by Administrator</h2>
          <p className="text-sm text-slate-300 leading-relaxed">
            Your student profile (<span className="font-mono text-rose-300">{activeStu.usn}</span>) is currently restricted. You cannot scan QR codes or mark attendance until the administrator reactivates your account.
          </p>
          <button
            type="button"
            onClick={() => void logout()}
            className="w-full min-h-[44px] px-4 py-2.5 rounded-xl border border-slate-700 hover:bg-slate-800 text-slate-200 text-sm font-medium transition-colors"
          >
            Return to Sign In
          </button>
        </div>
      </div>
    );
  }

  if (loadingData) {
    return (
      <div className="py-24 flex flex-col items-center justify-center gap-3 text-sm text-slate-300">
        <Loader2 className="w-6 h-6 animate-spin text-blue-400" />
        <span>Loading your student dashboard...</span>
      </div>
    );
  }

  const isEnrolled = activeStu.enrollmentStatus === 'ENROLLED';

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="rounded-2xl bg-[#111C33] border border-slate-800 p-5 sm:p-6 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-blue-400 font-medium">
            <span className="font-mono">{activeStu.usn}</span>
            {deptInfo && (
              <>
                <span className="text-slate-600">·</span>
                <span className="text-slate-300">{deptInfo.departmentCode}</span>
              </>
            )}
            {classInfo && (
              <>
                <span className="text-slate-600">·</span>
                <span className="text-slate-300">
                  Y{classInfo.year} S{classInfo.semester} Sec {classInfo.section}
                </span>
              </>
            )}
            {serverTime && (
              <>
                <span className="text-slate-600">·</span>
                <span className="inline-flex items-center gap-1 text-slate-400 font-mono">
                  <Clock className="w-3.5 h-3.5 text-blue-400" />
                  {serverTime.timeWithSeconds} IST
                </span>
              </>
            )}
          </div>
          <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-white">
            Welcome, {activeStu.fullName}
          </h1>
          <p className="text-xs sm:text-sm text-slate-400">
            Scan your classroom QR code to mark attendance, check your live timetable, and monitor your subject-wise percentage.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => setShowEnrollModal(true)}
            className={`min-h-[44px] px-4 py-2 rounded-xl text-xs font-semibold inline-flex items-center gap-2 transition-colors ${
              isEnrolled
                ? 'border border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-200'
                : 'border border-amber-500/45 bg-amber-500/15 hover:bg-amber-500/25 text-amber-200'
            }`}
          >
            <ScanFace className="w-4 h-4" />
            {isEnrolled ? 'Update Face Biometric' : 'Enroll Face First'}
          </button>

          <button
            type="button"
            onClick={() => {
              setUrlQrToken(null);
              setShowScanner(true);
            }}
            className="min-h-[44px] px-5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold inline-flex items-center gap-2 transition-colors"
          >
            <QrCode className="w-4 h-4" />
            Scan Attendance QR
          </button>
        </div>
      </div>

      {notice && (
        <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/35 text-xs sm:text-sm text-emerald-200 flex items-center gap-2.5">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <p>{notice}</p>
        </div>
      )}

      {!isEnrolled && (
        <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/35 text-xs sm:text-sm text-amber-100 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <p>
              Face biometric enrollment is required before you can mark attendance. Complete the quick 3-angle capture once.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowEnrollModal(true)}
            className="shrink-0 min-h-[38px] px-4 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-bold"
          >
            Enroll Now
          </button>
        </div>
      )}

      {/* KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-2xl bg-[#111C33] border border-slate-800 p-5 space-y-1">
          <p className="text-xs text-slate-400">Overall Attendance</p>
          <p className="text-3xl font-bold text-white font-mono">{summary.pct}%</p>
          <p className="text-xs text-slate-400">
            {summary.present + summary.excused} of {summary.total} lectures
          </p>
        </div>

        <div className="rounded-2xl bg-[#111C33] border border-slate-800 p-5 space-y-1">
          <p className="text-xs text-slate-400">Present</p>
          <p className="text-3xl font-bold text-emerald-400 font-mono">{summary.present}</p>
          <p className="text-xs text-slate-400">{summary.excused} excused</p>
        </div>

        <div className="rounded-2xl bg-[#111C33] border border-slate-800 p-5 space-y-1">
          <p className="text-xs text-slate-400">Today&apos;s Lectures</p>
          <p className="text-3xl font-bold text-blue-400 font-mono">{todaysSlots.length}</p>
          <p className="text-xs text-slate-400">{DAYS[todayDow]}</p>
        </div>

        <div className="rounded-2xl bg-[#111C33] border border-slate-800 p-5 space-y-1">
          <p className="text-xs text-slate-400">Face Biometric</p>
          <p className={`text-lg font-bold flex items-center gap-1.5 pt-1 ${isEnrolled ? 'text-emerald-400' : 'text-amber-400'}`}>
            <ShieldCheck className="w-5 h-5" />
            {isEnrolled ? 'Enrolled' : 'Pending'}
          </p>
          <p className="text-xs text-slate-400">
            {isEnrolled ? 'Ready for verification' : 'Action required'}
          </p>
        </div>
      </div>

      {/* Subjects & Today's Schedule */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-2xl bg-[#111C33] border border-slate-800 p-5 space-y-4">
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            <BookOpen className="w-4 h-4 text-blue-400" />
            Subject-Wise Attendance
          </h2>
          {summary.perSubject.length === 0 ? (
            <p className="text-xs text-slate-400 py-6 text-center">
              No subjects assigned to your class yet.
            </p>
          ) : (
            <div className="space-y-3">
              {summary.perSubject.map(({ subject, attended, total, percentage }) => (
                <div
                  key={subject.id}
                  className="p-3.5 rounded-xl bg-[#0B1325] border border-slate-800 space-y-2"
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <div>
                      <p className="font-semibold text-white">{subject.subjectName}</p>
                      <p className="font-mono text-[11px] text-slate-400">{subject.subjectCode}</p>
                    </div>
                    <div className="text-right font-mono">
                      <p className="text-sm font-bold text-white">{percentage}%</p>
                      <p className="text-[11px] text-slate-400">
                        {attended}/{total}
                      </p>
                    </div>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                    <div
                      className={`h-full rounded-full ${
                        percentage >= 75 ? 'bg-emerald-500' : percentage >= 60 ? 'bg-amber-500' : 'bg-rose-500'
                      }`}
                      style={{ width: `${Math.min(100, Math.max(0, percentage))}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-2xl bg-[#111C33] border border-slate-800 p-5 space-y-4">
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            <CalendarClock className="w-4 h-4 text-blue-400" />
            Class Timetable
          </h2>
          {myTimetable.length === 0 ? (
            <p className="text-xs text-slate-400 py-6 text-center">
              No timetable periods scheduled for your class yet.
            </p>
          ) : (
            <div className="divide-y divide-slate-800 text-xs">
              {myTimetable.map((slot) => {
                const sub = subMap.get(slot.subjectId);
                const room = roomMap.get(slot.classroomId);
                const isToday = slot.dayOfWeek === todayDow;
                return (
                  <div
                    key={slot.id}
                    className={`py-3 flex items-center justify-between gap-3 ${
                      isToday ? 'text-white' : 'text-slate-300'
                    }`}
                  >
                    <div>
                      <p className="font-semibold">
                        {sub ? sub.subjectName : slot.subjectId}{' '}
                        {isToday && (
                          <span className="ml-1.5 text-[10px] font-medium text-blue-400">Today</span>
                        )}
                      </p>
                      <p className="text-[11px] text-slate-400">
                        {DAYS[slot.dayOfWeek]} · Room {room ? room.roomName : slot.classroomId}
                      </p>
                    </div>
                    <span className="font-mono text-[11px] text-slate-300 whitespace-nowrap">
                      {slot.startTime} – {slot.endTime}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Recent Attendance Records */}
      <div className="rounded-2xl bg-[#111C33] border border-slate-800 p-5 space-y-4">
        <h2 className="text-base font-semibold text-white">Recent Attendance History</h2>
        {records.length === 0 ? (
          <p className="text-xs text-slate-400 py-6 text-center">
            No attendance records yet. Scan your faculty&apos;s classroom QR to mark your first lecture.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-4 font-medium">Subject</th>
                  <th className="py-2 pr-4 font-medium">Status</th>
                  <th className="py-2 pr-4 font-medium">Verification</th>
                  <th className="py-2 font-medium">Distance</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {records.slice(0, 20).map((r) => {
                  const sub = subMap.get(r.subjectId);
                  return (
                    <tr key={r.id}>
                      <td className="py-2.5 pr-4 text-slate-200 font-medium">
                        {sub ? `${sub.subjectName} (${sub.subjectCode})` : r.subjectId}
                      </td>
                      <td className="py-2.5 pr-4">
                        <span
                          className={`font-semibold ${
                            r.status === 'PRESENT'
                              ? 'text-emerald-400'
                              : r.status === 'EXCUSED'
                                ? 'text-blue-400'
                                : 'text-rose-400'
                          }`}
                        >
                          {r.status}
                        </span>
                      </td>
                      <td className="py-2.5 pr-4 text-slate-400 font-mono text-[11px]">
                        {r.verificationStatus}
                      </td>
                      <td className="py-2.5 text-slate-400 font-mono text-[11px]">
                        {typeof r.distanceFromClassroomMeters === 'number'
                          ? `${r.distanceFromClassroomMeters.toFixed(1)}m`
                          : '—'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {showEnrollModal && (
        <BiometricEnrollmentModal
          student={activeStu}
          uid={user.uid}
          onClose={() => setShowEnrollModal(false)}
          onEnrolled={() => {
            setNotice('Face biometric enrolled successfully! You can now mark attendance.');
            void refreshProfile();
          }}
        />
      )}

      {showScanner && (
        <AttendanceVerificationFlow
          student={activeStu}
          initialQrToken={urlQrToken}
          onClose={() => {
            setShowScanner(false);
            setUrlQrToken(null);
          }}
          onAttendanceMarked={() => {
            setNotice('Attendance recorded successfully.');
            void refreshProfile();
          }}
        />
      )}
    </div>
  );
}
