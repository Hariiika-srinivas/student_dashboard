import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  ExternalLink,
  Loader2,
  LogOut,
  MailCheck,
  MapPin,
  QrCode,
  ScanFace,
  X,
} from 'lucide-react';
import { useState } from 'react';
import firebaseConfig from '../firebase-applet-config.json';
import { isUsnStudentEmail } from './lib/firebase';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ErrorBoundary } from './components/ErrorBoundary';
import { PortalAccessCard } from './components/PortalAccessCard';
import { StudentPortal } from './pages/StudentPortal';

function formatHeaderIdentity(email?: string | null, usn?: string | null): string {
  if (usn) return usn;
  if (!email) return '';
  if (isUsnStudentEmail(email)) {
    return email.split('@')[0].toUpperCase();
  }
  return email;
}

function AppShell() {
  const {
    user,
    authReady,
    loadingRole,
    studentProfile,
    signingIn,
    authError,
    authNotice,
    clearAuthError,
    loginWithUsn,
    resendVerification,
    refreshEmailVerification,
    logout,
  } = useAuth();

  const [checkingVerification, setCheckingVerification] = useState(false);

  const isUsnAccount = Boolean(user && isUsnStudentEmail(user.email));
  const needsEmailVerification = Boolean(user && !user.emailVerified && !isUsnAccount);

  return (
    <div className="min-h-screen bg-[#070D1A] text-slate-100 flex flex-col">
      {/* Top Bar */}
      <header className="sticky top-0 z-30 bg-[#070D1A]/90 backdrop-blur-md border-b border-slate-800/80">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-6">
          <div className="flex items-center gap-3 shrink-0">
            <a
              href="/"
              className="text-lg font-bold tracking-tight text-white whitespace-nowrap"
            >
              VeriCampus
            </a>
            <span className="hidden sm:inline-block h-4 w-px bg-slate-700" />
            <span className="hidden sm:inline-block text-xs font-medium text-blue-400 whitespace-nowrap">
              Student Portal
            </span>
          </div>

          <div className="hidden md:flex items-center gap-6 text-xs text-slate-400">
            <span className="whitespace-nowrap">QR Attendance</span>
            <span className="whitespace-nowrap">GPS Geofencing</span>
            <span className="whitespace-nowrap">Live Face Verification</span>
          </div>

          <div className="shrink-0 flex items-center gap-3">
            {user ? (
              <>
                <span className="hidden lg:inline-block text-xs text-slate-400 font-mono truncate max-w-[200px]">
                  {formatHeaderIdentity(user.email, studentProfile?.usn)}
                </span>
                <button
                  type="button"
                  onClick={() => void logout()}
                  className="min-h-[40px] px-4 py-2 rounded-xl border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium flex items-center gap-2 whitespace-nowrap transition-colors"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  Sign Out
                </button>
              </>
            ) : (
              <span className="text-xs text-slate-400 whitespace-nowrap">
                USN Login
              </span>
            )}
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 sm:py-8">
        {authError && (
          <div className="mb-6 p-4 rounded-xl bg-rose-500/10 border border-rose-500/35 text-xs sm:text-sm text-rose-200 flex items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <div className="space-y-2">
                <p>{authError}</p>
                {authError.includes('Authorized domains') && typeof window !== 'undefined' && (
                  <div className="flex flex-wrap items-center gap-2 pt-0.5">
                    <span className="px-2 py-1 rounded-lg bg-[#0B1325] border border-slate-700 font-mono text-[11px] text-slate-200">
                      {window.location.hostname}
                    </span>
                    <a
                      href={`https://console.firebase.google.com/project/${firebaseConfig.projectId}/authentication/settings`}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium transition-colors"
                    >
                      Open Firebase Authorized Domains
                      <ExternalLink className="w-3 h-3" />
                    </a>
                  </div>
                )}
                {authError.includes('Email/Password sign-in is not enabled') && (
                  <a
                    href={`https://console.firebase.google.com/project/${firebaseConfig.projectId}/authentication/providers`}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium transition-colors"
                  >
                    Open Firebase Sign-in Providers
                    <ExternalLink className="w-3 h-3" />
                  </a>
                )}
              </div>
            </div>
            <button
              type="button"
              onClick={clearAuthError}
              aria-label="Dismiss authentication message"
              className="text-rose-300 hover:text-white shrink-0"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        )}

        {authNotice && (
          <div className="mb-6 p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/35 text-xs sm:text-sm text-emerald-200 flex items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              <p>{authNotice}</p>
            </div>
            <button
              type="button"
              onClick={clearAuthError}
              aria-label="Dismiss notice"
              className="text-emerald-300 hover:text-white shrink-0"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        )}

        {!authReady || loadingRole ? (
          <div className="py-24 flex flex-col items-center justify-center gap-3 text-sm text-slate-300">
            <Loader2 className="w-6 h-6 animate-spin text-blue-400" />
            <span>Initializing student portal...</span>
          </div>
        ) : !user ? (
          <div className="py-6 sm:py-10 grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
            <div className="lg:col-span-6 space-y-6">
              <p className="text-xs font-medium text-blue-400">
                VeriCampus Student Portal · Asia/Kolkata Server Time
              </p>
              <h1 className="text-3xl sm:text-5xl font-bold tracking-tight text-white leading-[1.12]">
                Mark classroom attendance in seconds with QR, GPS, and live face check.
              </h1>
              <p className="text-base text-slate-300 max-w-2xl leading-relaxed">
                Sign in with the student USN and password assigned by your college administrator. Every class, timetable, subject, and account status update from the Admin Portal syncs here automatically in real time.
              </p>

              <div className="rounded-2xl bg-[#111C33] border border-slate-800 p-5 space-y-4">
                <h2 className="text-sm font-semibold text-white">Student Portal Features</h2>
                <div className="divide-y divide-slate-800 text-sm">
                  <div className="py-3 flex items-start gap-3">
                    <QrCode className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
                    <div>
                      <p className="font-medium text-white text-xs sm:text-sm">Single-Scan Classroom QR</p>
                      <p className="text-xs text-slate-400 mt-0.5">
                        Camera locks after one valid scan so verification runs cleanly without duplicates or glitches.
                      </p>
                    </div>
                  </div>
                  <div className="py-3 flex items-start gap-3">
                    <MapPin className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
                    <div>
                      <p className="font-medium text-white text-xs sm:text-sm">Fresh GPS Geofence Check</p>
                      <p className="text-xs text-slate-400 mt-0.5">
                        Verifies server-side that you are inside your classroom boundary.
                      </p>
                    </div>
                  </div>
                  <div className="py-3 flex items-start gap-3">
                    <ScanFace className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
                    <div>
                      <p className="font-medium text-white text-xs sm:text-sm">Live 4-Step Face Liveness</p>
                      <p className="text-xs text-slate-400 mt-0.5">
                        Randomized blink, look straight, turn left, and turn right checks prevent proxy attendance.
                      </p>
                    </div>
                  </div>
                  <div className="py-3 flex items-start gap-3">
                    <CalendarClock className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
                    <div>
                      <p className="font-medium text-white text-xs sm:text-sm">Live Synced Timetable &amp; History</p>
                      <p className="text-xs text-slate-400 mt-0.5">
                        Reflects administrator updates to your class, subjects, timetable, and account status instantly.
                      </p>
                    </div>
                  </div>
                </div>
              </div>
            </div>

            <div className="lg:col-span-6 lg:max-w-lg lg:ml-auto w-full">
              <PortalAccessCard
                signingIn={signingIn}
                onUsnSignIn={loginWithUsn}
              />
            </div>
          </div>
        ) : needsEmailVerification ? (
          <div className="max-w-lg mx-auto py-10">
            <div className="rounded-2xl bg-[#111C33] border border-blue-500/35 p-6 sm:p-8 space-y-5 text-center">
              <MailCheck className="w-12 h-12 text-blue-400 mx-auto" />
              <div className="space-y-2">
                <h2 className="text-xl font-bold text-white">Verify Your Email Address</h2>
                <p className="text-sm text-slate-300 leading-relaxed">
                  We sent a verification link to{' '}
                  <span className="font-mono text-blue-300">{user.email}</span>. Click the link in
                  your email (check Spam/Junk too), then tap the button below to enter the Student
                  Portal.
                </p>
              </div>
              <div className="space-y-2.5 pt-1">
                <button
                  type="button"
                  disabled={checkingVerification}
                  onClick={() => {
                    setCheckingVerification(true);
                    void refreshEmailVerification().finally(() => setCheckingVerification(false));
                  }}
                  className="w-full min-h-[44px] px-4 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white text-sm font-semibold inline-flex items-center justify-center gap-2"
                >
                  {checkingVerification && <Loader2 className="w-4 h-4 animate-spin" />}
                  I Have Verified My Email
                </button>
                <button
                  type="button"
                  onClick={() => void resendVerification()}
                  className="w-full min-h-[42px] px-4 py-2 rounded-xl border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium"
                >
                  Resend Verification Email
                </button>
                <button
                  type="button"
                  onClick={() => void logout()}
                  className="w-full min-h-[40px] px-4 py-2 rounded-xl text-slate-400 hover:text-white text-xs font-medium"
                >
                  Sign Out / Use Another USN
                </button>
              </div>
            </div>
          </div>
        ) : (
          <StudentPortal />
        )}
      </main>
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <AuthProvider>
        <AppShell />
      </AuthProvider>
    </ErrorBoundary>
  );
}
