import { useRef, useState } from 'react';
import {
  AlertTriangle,
  Eye,
  EyeOff,
  GraduationCap,
  Loader2,
  Lock,
  LogIn,
} from 'lucide-react';
import { formatHumanError } from '../lib/firebase';
import { verifyPasswordApi } from '../services/apiClient';
import {
  claimAdminAddedStudent,
  getStudentByUsn,
  getStudentPrivateContact,
} from '../services/firestoreService';
import type { StudentRecord } from '../types/attendance';

interface Props {
  uid: string;
  email: string;
  onAuthenticated: (student: StudentRecord) => void;
  onSignOut?: () => void;
}

export function StudentAuthCard({
  uid,
  email,
  onAuthenticated,
  onSignOut,
}: Props) {
  const submittingRef = useRef(false);

  const [usn, setUsn] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSignIn = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submittingRef.current) return;

    const cleanUsn = usn.trim().toUpperCase();
    if (!/^[A-Z0-9_-]{3,32}$/.test(cleanUsn)) {
      setError('Please enter a valid USN (3 to 32 letters or numbers, e.g., 3BR24CS076).');
      return;
    }

    if (!password) {
      setError('Please enter the password set by your administrator.');
      return;
    }

    submittingRef.current = true;
    setBusy(true);
    setError(null);

    try {
      const stu = await getStudentByUsn(cleanUsn);
      if (!stu) {
        setError(
          `USN ${cleanUsn} is not registered yet. Please ask your college administrator to add your student account and set your password.`,
        );
        return;
      }

      if (stu.status !== 'ACTIVE') {
        setError('Your student account has been restricted by the administrator. Please contact your college office.');
        return;
      }

      const contact = await getStudentPrivateContact(stu.id).catch(() => null);
      if (!contact?.passwordHash) {
        setError('No password has been set for this USN yet. Please contact your administrator to set your login password.');
        return;
      }

      await verifyPasswordApi(password, contact.passwordHash);

      // Link this Admin-created record once if not yet bound to a UID
      const linked = await claimAdminAddedStudent(stu, uid);
      onAuthenticated(linked);
    } catch (err) {
      setError(formatHumanError(err, 'Could not verify your USN and password. Please try again.'));
    } finally {
      submittingRef.current = false;
      setBusy(false);
    }
  };

  return (
    <div className="max-w-lg mx-auto py-6 sm:py-10">
      <div className="rounded-2xl bg-[#111C33] border border-slate-800 p-6 sm:p-8 space-y-5 shadow-xl shadow-black/25">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2 text-white">
            <GraduationCap className="w-5 h-5 text-blue-400" />
            <h2 className="text-xl font-bold">Verify Student USN</h2>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            No student profile is linked to <span className="font-mono text-blue-300">{email}</span> yet. Enter the USN and password assigned by your administrator to access your dashboard.
          </p>
        </div>

        {error && (
          <div className="p-3.5 rounded-xl bg-rose-500/10 border border-rose-500/35 text-xs text-rose-200 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            <p>{error}</p>
          </div>
        )}

        <form onSubmit={(e) => void handleSignIn(e)} className="space-y-4">
          <label className="block space-y-1 text-xs">
            <span className="text-slate-300 font-medium">Student USN</span>
            <input
              type="text"
              required
              value={usn}
              onChange={(e) => setUsn(e.target.value.toUpperCase())}
              placeholder="e.g. 3BR24CS076"
              autoComplete="username"
              autoCapitalize="characters"
              className="w-full min-h-[44px] px-3.5 rounded-xl bg-[#0B1325] border border-slate-700 focus:border-blue-500 outline-none text-sm font-mono text-white"
            />
          </label>

          <label className="block space-y-1 text-xs">
            <span className="text-slate-300 font-medium">Password (set by Admin)</span>
            <div className="relative">
              <input
                type={showPassword ? 'text' : 'password'}
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter your assigned password"
                autoComplete="current-password"
                className="w-full min-h-[44px] pl-3.5 pr-11 rounded-xl bg-[#0B1325] border border-slate-700 focus:border-blue-500 outline-none text-sm text-white"
              />
              <button
                type="button"
                onClick={() => setShowPassword((s) => !s)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                className="absolute right-2 top-1/2 -translate-y-1/2 p-1.5 text-slate-400 hover:text-white"
              >
                {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </label>

          <button
            type="submit"
            disabled={busy}
            className="w-full min-h-[44px] px-4 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white text-sm font-semibold inline-flex items-center justify-center gap-2 transition-colors"
          >
            {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <LogIn className="w-4 h-4" />}
            Verify &amp; Enter Student Dashboard
          </button>
        </form>

        <div className="pt-3 border-t border-slate-800/80 space-y-3">
          <div className="flex items-start gap-2 text-[11px] text-slate-400 leading-relaxed">
            <Lock className="w-3.5 h-3.5 text-blue-400 shrink-0 mt-0.5" />
            <p>
              New student registration is disabled here. Only your college administrator can add your USN and set or reset your password.
            </p>
          </div>
          {onSignOut && (
            <button
              type="button"
              onClick={onSignOut}
              className="w-full min-h-[40px] px-4 py-2 rounded-xl border border-slate-700 hover:bg-slate-800 text-slate-300 text-xs font-medium transition-colors"
            >
              Sign Out / Use Another USN
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
