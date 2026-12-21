import { useRef, useState } from 'react';
import {
  Eye,
  EyeOff,
  GraduationCap,
  Loader2,
  Lock,
  LogIn,
} from 'lucide-react';

interface Props {
  signingIn: boolean;
  onUsnSignIn: (usn: string, password: string) => Promise<void>;
}

export function PortalAccessCard({ signingIn, onUsnSignIn }: Props) {
  const submittingRef = useRef(false);
  const [usn, setUsn] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submittingRef.current || signingIn) return;
    setLocalError(null);

    const cleanUsn = usn.trim().toUpperCase();
    if (!/^[A-Z0-9_-]{3,32}$/.test(cleanUsn)) {
      setLocalError('Please enter your valid USN (3 to 32 letters or numbers, no spaces, e.g., 3BR24CS076).');
      return;
    }
    if (!password || password.length < 6) {
      setLocalError('Please enter the password set by your administrator (at least 6 characters).');
      return;
    }

    submittingRef.current = true;
    try {
      await onUsnSignIn(cleanUsn, password);
    } finally {
      submittingRef.current = false;
    }
  };

  return (
    <div className="rounded-2xl bg-[#111C33] border border-slate-800 p-6 sm:p-7 space-y-5 shadow-xl shadow-black/25">
      <div className="space-y-2">
        <div className="flex items-center gap-2 text-white">
          <GraduationCap className="w-5 h-5 text-blue-400" />
          <h2 className="text-lg font-bold">Student Sign In</h2>
        </div>
        <p className="text-xs text-slate-400 leading-relaxed">
          Sign in using your registered <strong className="text-slate-200">USN</strong> and the <strong className="text-slate-200">password</strong> assigned by your college administrator.
        </p>
      </div>

      <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
        {localError && (
          <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/35 text-xs text-rose-200">
            {localError}
          </div>
        )}

        <label className="block space-y-1.5 text-xs">
          <span className="text-slate-300 font-medium">Student USN</span>
          <input
            type="text"
            required
            value={usn}
            onChange={(e) => setUsn(e.target.value.toUpperCase())}
            placeholder="e.g. 3BR24CS076"
            autoComplete="username"
            autoCapitalize="characters"
            spellCheck={false}
            className="w-full min-h-[46px] px-3.5 rounded-xl bg-[#0B1325] border border-slate-700 focus:border-blue-500 outline-none text-sm font-mono text-white tracking-wide"
          />
        </label>

        <div className="space-y-1.5 text-xs">
          <label htmlFor="student-password-input" className="text-slate-300 font-medium block">
            Password
          </label>
          <div className="relative">
            <input
              id="student-password-input"
              type={showPassword ? 'text' : 'password'}
              required
              minLength={6}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter password set by Admin"
              autoComplete="current-password"
              className="w-full min-h-[46px] pl-3.5 pr-11 rounded-xl bg-[#0B1325] border border-slate-700 focus:border-blue-500 outline-none text-sm text-white"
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
        </div>

        <button
          type="submit"
          disabled={signingIn}
          className="w-full min-h-[46px] px-4 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-60 disabled:cursor-not-allowed text-white text-sm font-semibold inline-flex items-center justify-center gap-2 transition-colors"
        >
          {signingIn ? <Loader2 className="w-4 h-4 animate-spin" /> : <LogIn className="w-4 h-4" />}
          Sign In to Student Portal
        </button>
      </form>

      <div className="pt-3 border-t border-slate-800/80 flex items-start gap-2.5 text-[11px] text-slate-400 leading-relaxed">
        <Lock className="w-3.5 h-3.5 text-blue-400 shrink-0 mt-0.5" />
        <p>
          Self sign-up and external accounts are disabled to prevent duplicate or proxy logins. Only accounts registered by your administrator can access this portal.
        </p>
      </div>
    </div>
  );
}
