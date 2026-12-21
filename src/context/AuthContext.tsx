import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import {
  auth,
  formatFirebaseAuthError,
  formatHumanError,
  isUsnStudentEmail,
  logOut,
  reloadCurrentUser,
  resendVerificationEmail,
  resetPasswordWithEmail,
  signInWithEmail,
  signInWithGoogle,
  signUpWithEmail,
  usnToAuthEmail,
} from '../lib/firebase';
import { fetchServerTimeApi } from '../services/apiClient';
import {
  bootstrapInitialAdmin,
  getFacultyById,
  getStudentById,
  resolveUserRoles,
} from '../services/firestoreService';
import type {
  FacultyMember,
  ServerTimeInfo,
  StudentRecord,
  UserRole,
} from '../types/attendance';

export type AuthFormMode = 'signin' | 'signup';

interface AuthContextValue {
  user: User | null;
  authReady: boolean;
  loadingRole: boolean;
  isAdmin: boolean;
  adminBootstrapClaimed: boolean;
  facultyId: string | null;
  studentId: string | null;
  studentProfile: StudentRecord | null;
  facultyProfile: FacultyMember | null;
  studentSessionUnlocked: boolean;
  facultySessionUnlocked: boolean;
  studentAuthPending: boolean;
  facultyAuthPending: boolean;
  studentAuthMode: AuthFormMode;
  setStudentAuthMode: (mode: AuthFormMode) => void;
  facultyAuthMode: AuthFormMode;
  setFacultyAuthMode: (mode: AuthFormMode) => void;
  activePortal: UserRole;
  setActivePortal: (role: UserRole) => void;
  serverTime: ServerTimeInfo | null;
  signingIn: boolean;
  authError: string | null;
  authNotice: string | null;
  clearAuthError: () => void;
  refreshProfile: () => Promise<void>;
  refreshServerTime: () => Promise<void>;
  claimInitialAdmin: () => Promise<void>;
  activateStudentSession: (student: StudentRecord) => void;
  lockStudentSession: () => void;
  activateFacultySession: (faculty: FacultyMember) => void;
  lockFacultySession: () => void;
  loginWithUsn: (usn: string, password: string) => Promise<void>;
  loginWithGoogle: (targetPortal?: UserRole, initialAuthMode?: AuthFormMode) => Promise<void>;
  loginWithEmail: (
    email: string,
    password: string,
    targetPortal: UserRole,
  ) => Promise<void>;
  signupWithEmail: (
    email: string,
    password: string,
    displayName: string,
    targetPortal: UserRole,
  ) => Promise<void>;
  resendVerification: () => Promise<void>;
  refreshEmailVerification: () => Promise<boolean>;
  sendPasswordReset: (email: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [loadingRole, setLoadingRole] = useState(false);
  const [isAdmin, setIsAdmin] = useState(false);
  const [adminBootstrapClaimed, setAdminBootstrapClaimed] = useState(true);
  const [facultyId, setFacultyId] = useState<string | null>(null);
  const [studentId, setStudentId] = useState<string | null>(null);
  const [studentProfile, setStudentProfile] = useState<StudentRecord | null>(null);
  const [facultyProfile, setFacultyProfile] = useState<FacultyMember | null>(null);
  const [studentSessionUnlocked, setStudentSessionUnlocked] = useState(false);
  const [facultySessionUnlocked, setFacultySessionUnlocked] = useState(false);
  const [studentAuthPending, setStudentAuthPending] = useState(false);
  const [facultyAuthPending, setFacultyAuthPending] = useState(false);
  const [studentAuthMode, setStudentAuthMode] = useState<AuthFormMode>('signin');
  const [facultyAuthMode, setFacultyAuthMode] = useState<AuthFormMode>('signin');
  const [activePortal, setActivePortal] = useState<UserRole>('student');
  const [serverTime, setServerTime] = useState<ServerTimeInfo | null>(null);
  const [signingIn, setSigningIn] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authNotice, setAuthNotice] = useState<string | null>(null);

  const requestedPortalRef = useRef<UserRole | null>(null);
  const requestedAuthModeRef = useRef<AuthFormMode | null>(null);
  const activeStudentIdRef = useRef<string | null>(null);
  const activeFacultyIdRef = useRef<string | null>(null);
  const studentUnlockedRef = useRef(false);
  const facultyUnlockedRef = useRef(false);
  const signingInRef = useRef(false);

  const clearAuthError = useCallback(() => {
    setAuthError(null);
    setAuthNotice(null);
  }, []);

  const refreshServerTime = useCallback(async () => {
    try {
      const data = await fetchServerTimeApi();
      setServerTime(data);
    } catch {
      // ignore transient time sync error
    }
  }, []);

  const loadRoles = useCallback(async (u: User | null, preserveSession = false) => {
    if (!u) {
      setIsAdmin(false);
      setAdminBootstrapClaimed(true);
      setFacultyId(null);
      setStudentId(null);
      setStudentProfile(null);
      setFacultyProfile(null);
      setStudentSessionUnlocked(false);
      setFacultySessionUnlocked(false);
      setStudentAuthPending(false);
      setFacultyAuthPending(false);
      activeStudentIdRef.current = null;
      activeFacultyIdRef.current = null;
      studentUnlockedRef.current = false;
      facultyUnlockedRef.current = false;
      return;
    }

    // Clear any legacy auto-unlock sessionStorage entries so portals always gate with Sign In / Sign Up first
    try {
      window.sessionStorage.removeItem(`vc_stu_unlocked_${u.uid}`);
      window.sessionStorage.removeItem(`vc_fac_unlocked_${u.uid}`);
    } catch {
      // ignore storage errors
    }

    // Real Email/Password accounts must verify their email before Firestore rules allow role lookups.
    // Admin-provisioned USN student logins (@student.vericampus.edu) are verified by their Admin-linked students_by_uid record.
    if (!u.emailVerified && !isUsnStudentEmail(u.email)) {
      setIsAdmin(false);
      setLoadingRole(false);
      setActivePortal('student');
      return;
    }

    if (!preserveSession) {
      setLoadingRole(true);
    }

    try {
      const resolved = await resolveUserRoles(u.uid, u.email, u.displayName);
      setIsAdmin(resolved.isAdmin);
      setAdminBootstrapClaimed(resolved.adminBootstrapClaimed);

      if (preserveSession) {
        if (studentUnlockedRef.current && activeStudentIdRef.current) {
          const refreshedStu = await getStudentById(activeStudentIdRef.current).catch(() => null);
          if (refreshedStu) {
            setStudentId(refreshedStu.id);
            setStudentProfile(refreshedStu);
          }
        } else {
          setStudentId(resolved.studentId);
          setStudentProfile(resolved.studentProfile);
        }

        if (facultyUnlockedRef.current && activeFacultyIdRef.current) {
          const refreshedFac = await getFacultyById(activeFacultyIdRef.current).catch(() => null);
          if (refreshedFac) {
            setFacultyId(refreshedFac.id);
            setFacultyProfile(refreshedFac);
          }
        } else {
          setFacultyId(resolved.facultyId);
          setFacultyProfile(resolved.facultyProfile);
        }
        return;
      }

      let pendingPortal = requestedPortalRef.current;
      let pendingAuthMode = requestedAuthModeRef.current;
      requestedPortalRef.current = null;
      requestedAuthModeRef.current = null;

      try {
        if (!pendingPortal) {
          const storedPortal = window.sessionStorage.getItem('vc_pending_portal') as UserRole | null;
          if (storedPortal === 'student' || storedPortal === 'faculty' || storedPortal === 'admin') {
            pendingPortal = storedPortal;
          }
        }
        if (!pendingAuthMode) {
          const storedMode = window.sessionStorage.getItem('vc_pending_auth_mode') as AuthFormMode | null;
          if (storedMode === 'signin' || storedMode === 'signup') {
            pendingAuthMode = storedMode;
          }
        }
        window.sessionStorage.removeItem('vc_pending_portal');
        window.sessionStorage.removeItem('vc_pending_auth_mode');
      } catch {
        // ignore storage errors
      }

      setStudentId(resolved.studentId);
      setStudentProfile(resolved.studentProfile);
      setFacultyId(resolved.facultyId);
      setFacultyProfile(resolved.facultyProfile);

      // Fresh Google auth / page load always starts Student & Faculty portals locked on Sign In / Sign Up
      activeStudentIdRef.current = null;
      activeFacultyIdRef.current = null;
      studentUnlockedRef.current = false;
      facultyUnlockedRef.current = false;
      setStudentSessionUnlocked(false);
      setFacultySessionUnlocked(false);

      if (pendingPortal === 'student' && pendingAuthMode) {
        setStudentAuthMode(pendingAuthMode);
        setStudentAuthPending(true);
      } else {
        setStudentAuthPending(false);
      }
      setActivePortal('student');
    } catch (err) {
      setAuthError(formatHumanError(err, 'Unable to load your account details right now. Please try again.'));
    } finally {
      if (!preserveSession) {
        setLoadingRole(false);
      }
    }
  }, []);

  useEffect(() => {
    void refreshServerTime();
    const timer = window.setInterval(() => {
      void refreshServerTime();
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [refreshServerTime]);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (u) => {
      setUser(u);
      setAuthReady(true);
      if (u) {
        setAuthError(null);
      }
      void loadRoles(u);
    });
    return unsub;
  }, [loadRoles]);

  const refreshProfile = useCallback(async () => {
    await loadRoles(auth.currentUser, true);
  }, [loadRoles]);

  const claimInitialAdmin = useCallback(async () => {
    const current = auth.currentUser;
    if (!current) throw new Error('Must be signed in.');
    setAuthError(null);
    try {
      await bootstrapInitialAdmin(current.uid, current.email || '', current.displayName);
      await loadRoles(current, true);
    } catch (err) {
      setAuthError(formatHumanError(err, 'Could not set up administrator access. Please try again.'));
    }
  }, [loadRoles]);

  const activateStudentSession = useCallback((student: StudentRecord) => {
    activeStudentIdRef.current = student.id;
    studentUnlockedRef.current = true;
    setStudentId(student.id);
    setStudentProfile(student);
    setStudentSessionUnlocked(true);
    setStudentAuthPending(false);
    setActivePortal('student');
  }, []);

  const lockStudentSession = useCallback(() => {
    activeStudentIdRef.current = null;
    studentUnlockedRef.current = false;
    setStudentSessionUnlocked(false);
    setStudentAuthPending(false);
    setStudentAuthMode('signin');
  }, []);

  const activateFacultySession = useCallback((faculty: FacultyMember) => {
    activeFacultyIdRef.current = faculty.id;
    facultyUnlockedRef.current = true;
    setFacultyId(faculty.id);
    setFacultyProfile(faculty);
    setFacultySessionUnlocked(true);
    setFacultyAuthPending(false);
    setActivePortal('faculty');
  }, []);

  const lockFacultySession = useCallback(() => {
    activeFacultyIdRef.current = null;
    facultyUnlockedRef.current = false;
    setFacultySessionUnlocked(false);
    setFacultyAuthPending(false);
    setFacultyAuthMode('signin');
  }, []);

  const storePendingSelection = (targetPortal?: UserRole, initialAuthMode?: AuthFormMode) => {
    if (targetPortal) {
      requestedPortalRef.current = targetPortal;
    }
    if (initialAuthMode) {
      requestedAuthModeRef.current = initialAuthMode;
      if (targetPortal === 'student') {
        setStudentAuthMode(initialAuthMode);
      } else if (targetPortal === 'faculty') {
        setFacultyAuthMode(initialAuthMode);
      }
    }
    try {
      if (targetPortal) {
        window.sessionStorage.setItem('vc_pending_portal', targetPortal);
      } else {
        window.sessionStorage.removeItem('vc_pending_portal');
      }
      if (initialAuthMode) {
        window.sessionStorage.setItem('vc_pending_auth_mode', initialAuthMode);
      } else {
        window.sessionStorage.removeItem('vc_pending_auth_mode');
      }
    } catch {
      // ignore storage errors
    }
  };

  const loginWithUsn = useCallback(async (usn: string, password: string) => {
    if (signingInRef.current) return;
    const cleanUsn = usn.trim().toUpperCase();
    if (!/^[A-Z0-9_-]{3,32}$/.test(cleanUsn)) {
      setAuthError('Please enter a valid USN (3 to 32 letters or numbers, e.g., 3BR24CS076).');
      return;
    }
    if (!password || password.length < 6) {
      setAuthError('Please enter the password assigned by your administrator (at least 6 characters).');
      return;
    }
    signingInRef.current = true;
    setAuthError(null);
    setAuthNotice(null);
    storePendingSelection('student', 'signin');
    setSigningIn(true);
    try {
      await signInWithEmail(usnToAuthEmail(cleanUsn), password);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : formatFirebaseAuthError(err));
    } finally {
      signingInRef.current = false;
      setSigningIn(false);
    }
  }, []);

  const loginWithGoogle = useCallback(
    async (targetPortal?: UserRole, initialAuthMode?: AuthFormMode) => {
      if (signingInRef.current) {
        return;
      }
      signingInRef.current = true;
      setAuthError(null);
      setAuthNotice(null);
      storePendingSelection(targetPortal, initialAuthMode);
      setSigningIn(true);
      try {
        await signInWithGoogle();
      } catch (err) {
        setAuthError(err instanceof Error ? err.message : formatFirebaseAuthError(err));
      } finally {
        signingInRef.current = false;
        setSigningIn(false);
      }
    },
    [],
  );

  const loginWithEmail = useCallback(
    async (email: string, password: string, targetPortal: UserRole) => {
      if (signingInRef.current) return;
      signingInRef.current = true;
      setAuthError(null);
      setAuthNotice(null);
      storePendingSelection(targetPortal, 'signin');
      setSigningIn(true);
      try {
        const cred = await signInWithEmail(email, password);
        if (!cred.user.emailVerified) {
          setAuthNotice(
            `Please verify your email (${cred.user.email}) by opening the verification link sent to your inbox.`,
          );
        }
      } catch (err) {
        setAuthError(err instanceof Error ? err.message : formatFirebaseAuthError(err));
      } finally {
        signingInRef.current = false;
        setSigningIn(false);
      }
    },
    [],
  );

  const signupWithEmail = useCallback(
    async (
      email: string,
      password: string,
      displayName: string,
      targetPortal: UserRole,
    ) => {
      if (signingInRef.current) return;
      signingInRef.current = true;
      setAuthError(null);
      setAuthNotice(null);
      storePendingSelection(targetPortal, 'signup');
      setSigningIn(true);
      try {
        const cred = await signUpWithEmail(email, password, displayName);
        setAuthNotice(
          `Account created! A verification link has been sent to ${cred.user.email}. Open it, then click "I Have Verified My Email".`,
        );
      } catch (err) {
        setAuthError(err instanceof Error ? err.message : formatFirebaseAuthError(err));
      } finally {
        signingInRef.current = false;
        setSigningIn(false);
      }
    },
    [],
  );

  const resendVerification = useCallback(async () => {
    setAuthError(null);
    setAuthNotice(null);
    try {
      await resendVerificationEmail();
      setAuthNotice('Verification email resent. Please check your inbox and spam folder.');
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : formatFirebaseAuthError(err));
    }
  }, []);

  const refreshEmailVerification = useCallback(async (): Promise<boolean> => {
    setAuthError(null);
    try {
      const updated = await reloadCurrentUser();
      if (updated) {
        setUser(updated);
        if (updated.emailVerified) {
          setAuthNotice(null);
          await loadRoles(updated);
          return true;
        }
      }
      setAuthError('Email is not verified yet. Please click the verification link sent to your inbox, then try again.');
      return false;
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : formatFirebaseAuthError(err));
      return false;
    }
  }, [loadRoles]);

  const sendPasswordReset = useCallback(async (email: string) => {
    setAuthError(null);
    setAuthNotice(null);
    try {
      await resetPasswordWithEmail(email);
      setAuthNotice(
        `If an account exists for ${email.trim().toLowerCase()}, a password reset link has been sent. Check your inbox and Spam/Junk folder to set a new password.`,
      );
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : formatFirebaseAuthError(err));
    }
  }, []);

  const logout = useCallback(async () => {
    setAuthError(null);
    setAuthNotice(null);
    requestedPortalRef.current = null;
    requestedAuthModeRef.current = null;
    activeStudentIdRef.current = null;
    activeFacultyIdRef.current = null;
    studentUnlockedRef.current = false;
    facultyUnlockedRef.current = false;
    setStudentSessionUnlocked(false);
    setFacultySessionUnlocked(false);
    setStudentAuthPending(false);
    setFacultyAuthPending(false);
    try {
      window.sessionStorage.removeItem('vc_pending_portal');
      window.sessionStorage.removeItem('vc_pending_auth_mode');
    } catch {
      // ignore
    }
    await logOut();
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        authReady,
        loadingRole,
        isAdmin,
        adminBootstrapClaimed,
        facultyId,
        studentId,
        studentProfile,
        facultyProfile,
        studentSessionUnlocked,
        facultySessionUnlocked,
        studentAuthPending,
        facultyAuthPending,
        studentAuthMode,
        setStudentAuthMode,
        facultyAuthMode,
        setFacultyAuthMode,
        activePortal,
        setActivePortal,
        serverTime,
        signingIn,
        authError,
        authNotice,
        clearAuthError,
        refreshProfile,
        refreshServerTime,
        claimInitialAdmin,
        activateStudentSession,
        lockStudentSession,
        activateFacultySession,
        lockFacultySession,
        loginWithUsn,
        loginWithGoogle,
        loginWithEmail,
        signupWithEmail,
        resendVerification,
        refreshEmailVerification,
        sendPasswordReset,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
