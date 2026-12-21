import { initializeApp, getApps, getApp } from 'firebase/app';
import {
  browserPopupRedirectResolver,
  createUserWithEmailAndPassword,
  getAuth,
  GoogleAuthProvider,
  sendEmailVerification,
  sendPasswordResetEmail,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
  updateProfile,
  type User,
  type UserCredential,
} from 'firebase/auth';
import {
  getFirestore,
  doc,
  getDocFromServer,
} from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';

const app = getApps().length ? getApp() : initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);
export const googleAuthProvider = new GoogleAuthProvider();
googleAuthProvider.setCustomParameters({ prompt: 'select_account' });

let activeGooglePopupPromise: Promise<UserCredential | null> | null = null;

export const STUDENT_AUTH_DOMAIN = 'student.vericampus.edu';

export function usnToAuthEmail(usn: string): string {
  return `${usn.trim().toLowerCase()}@${STUDENT_AUTH_DOMAIN}`;
}

export function isUsnStudentEmail(email?: string | null): boolean {
  if (!email) return false;
  return /^[a-z0-9_-]+@student\.vericampus\.edu$/i.test(email.trim());
}

export function formatFirebaseAuthError(err: unknown): string {
  const code =
    typeof err === 'object' && err !== null && 'code' in err
      ? String((err as { code?: unknown }).code)
      : '';
  const message =
    err instanceof Error && err.message
      ? err.message
      : typeof err === 'string'
        ? err
        : '';
  const hostname =
    typeof window !== 'undefined' && window.location?.hostname
      ? window.location.hostname
      : 'this domain';

  if (code === 'auth/unauthorized-domain') {
    return `Domain "${hostname}" is not authorized in Firebase Authentication. Add "${hostname}" under Firebase Console → Authentication → Settings → Authorized domains.`;
  }
  if (code === 'auth/operation-not-allowed') {
    return 'Email/Password sign-in is not enabled yet in Firebase Console. Open Firebase Console → Authentication → Sign-in method and enable "Email/Password".';
  }
  if (
    code === 'auth/invalid-credential' ||
    code === 'auth/wrong-password' ||
    code === 'auth/user-not-found'
  ) {
    return 'Incorrect USN or password. Please check the login details assigned by your administrator, or ask your administrator to register your USN and set your password.';
  }
  if (code === 'auth/email-already-in-use') {
    return 'This student login is already registered. Please sign in with your USN and password.';
  }
  if (code === 'auth/weak-password') {
    return 'Password is too weak. Use at least 6 characters with a mix of letters and numbers.';
  }
  if (code === 'auth/invalid-email') {
    return 'Please enter a valid email address.';
  }
  if (code === 'auth/too-many-requests') {
    return 'Too many failed attempts. Please wait a minute and try again.';
  }
  if (code === 'auth/popup-blocked') {
    return 'Google sign-in popup was blocked by your browser. Please allow popups or use Email & Password sign-in.';
  }
  if (code === 'auth/operation-not-supported-in-this-environment') {
    return 'Popup sign-in is not supported in this browser environment. Use Email & Password sign-in or open the app in a standard browser tab.';
  }
  if (code === 'auth/popup-closed-by-user') {
    return 'Google sign-in popup was closed before completing authentication.';
  }
  if (code === 'auth/cancelled-popup-request') {
    return 'Previous sign-in request was cancelled. Please try again.';
  }
  if (code === 'auth/network-request-failed') {
    return 'Network error while contacting Firebase Authentication. Check your connection and try again.';
  }
  if (
    message.includes('Pending promise was never set') ||
    message.includes('INTERNAL ASSERTION FAILED')
  ) {
    return 'Google sign-in popup was interrupted before finishing. Please try again or use Email & Password sign-in.';
  }
  if (message) {
    return message;
  }
  return 'Authentication failed. Please try again.';
}

/**
 * Converts any technical Firestore/database/API error (including JSON-wrapped
 * error objects and constraint codes) into clear, everyday language for students
 * and faculty. Never exposes raw JSON, collection paths, or internal codes.
 */
export function formatHumanError(
  err: unknown,
  fallback = 'Something went wrong. Please try again.',
): string {
  const raw =
    err instanceof Error
      ? err.message
      : typeof err === 'string'
        ? err
        : fallback;

  let innerMsg = raw.trim();
  let path = '';
  let operationType = '';

  if (innerMsg.startsWith('{') && innerMsg.endsWith('}')) {
    try {
      const parsed = JSON.parse(innerMsg) as {
        error?: string;
        path?: string;
        operationType?: string;
      };
      if (parsed.error) innerMsg = String(parsed.error).trim();
      if (parsed.path) path = String(parsed.path).toLowerCase();
      if (parsed.operationType) operationType = String(parsed.operationType).toLowerCase();
    } catch {
      // keep innerMsg as-is
    }
  }

  const lower = innerMsg.toLowerCase();

  // Duplicate / already exists errors
  if (lower.includes('already exists') || lower.includes('already registered') || lower.includes('already-exists')) {
    if (lower.includes('usn') || path.includes('students/')) {
      return innerMsg.includes('USN') && !innerMsg.includes('{')
        ? innerMsg
        : 'This USN already exists. Please switch to the Login tab to sign in, or contact your administrator if you need help.';
    }
    if (lower.includes('faculty') || path.includes('faculty/')) {
      return innerMsg.includes('Faculty') && !innerMsg.includes('{')
        ? innerMsg
        : 'This Faculty ID already exists. Please switch to the Login tab to sign in.';
    }
    return 'This record already exists. Please sign in instead or use a different value.';
  }

  // Permission / database constraint errors
  if (
    lower.includes('permission') ||
    lower.includes('insufficient') ||
    lower.includes('missing or insufficient')
  ) {
    if (path.startsWith('students/')) {
      if (operationType === 'create') {
        return 'This USN already exists or cannot be registered with this email. Please switch to Student Login to sign in, or contact your administrator.';
      }
      if (operationType === 'update') {
        return 'Could not update your student profile. Make sure you are signed in with the exact email registered for your USN and that your account is active.';
      }
      return 'This USN already exists and is linked to another email address. Please sign in with that email or contact your administrator.';
    }
    if (path.startsWith('students_by_uid/')) {
      return 'Your email could not be linked to this student profile. Please contact your administrator for help.';
    }
    if (path.startsWith('faculty/')) {
      if (operationType === 'create') {
        return 'This Faculty ID already exists or cannot be registered with this email. Please switch to Faculty Login to sign in, or contact your administrator.';
      }
      return 'This Faculty ID is already linked to another account or your access is currently restricted. Please contact your administrator.';
    }
    if (path.startsWith('faculty_by_uid/')) {
      return 'Your email could not be linked to this faculty profile. Please contact your administrator for help.';
    }
    if (path.startsWith('face_embeddings/')) {
      return 'Could not save your face verification profile right now. Please make sure your account is active and try again.';
    }
    if (path.startsWith('attendance_records/')) {
      return 'Your attendance could not be saved because the class session is closed, the QR code expired, or your account is restricted. Please scan the latest QR code and try again.';
    }
    return 'You do not have permission to complete this action right now. Please check that you are signed in with the correct verified account, or contact your administrator.';
  }

  if (lower.includes('not-found') || lower.includes('document was not found')) {
    return 'The requested record could not be found. It may have been removed or not added yet.';
  }

  if (
    lower.includes('client is offline') ||
    lower.includes('unavailable') ||
    lower.includes('network') ||
    lower.includes('failed to fetch')
  ) {
    return 'Unable to connect right now. Please check your internet connection and try again.';
  }

  if (lower.includes('deadline-exceeded') || lower.includes('timed out') || lower.includes('timeout')) {
    return 'The request took too long. Please check your internet connection and try again.';
  }

  if (lower.includes('resource-exhausted') || lower.includes('quota')) {
    return 'The service is temporarily busy. Please wait a moment and try again.';
  }

  if (lower.includes('unauthenticated') || lower.includes('token') && lower.includes('expired')) {
    return 'Your sign-in session has expired. Please sign out and sign back in.';
  }

  if (lower.includes('failed-precondition') || lower.includes('invalid-argument') || lower.includes('firebaseerror')) {
    return 'Some of the information entered could not be accepted. Please double-check your details and try again.';
  }

  // Strip noisy Firebase prefixes if any remain
  const cleaned = innerMsg.replace(/^Firebase:\s*/i, '').replace(/\s*\(firestore\/[^)]+\)\.?/gi, '').trim();
  return cleaned || fallback;
}

export async function signInWithGoogle(): Promise<UserCredential | null> {
  if (activeGooglePopupPromise) {
    return activeGooglePopupPromise;
  }

  const popupPromise = (async () => {
    try {
      return await signInWithPopup(
        auth,
        googleAuthProvider,
        browserPopupRedirectResolver,
      );
    } catch (err) {
      throw new Error(formatFirebaseAuthError(err));
    } finally {
      activeGooglePopupPromise = null;
    }
  })();

  activeGooglePopupPromise = popupPromise;
  return popupPromise;
}

export async function signInWithEmail(
  email: string,
  password: string,
): Promise<UserCredential> {
  try {
    return await signInWithEmailAndPassword(auth, email.trim(), password);
  } catch (err) {
    throw new Error(formatFirebaseAuthError(err));
  }
}

export async function signUpWithEmail(
  email: string,
  password: string,
  displayName?: string,
): Promise<UserCredential> {
  try {
    const cred = await createUserWithEmailAndPassword(auth, email.trim(), password);
    if (displayName?.trim()) {
      await updateProfile(cred.user, { displayName: displayName.trim() }).catch(() => {});
    }
    if (!cred.user.emailVerified) {
      await sendEmailVerification(cred.user).catch(() => {});
    }
    return cred;
  } catch (err) {
    throw new Error(formatFirebaseAuthError(err));
  }
}

export async function resendVerificationEmail(): Promise<void> {
  const current = auth.currentUser;
  if (!current) throw new Error('Please sign in first.');
  try {
    await sendEmailVerification(current);
  } catch (err) {
    throw new Error(formatFirebaseAuthError(err));
  }
}

export async function reloadCurrentUser(): Promise<User | null> {
  const current = auth.currentUser;
  if (!current) return null;
  await current.reload();
  await current.getIdToken(true);
  return auth.currentUser;
}

export async function resetPasswordWithEmail(email: string): Promise<void> {
  const cleanEmail = email.trim();
  if (!cleanEmail) {
    throw new Error('Please enter your email address first.');
  }
  try {
    await sendPasswordResetEmail(auth, cleanEmail);
  } catch (err) {
    throw new Error(formatFirebaseAuthError(err));
  }
}

export async function consumeRedirectSignIn(): Promise<void> {
  // Popup-only flow is enforced for iframe compatibility; no redirect result to consume.
}

export const logOut = () => signOut(auth);

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null,
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

export async function testConnection(): Promise<boolean> {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
    return true;
  } catch (error) {
    if (
      error instanceof Error &&
      error.message.includes('the client is offline')
    ) {
      console.error('Please check your Firebase configuration.');
    }
    return false;
  }
}

void testConnection();

export async function authFetch(
  input: string,
  init: RequestInit = {},
): Promise<Response> {
  await auth.authStateReady();
  const user = auth.currentUser;
  if (!user) {
    throw new Error('User must be signed in.');
  }
  const token = await user.getIdToken();
  const headers = new Headers(init.headers);
  headers.set('Authorization', `Bearer ${token}`);
  if (typeof init.body === 'string' && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  return fetch(input, { ...init, headers });
}
