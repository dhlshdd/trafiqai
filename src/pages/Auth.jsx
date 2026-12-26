import { useCallback, useEffect, useRef, useState } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import { useApp } from "../store/AppContext";
import { isAdmin } from "../store/engine";

function AuthShell({ title, subtitle, offline, children }) {
  return (
    <div className="auth-page">
      <div className="auth-card">
        <Link to="/" className="auth-logo-link"><img src="/trafiq-logo.png" alt="trafiQ Ai" className="auth-logo-img" /></Link>
        <h1>{title}</h1>
        <p>{subtitle}</p>
        {offline && (
          <div className="error-box" role="alert">
            Backend API is currently unreachable. Start the Node.js server (<code>npm start</code>) or set <code>VITE_API_URL</code> to your hosted API URL.
          </div>
        )}
        {children}
      </div>
    </div>
  );
}

const GOOGLE_CLIENT_ID = import.meta.env.VITE_GOOGLE_CLIENT_ID || "";

function GoogleSignIn({ onSuccess, onError, disabled = false }) {
  const buttonRef = useRef(null);
  const [ready, setReady] = useState(false);
  useEffect(() => {
    if (!GOOGLE_CLIENT_ID || disabled) return undefined;
    let cancelled = false;
    const render = () => {
      if (cancelled || !window.google?.accounts?.id || !buttonRef.current) return;
      window.google.accounts.id.initialize({
        client_id: GOOGLE_CLIENT_ID,
        callback: async (response) => {
          if (!response?.credential) return onError("Google did not return a sign-in credential.");
          try { await onSuccess(response.credential); }
          catch (err) { onError(err?.message || "Google sign-in failed."); }
        },
        auto_select: false,
        itp_support: true,
      });
      buttonRef.current.innerHTML = "";
      window.google.accounts.id.renderButton(buttonRef.current, {
        type: "standard", theme: "filled_black", size: "large", shape: "pill",
        text: "continue_with", width: Math.max(240, Math.min(360, buttonRef.current.clientWidth || 320)),
      });
      setReady(true);
    };
    if (window.google?.accounts?.id) render();
    else {
      let script = document.querySelector('script[src="https://accounts.google.com/gsi/client"]');
      if (!script) {
        script = document.createElement("script");
        script.src = "https://accounts.google.com/gsi/client";
        script.async = true;
        script.defer = true;
        document.head.appendChild(script);
      }
      script.addEventListener("load", render);
      return () => { cancelled = true; script.removeEventListener("load", render); };
    }
    return () => { cancelled = true; };
  }, [onSuccess, onError, disabled]);
  if (!GOOGLE_CLIENT_ID || disabled) return null;
  return <div className="google-signin-wrap"><div ref={buttonRef} aria-label="Continue with Google" />{!ready && <span className="google-signin-hint">Loading Google sign-in…</span>}</div>;
}

function InitialSetup() {
  const { setupAdmin, authReady, backendInfo } = useApp();
  const nav = useNavigate();
  const [form, setForm] = useState({ username: "", email: "", password: "", confirm: "" });
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const offline = authReady && !backendInfo?.ok;

  const submit = async (e) => {
    e.preventDefault();
    setError("");
    if (form.password !== form.confirm) return setError("Passwords do not match.");
    setBusy(true);
    try {
      await setupAdmin({ username: form.username, email: form.email, password: form.password });
      nav("/admin-dashboard", { replace: true });
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  return (
    <AuthShell title="Initialize Platform Admin" subtitle="First-time deployment setup — create your root administrator account" offline={offline}>
      {error && <div className="error-box">{error}</div>}
      <form onSubmit={submit}>
        <label>Admin Username</label>
        <input className="form-input" autoFocus value={form.username} onChange={set("username")} required minLength={3} disabled={offline} />
        <label>Alert Email</label>
        <input className="form-input" type="email" value={form.email} onChange={set("email")} required disabled={offline} />
        <label>Password (min 10 characters)</label>
        <input className="form-input" type="password" value={form.password} onChange={set("password")} required minLength={10} disabled={offline} />
        <label>Confirm Password</label>
        <input className="form-input" type="password" value={form.confirm} onChange={set("confirm")} required minLength={10} disabled={offline} />
        <button type="submit" className="primary-btn" disabled={busy || offline}>{busy ? "Initializing…" : "Create Root Admin"}</button>
      </form>
    </AuthShell>
  );
}

export function Login() {
  const { user, needsSetup, authReady, backendInfo, login, loginWithGoogle } = useApp();
  const nav = useNavigate();
  const loc = useLocation();
  const [form, setForm] = useState({ username: "", password: "" });
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const googleSuccess = useCallback(async (credential) => {
    const u = await loginWithGoogle(credential);
    nav(loc.state?.from || (isAdmin(u) ? "/admin-dashboard" : "/dashboard"), { replace: true });
  }, [loginWithGoogle, nav, loc.state]);
  const googleError = useCallback((message) => setError(message), []);

  if (user) return <Navigate to={isAdmin(user) ? "/admin-dashboard" : "/dashboard"} replace />;
  if (authReady && needsSetup) return <InitialSetup />;

  const offline = authReady && !backendInfo?.ok;

  const submit = async (e) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    const u = await login(form.username, form.password);
    setBusy(false);
    if (!u) return setError(offline ? "Cannot sign in while the backend API is offline." : "Invalid username or password.");
    nav(loc.state?.from || (isAdmin(u) ? "/admin-dashboard" : "/dashboard"), { replace: true });
  };

  return (
    <AuthShell title="trafiQ Ai Console" subtitle="Enterprise DDoS protection & AI edge telemetry" offline={offline}>
      {error && <div className="error-box">{error}</div>}
      <form onSubmit={submit}>
        <label>Username</label>
        <input className="form-input" autoFocus value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} required disabled={offline} />
        <label>Password</label>
        <input className="form-input" type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required disabled={offline} />
        <button type="submit" className="primary-btn" disabled={busy || offline}>{busy ? "Signing in…" : "Sign In"}</button>
      </form>
      <GoogleSignIn onSuccess={googleSuccess} onError={googleError} disabled={offline} />
      <div className="auth-link">Need a monitoring account? <Link to="/register">Register</Link></div>
    </AuthShell>
  );
}

export function Register() {
  const { user, needsSetup, authReady, backendInfo, register, loginWithGoogle } = useApp();
  const nav = useNavigate();
  const [form, setForm] = useState({ username: "", email: "", password1: "", password2: "" });
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  // Hooks must always run in the same order before any conditional returns
  const googleSuccess = useCallback(async (credential) => {
    const u = await loginWithGoogle(credential);
    nav(isAdmin(u) ? "/admin-dashboard" : "/dashboard", { replace: true });
  }, [loginWithGoogle, nav]);
  const googleError = useCallback((message) => setError(message), []);

  if (user) return <Navigate to="/dashboard" replace />;
  if (authReady && needsSetup) return <InitialSetup />;

  const offline = authReady && !backendInfo?.ok;
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  const submit = async (e) => {
    e.preventDefault();
    if (form.password1 !== form.password2) return setError("The two password fields didn’t match.");
    setBusy(true);
    try {
      await register({ username: form.username, email: form.email, password: form.password1 });
      nav("/dashboard", { replace: true });
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthShell title="Create Account" subtitle="Protect and monitor your production domains" offline={offline}>
      <form onSubmit={submit}>
        <label>Username</label><input className="form-input" value={form.username} onChange={set("username")} required disabled={offline} />
        <label>Email</label><input className="form-input" type="email" value={form.email} onChange={set("email")} required disabled={offline} />
        <label>Password (min 8 characters)</label><input className="form-input" type="password" value={form.password1} onChange={set("password1")} required minLength={8} disabled={offline} />
        <label>Confirm Password</label><input className="form-input" type="password" value={form.password2} onChange={set("password2")} required minLength={8} disabled={offline} />
        {error && <div className="error-box">{error}</div>}
        <button type="submit" className="primary-btn" disabled={busy || offline}>{busy ? "Creating Account…" : "Create Account"}</button>
      </form>
      <GoogleSignIn onSuccess={googleSuccess} onError={googleError} disabled={offline} />
      <div className="auth-link">Already registered? <Link to="/login">Sign in</Link></div>
    </AuthShell>
  );
}
