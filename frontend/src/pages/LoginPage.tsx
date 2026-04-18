import { useState, useEffect } from 'react';
import {
  Navigate,
  useLocation,
  useNavigate,
  type Location,
} from 'react-router-dom';

import {
  loginUser,
  isAuthenticated,
  loginWithEmail,
} from '../services/auth';

import './LoginPage.css';

interface LocationState {
  from?: Location;
}

/* ---------------- ICONS ---------------- */

const GoogleIcon = () => (
  <svg width="18" height="18" viewBox="0 0 48 48">
    <path fill="#EA4335" d="M24 9.5c3.54 0 6.72 1.22 9.21 3.6l6.85-6.85C35.98 2.69 30.28 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.2C12.44 13.13 17.77 9.5 24 9.5z"/>
    <path fill="#4285F4" d="M46.1 24.5c0-1.57-.14-3.09-.4-4.5H24v9h12.7c-.58 3-2.27 5.52-4.82 7.24l7.4 5.73C43.98 37.09 46.1 31.35 46.1 24.5z"/>
    <path fill="#FBBC05" d="M10.54 28.42a14.5 14.5 0 010-8.84l-7.98-6.2A23.9 23.9 0 000 24c0 3.84.92 7.47 2.56 10.62l7.98-6.2z"/>
    <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.9-5.8l-7.4-5.73c-2.05 1.37-4.67 2.18-8.5 2.18-6.23 0-11.56-3.63-13.46-8.9l-7.98 6.2C6.51 42.62 14.62 48 24 48z"/>
  </svg>
);

const MicrosoftIcon = () => (
  <svg width="18" height="18" viewBox="0 0 23 23">
    <rect width="10" height="10" fill="#F25022" />
    <rect x="12" width="10" height="10" fill="#7FBA00" />
    <rect y="12" width="10" height="10" fill="#00A4EF" />
    <rect x="12" y="12" width="10" height="10" fill="#FFB900" />
  </svg>
);

/* ---------------- COMPONENT ---------------- */

export default function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();

  const [email, setEmail] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const from =
    (location.state as LocationState)?.from?.pathname || '/';

  /* ---------------- GOOGLE TOKEN HANDLER ---------------- */
  useEffect(() => {
    const params = new URLSearchParams(location.search);
    const token = params.get('token');

    if (token) {
      loginUser(token);
      navigate('/', { replace: true });
    }
  }, [location, navigate]);

  /* ---------------- AUTO REDIRECT IF LOGGED IN ---------------- */
  if (isAuthenticated()) {
    return <Navigate to="/" replace />;
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();

    setError('');
    setLoading(true);

    const result = await loginWithEmail(email);

    if ('error' in result) {
      setError(result.error);
      setLoading(false);
      return;
    }

    loginUser(result.token);
    navigate(from, { replace: true });

    setLoading(false);
  };

  const handleGoogleLogin = () => {
    window.location.href = 'http://localhost:5000/auth/google';
  };

  const handleMicrosoftLogin = () => {
    window.location.href = 'http://localhost:5000/auth/microsoft';
  };

  return (
    <div className="login-page">
      <div className="login-panel">
        <div className="login-brand">
          <span>AI</span>
          <span className="login-brand-accent">·SIEM</span>
        </div>

        <h1 style={{ textAlign: 'center' }}>
          SIEM Dashboard Login
        </h1>

        <p style={{ textAlign: 'center' }}>
          Please enter your email address to sign in
        </p>

        {/* EMAIL LOGIN */}
        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label htmlFor="email">Email</label>

            <input
              type="email"
              id="email"
              value={email}
              placeholder='DOES NOT WORK YET'
              onChange={(e) => setEmail(e.target.value)}
              disabled={loading}
              required
            />
          </div>

          {error && (
            <div className="error-message">{error}</div>
          )}

          <button
            type="submit"
            className="login-submit"
            disabled={loading}
          >
            {loading ? 'Signing in...' : 'Sign In'}
          </button>
        </form>

        {/* OR DIVIDER */}
        <div className="login-note" style={{ textAlign: 'center' }}>
          Or continue with
        </div>

        {/* SOCIAL LOGIN */}
        <div className="social-buttons">
          <button
            className="auth-button google"
            onClick={handleGoogleLogin}
            disabled={loading}
          >
            <GoogleIcon />
            Google
          </button>

          <button
            className="auth-button microsoft"
            onClick={handleMicrosoftLogin}
            disabled={loading}
          >
            <MicrosoftIcon />
            Microsoft (WIP)
          </button>
        </div>
      </div>
    </div>
  );
}