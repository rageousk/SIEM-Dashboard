import { useState, useEffect, useRef, useCallback } from 'react';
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

  const canvasRef = useRef<HTMLCanvasElement>(null);

  const drawCyberAnimation = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;

    const particles: { x: number; y: number; speed: number; size: number; opacity: number }[] = [];
    for (let i = 0; i < 80; i++) {
      particles.push({
        x: Math.random() * canvas.width,
        y: Math.random() * canvas.height,
        speed: 0.3 + Math.random() * 0.7,
        size: 1 + Math.random() * 2,
        opacity: 0.1 + Math.random() * 0.4,
      });
    }

    const lines: { x1: number; y1: number; x2: number; y2: number; opacity: number }[] = [];
    for (let i = 0; i < 30; i++) {
      lines.push({
        x1: Math.random() * canvas.width,
        y1: Math.random() * canvas.height,
        x2: Math.random() * canvas.width,
        y2: Math.random() * canvas.height,
        opacity: 0.05 + Math.random() * 0.1,
      });
    }

    const animate = () => {
      if (!ctx || !canvas) return;
      ctx.clearRect(0, 0, canvas.width, canvas.height);

      // Draw grid lines
      ctx.strokeStyle = 'rgba(0, 212, 255, 0.05)';
      ctx.lineWidth = 1;
      const gridSize = 50;
      for (let x = 0; x < canvas.width; x += gridSize) {
        ctx.beginPath();
        ctx.moveTo(x, 0);
        ctx.lineTo(x, canvas.height);
        ctx.stroke();
      }
      for (let y = 0; y < canvas.height; y += gridSize) {
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(canvas.width, y);
        ctx.stroke();
      }

      // Draw moving particles
      particles.forEach(p => {
        ctx.fillStyle = `rgba(0, 212, 255, ${p.opacity})`;
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.size, 0, Math.PI * 2);
        ctx.fill();
        p.y += p.speed;
        if (p.y > canvas.height) {
          p.y = 0;
          p.x = Math.random() * canvas.width;
        }
      });

      // Draw connecting lines
      lines.forEach(l => {
        ctx.strokeStyle = `rgba(0, 212, 255, ${l.opacity})`;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(l.x1, l.y1);
        ctx.lineTo(l.x2, l.y2);
        ctx.stroke();
      });

      requestAnimationFrame(animate);
    };
    animate();
  }, []);

  useEffect(() => {
    drawCyberAnimation();
    const handleResize = () => drawCyberAnimation();
    window.addEventListener('resize', handleResize);
    return () => window.removeEventListener('resize', handleResize);
  }, [drawCyberAnimation]);

  return (
    <div className="login-page">
      <canvas ref={canvasRef} className="cyber-canvas" />
      <div className="login-panel">
        <div className="login-brand">
          <span>AI</span>
          <span className="login-brand-accent">·SIEM</span>
        </div>

        <h1 style={{ textAlign: 'center' }}>
          SIEM Dashboard Login
        </h1>

        <p style={{ textAlign: 'center'}}>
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
            Microsoft
          </button>
        </div>
      </div>
    </div>
  );
}