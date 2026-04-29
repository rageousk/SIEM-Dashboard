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

    // Circuit board traces - horizontal lines entering from left/right edges toward center
    interface CircuitTrace {
      y: number;
      startX: number;
      endX: number;
      direction: number; // 1 for left-to-right, -1 for right-to-left
      pulseOffset: number;
      pulseSpeed: number;
      hasVertical: boolean;
      verticalX: number;
      verticalStart: number;
      verticalEnd: number;
      time: number;
    }

    const traces: CircuitTrace[] = [];
    const centerX = canvas.width / 2;
    const traceCount = 20;

    for (let i = 0; i < traceCount; i++) {
      const y = (canvas.height / (traceCount + 1)) * (i + 1);
      const fromLeft = i % 2 === 0;
      traces.push({
        y: y,
        startX: fromLeft ? 0 : canvas.width,
        endX: centerX + (Math.random() - 0.5) * 200,
        direction: fromLeft ? 1 : -1,
        pulseOffset: Math.random() * Math.PI * 2,
        pulseSpeed: 0.015 + Math.random() * 0.02,
        hasVertical: Math.random() > 0.5,
        verticalX: centerX + (Math.random() - 0.5) * 300,
        verticalStart: y - 30 - Math.random() * 50,
        verticalEnd: y + 30 + Math.random() * 50,
        time: Math.random() * 100,
      });
    }

    // Vertical connecting traces
    interface VerticalTrace {
      x: number;
      startY: number;
      endY: number;
      pulseOffset: number;
      pulseSpeed: number;
      time: number;
    }

    const verticalTraces: VerticalTrace[] = [];
    for (let i = 0; i < 10; i++) {
      verticalTraces.push({
        x: canvas.width * 0.3 + Math.random() * canvas.width * 0.4,
        startY: Math.random() * canvas.height * 0.3,
        endY: canvas.height * 0.7 + Math.random() * canvas.height * 0.3,
        pulseOffset: Math.random() * Math.PI * 2,
        pulseSpeed: 0.01 + Math.random() * 0.02,
        time: Math.random() * 100,
      });
    }

    // Circuit nodes (junction points)
    interface CircuitNode {
      x: number;
      y: number;
      radius: number;
      pulseSpeed: number;
      time: number;
    }

    const nodes: CircuitNode[] = [];
    for (let i = 0; i < 12; i++) {
      nodes.push({
        x: canvas.width * 0.2 + Math.random() * canvas.width * 0.6,
        y: canvas.height * 0.2 + Math.random() * canvas.height * 0.6,
        radius: 3 + Math.random() * 4,
        pulseSpeed: 0.02 + Math.random() * 0.03,
        time: Math.random() * 100,
      });
    }

    // Floating electric particles
    const particles: { x: number; y: number; speed: number; size: number; opacity: number }[] = [];
    for (let i = 0; i < 50; i++) {
      particles.push({
        x: Math.random() * canvas.width,
        y: Math.random() * canvas.height,
        speed: 0.3 + Math.random() * 0.7,
        size: 1 + Math.random() * 2,
        opacity: 0.1 + Math.random() * 0.4,
      });
    }

    const animate = () => {
      if (!ctx || !canvas) return;
      ctx.clearRect(0, 0, canvas.width, canvas.height);

      // Draw faint grid
      ctx.strokeStyle = 'rgba(0, 212, 255, 0.03)';
      ctx.lineWidth = 1;
      const gridSize = 60;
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

      // Draw horizontal circuit traces from edges toward center
      traces.forEach(t => {
        t.time += t.pulseSpeed;
        const pulsePos = ((t.time + t.pulseOffset) % (Math.PI * 2)) / (Math.PI * 2);

        // Draw main horizontal trace
        const gradient = ctx.createLinearGradient(t.startX, t.y, t.endX, t.y);
        const baseOpacity = 0.15 + 0.1 * Math.sin(t.time);
        gradient.addColorStop(0, `rgba(0, 150, 255, ${baseOpacity * 0.3})`);
        gradient.addColorStop(0.5, `rgba(0, 212, 255, ${baseOpacity})`);
        gradient.addColorStop(1, `rgba(0, 150, 255, ${baseOpacity * 0.5})`);

        ctx.strokeStyle = gradient;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.moveTo(t.startX, t.y);
        ctx.lineTo(t.endX, t.y);
        ctx.stroke();

        // Draw pulse moving along trace
        const pulseX = t.startX + (t.endX - t.startX) * pulsePos;
        const pulseGlow = 0.6 + 0.4 * Math.sin(t.time * 3 + t.pulseOffset);
        ctx.shadowBlur = 12 * pulseGlow;
        ctx.shadowColor = 'rgba(0, 212, 255, 0.9)';
        ctx.fillStyle = `rgba(200, 240, 255, ${pulseGlow})`;
        ctx.beginPath();
        ctx.arc(pulseX, t.y, 2.5, 0, Math.PI * 2);
        ctx.fill();
        ctx.shadowBlur = 0;

        // Draw vertical branch if present
        if (t.hasVertical) {
          const vGradient = ctx.createLinearGradient(t.verticalX, t.verticalStart, t.verticalX, t.verticalEnd);
          vGradient.addColorStop(0, `rgba(0, 150, 255, ${baseOpacity * 0.5})`);
          vGradient.addColorStop(1, `rgba(0, 212, 255, ${baseOpacity * 0.8})`);

          ctx.strokeStyle = vGradient;
          ctx.lineWidth = 1.5;
          ctx.beginPath();
          ctx.moveTo(t.verticalX, t.verticalStart);
          ctx.lineTo(t.verticalX, t.verticalEnd);
          ctx.stroke();

          // Vertical pulse
          const vPulsePos = ((t.time * 0.7 + t.pulseOffset) % (Math.PI * 2)) / (Math.PI * 2);
          const vPulseY = t.verticalStart + (t.verticalEnd - t.verticalStart) * vPulsePos;
          ctx.shadowBlur = 8;
          ctx.shadowColor = 'rgba(0, 212, 255, 0.7)';
          ctx.fillStyle = `rgba(200, 240, 255, ${pulseGlow * 0.8})`;
          ctx.beginPath();
          ctx.arc(t.verticalX, vPulseY, 1.5, 0, Math.PI * 2);
          ctx.fill();
          ctx.shadowBlur = 0;
        }
      });

      // Draw vertical connecting traces
      verticalTraces.forEach(v => {
        v.time += v.pulseSpeed;
        const baseOpacity = 0.12 + 0.08 * Math.sin(v.time);

        ctx.strokeStyle = `rgba(0, 180, 255, ${baseOpacity})`;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.moveTo(v.x, v.startY);
        ctx.lineTo(v.x, v.endY);
        ctx.stroke();

        // Pulse moving vertically
        const pulsePos = ((v.time + v.pulseOffset) % (Math.PI * 2)) / (Math.PI * 2);
        const pulseY = v.startY + (v.endY - v.startY) * pulsePos;
        const pulseGlow = 0.5 + 0.5 * Math.sin(v.time * 2 + v.pulseOffset);
        ctx.shadowBlur = 10 * pulseGlow;
        ctx.shadowColor = 'rgba(0, 212, 255, 0.8)';
        ctx.fillStyle = `rgba(200, 240, 255, ${pulseGlow})`;
        ctx.beginPath();
        ctx.arc(v.x, pulseY, 2, 0, Math.PI * 2);
        ctx.fill();
        ctx.shadowBlur = 0;
      });

      // Draw circuit nodes (junction points)
      nodes.forEach(n => {
        n.time += n.pulseSpeed;
        const nodePulse = 0.4 + 0.6 * Math.sin(n.time);

        // Outer glow
        ctx.shadowBlur = 15 * nodePulse;
        ctx.shadowColor = 'rgba(0, 212, 255, 0.5)';
        ctx.fillStyle = `rgba(0, 212, 255, ${0.3 + 0.2 * nodePulse})`;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius + 2, 0, Math.PI * 2);
        ctx.fill();

        // Inner circle
        ctx.shadowBlur = 0;
        ctx.fillStyle = `rgba(200, 240, 255, ${0.6 + 0.3 * nodePulse})`;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2);
        ctx.fill();

        // Draw small connecting stubs (like circuit pads)
        ctx.strokeStyle = `rgba(0, 212, 255, ${0.3 + 0.2 * nodePulse})`;
        ctx.lineWidth = 1.5;
        const stubLen = 8;
        // Right stub
        ctx.beginPath();
        ctx.moveTo(n.x + n.radius, n.y);
        ctx.lineTo(n.x + n.radius + stubLen, n.y);
        ctx.stroke();
        // Left stub
        ctx.beginPath();
        ctx.moveTo(n.x - n.radius, n.y);
        ctx.lineTo(n.x - n.radius - stubLen, n.y);
        ctx.stroke();
      });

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