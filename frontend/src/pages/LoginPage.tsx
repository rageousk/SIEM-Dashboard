import { useEffect, useRef, useCallback } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';

import { loginUser, isAuthenticated } from '../services/auth';

import './LoginPage.css';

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

  /* ---------------- TOKEN HANDLER (OAuth redirect) ---------------- */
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
        pulseSpeed: 0.004 + Math.random() * 0.006, // Slower glow frequency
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
        pulseSpeed: 0.003 + Math.random() * 0.005, // Slower glow frequency
        time: Math.random() * 100,
      });
    }

    // Circuit nodes (junction points)
    interface CircuitNode {
      x: number;
      y: number;
      radius: number;
      pulseSpeed: number;
      pulseOffset: number;
      time: number;
    }

    const nodes: CircuitNode[] = [];
    for (let i = 0; i < 12; i++) {
      nodes.push({
        x: canvas.width * 0.2 + Math.random() * canvas.width * 0.6,
        y: canvas.height * 0.2 + Math.random() * canvas.height * 0.6,
        radius: 3 + Math.random() * 4,
        pulseSpeed: 0.005 + Math.random() * 0.008, // Slower glow frequency
        pulseOffset: Math.random() * Math.PI * 2,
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

      // Draw horizontal circuit traces from edges toward center (individual glow fade in/out)
      traces.forEach(t => {
        t.time += t.pulseSpeed;
        // Each line glows with slow frequency, staying on longer (square-ish wave)
        const wave = Math.sin(t.time + t.pulseOffset);
        // Transform sine wave to have longer "on" period (glows for ~0.5s longer)
        const normalizedWave = (wave + 1) / 2; // Convert -1..1 to 0..1
        const shapedWave = normalizedWave < 0.3 ? 0 : normalizedWave > 0.7 ? 1 : (normalizedWave - 0.3) / 0.4; // Stays high longer
        const fadeOpacity = 0.1 + 0.3 * shapedWave;

        // Draw main horizontal trace with individual glow
        ctx.strokeStyle = `rgba(0, 180, 255, ${fadeOpacity})`;
        ctx.lineWidth = 3;
        ctx.shadowBlur = 10 * (fadeOpacity / 0.4); // Glow intensity follows opacity
        ctx.shadowColor = `rgba(0, 212, 255, ${fadeOpacity})`;
        ctx.beginPath();
        ctx.moveTo(t.startX, t.y);
        ctx.lineTo(t.endX, t.y);
        ctx.stroke();
        ctx.shadowBlur = 0;

        // Draw vertical branch if present (also with individual glow)
        if (t.hasVertical) {
          const vWave = Math.sin(t.time * 0.8 + t.pulseOffset + 1);
          const vNormalized = (vWave + 1) / 2;
          const vShaped = vNormalized < 0.3 ? 0 : vNormalized > 0.7 ? 1 : (vNormalized - 0.3) / 0.4;
          const vFadeOpacity = 0.08 + 0.2 * vShaped;
          ctx.strokeStyle = `rgba(0, 180, 255, ${vFadeOpacity})`;
          ctx.lineWidth = 2.5;
          ctx.shadowBlur = 8 * (vFadeOpacity / 0.32);
          ctx.shadowColor = `rgba(0, 212, 255, ${vFadeOpacity})`;
          ctx.beginPath();
          ctx.moveTo(t.verticalX, t.verticalStart);
          ctx.lineTo(t.verticalX, t.verticalEnd);
          ctx.stroke();
          ctx.shadowBlur = 0;
        }
      });

      // Draw vertical connecting traces (individual glow fade in/out)
      verticalTraces.forEach(v => {
        v.time += v.pulseSpeed;
        // Slower glow with longer "on" period
        const vWave = Math.sin(v.time + v.pulseOffset);
        const vNormalized = (vWave + 1) / 2;
        const vShaped = vNormalized < 0.3 ? 0 : vNormalized > 0.7 ? 1 : (vNormalized - 0.3) / 0.4;
        const fadeOpacity = 0.08 + 0.2 * vShaped;

        ctx.strokeStyle = `rgba(0, 180, 255, ${fadeOpacity})`;
        ctx.lineWidth = 2.5;
        ctx.shadowBlur = 8 * (fadeOpacity / 0.32);
        ctx.shadowColor = `rgba(0, 212, 255, ${fadeOpacity})`;
        ctx.beginPath();
        ctx.moveTo(v.x, v.startY);
        ctx.lineTo(v.x, v.endY);
        ctx.stroke();
        ctx.shadowBlur = 0;
      });

      // Draw circuit nodes (junction points) - individual glow fade in/out (slower, longer on)
      nodes.forEach(n => {
        n.time += n.pulseSpeed;
        // Slower glow with longer "on" period
        const nWave = Math.sin(n.time + n.pulseOffset);
        const nNormalized = (nWave + 1) / 2;
        const nShaped = nNormalized < 0.3 ? 0 : nNormalized > 0.7 ? 1 : (nNormalized - 0.3) / 0.4;
        const nodeGlow = 0.2 + 0.8 * nShaped;

        // Outer glow (individual fade)
        ctx.shadowBlur = 15 * nodeGlow;
        ctx.shadowColor = `rgba(0, 212, 255, ${0.4 * nodeGlow})`;
        ctx.fillStyle = `rgba(0, 212, 255, ${0.25 * nodeGlow})`;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius + 3, 0, Math.PI * 2);
        ctx.fill();

        // Inner circle (bright with individual fade)
        ctx.shadowBlur = 0;
        ctx.fillStyle = `rgba(200, 240, 255, ${0.6 * nodeGlow})`;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2);
        ctx.fill();

        // Draw connecting stubs (with individual glow)
        ctx.strokeStyle = `rgba(0, 212, 255, ${0.4 * nodeGlow})`;
        ctx.lineWidth = 2.5;
        const stubLen = 10;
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
        // Top stub
        ctx.beginPath();
        ctx.moveTo(n.x, n.y - n.radius);
        ctx.lineTo(n.x, n.y - n.radius - stubLen);
        ctx.stroke();
        // Bottom stub
        ctx.beginPath();
        ctx.moveTo(n.x, n.y + n.radius);
        ctx.lineTo(n.x, n.y + n.radius + stubLen);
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

  const isDenied = new URLSearchParams(location.search).get('error') === 'unauthorized';

  return (
    <div className="login-page">
      <canvas ref={canvasRef} className="cyber-canvas" />

      <div className={`login-panel${isDenied ? ' login-panel--denied' : ''}`}>
        <div className="login-brand">
          <span>AI</span>
          <span className="login-brand-accent">·SIEM</span>
        </div>

        {isDenied ? (
          <>
            <div className="login-shield-icon login-shield-icon--denied">
              <svg width="34" height="34" viewBox="0 0 24 24" fill="none"
                   stroke="currentColor" strokeWidth="1.5"
                   strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 2L3 7v5c0 5.25 3.75 10.15 9 11.25C17.25 22.15 21 17.25 21 12V7L12 2z" />
                <path d="M15 9l-6 6M9 9l6 6" />
              </svg>
            </div>

            <h1 className="login-h1--denied">Access Denied</h1>

            <p className="login-p--denied">
              That account isn't authorized to use this system.<br />
              Please try signing in with an approved account.
            </p>

            <div className="sso-divider">
              <span>Try a different account</span>
            </div>

            <div className="sso-buttons">
              <button className="sso-button google" onClick={handleGoogleLogin}>
                <GoogleIcon />
                <span>Sign in with Google</span>
              </button>
              <button className="sso-button microsoft" onClick={handleMicrosoftLogin}>
                <MicrosoftIcon />
                <span>Sign in with Microsoft</span>
              </button>
            </div>
          </>
        ) : (
          <>
            <div className="login-shield-icon">
              <svg width="34" height="34" viewBox="0 0 24 24" fill="none"
                   stroke="currentColor" strokeWidth="1.5"
                   strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 2L3 7v5c0 5.25 3.75 10.15 9 11.25C17.25 22.15 21 17.25 21 12V7L12 2z" />
                <path d="M9 12l2 2 4-4" />
              </svg>
            </div>

            <h1>Secure Access</h1>

            <p>
              Sign in to the AI·SIEM Dashboard. This system is restricted
              to authorized team members only.
            </p>

            <div className="sso-divider">
              <span>Sign in with</span>
            </div>

            <div className="sso-buttons">
              <button className="sso-button google" onClick={handleGoogleLogin}>
                <GoogleIcon />
                <span>Sign in with Google</span>
              </button>
              <button className="sso-button microsoft" onClick={handleMicrosoftLogin}>
                <MicrosoftIcon />
                <span>Sign in with Microsoft</span>
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}