<<<<<<< HEAD
import { Routes, Route } from 'react-router-dom';
import DashboardPage from './pages/DashboardPage';
import AIChatPage from './pages/AIChatPage';
=======
import { type ReactNode } from 'react';
import { Routes, Route, Navigate, useLocation } from 'react-router-dom';
import DashboardPage from './pages/DashboardPage';
import AIChatPage from './pages/AIChatPage';
import LoginPage from './pages/LoginPage';
import { isAuthenticated } from './services/auth';

function RequireAuth({ children }: { children: ReactNode }) {
  const location = useLocation();

  // FIX: Redirect to /login if not authenticated, passing the intended destination
  if (!isAuthenticated()) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  return children;
}
>>>>>>> 0129c40 (Added login page with google sign in functionality)

function App() {
  return (
    <Routes>
<<<<<<< HEAD
      <Route path="/" element={<DashboardPage />} />
      <Route path="/chat" element={<AIChatPage />} />
=======
      <Route path="/" element={<RequireAuth><DashboardPage /></RequireAuth>} />
      <Route path="/chat" element={<RequireAuth><AIChatPage /></RequireAuth>} />
      <Route path="/login" element={<LoginPage />} />
      <Route path="*" element={<Navigate to="/" replace />} />
>>>>>>> 0129c40 (Added login page with google sign in functionality)
    </Routes>
  );
}

export default App;