import { type ReactNode } from 'react';
import { Routes, Route, Navigate, useLocation } from 'react-router-dom';
import DashboardPage from './pages/DashboardPage';
import AIChatPage from './pages/AIChatPage';
import LoginPage from './pages/LoginPage';
import { isAuthenticated } from './services/auth';
 
function RequireAuth({ children }: { children: ReactNode }) {
  const location = useLocation();
 
  if (!isAuthenticated()) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }
 
  return children;
}
 
function App() {
  return (
    <Routes>
      <Route path="/" element={<RequireAuth><DashboardPage /></RequireAuth>} />
      <Route path="/chat" element={<RequireAuth><AIChatPage /></RequireAuth>} />
      <Route path="/login" element={<LoginPage />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
 
export default App;
 