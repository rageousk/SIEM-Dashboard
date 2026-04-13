import { Routes, Route } from 'react-router-dom';
import DashboardPage from './pages/DashboardPage';
import AIChatPage from './pages/AIChatPage';

function App() {
  return (
    <Routes>
      <Route path="/" element={<DashboardPage />} />
      <Route path="/chat" element={<AIChatPage />} />
    </Routes>
  );
}

export default App;