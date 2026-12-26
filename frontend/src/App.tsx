import { MotionConfig } from 'framer-motion';
import { lazy, Suspense } from 'react';
import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { Layout } from './components/Layout';
import { Spinner } from './components/ui';
import { useAuth } from './context/AuthContext';
import { ScanProvider } from './context/ScanContext';
import Login from './pages/Login';

const Dashboard = lazy(() => import('./pages/Dashboard'));
const NewScan = lazy(() => import('./pages/NewScan'));
const History = lazy(() => import('./pages/History'));
const Compare = lazy(() => import('./pages/Compare'));
const ScanDetails = lazy(() => import('./pages/ScanDetails'));
const UATGenerator = lazy(() => import('./pages/UATGenerator'));
const LoadTesting = lazy(() => import('./pages/LoadTesting'));
const Reports = lazy(() => import('./pages/Reports'));

function Protected() {
  const { user, loading } = useAuth();
  const location = useLocation();
  if (loading) return <Spinner />;
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  return <ScanProvider key={user.uid}><Suspense fallback={<Spinner />}><Layout /></Suspense></ScanProvider>;
}

export default function App() {
  return (
    <MotionConfig reducedMotion="user">
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route element={<Protected />}>
          <Route index element={<Dashboard />} />
          <Route path="scan" element={<NewScan />} />
          <Route path="history" element={<History />} />
          <Route path="compare" element={<Compare />} />
          <Route path="scans/:id" element={<ScanDetails />} />
          <Route path="uat" element={<UATGenerator />} />
          <Route path="load" element={<LoadTesting />} />
          <Route path="reports" element={<Reports />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </MotionConfig>
  );
}
