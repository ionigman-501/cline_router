import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Center, Loader } from '@mantine/core';
import { api } from './api';
import LoginPage from './pages/LoginPage';
import EnrollPage from './pages/EnrollPage';
import Layout from './pages/Layout';
import OverviewPage from './pages/OverviewPage';
import DhcpPage from './pages/DhcpPage';
import FirewallPage from './pages/FirewallPage';
import VpnPage from './pages/VpnPage';
import AuditPage from './pages/AuditPage';
import DnsPage from './pages/DnsPage';
import SettingsPage from './pages/SettingsPage';

function RequireAuth({ children }: { children: React.ReactNode }) {
  const location = useLocation();
  const { data, isLoading, isError } = useQuery({
    queryKey: ['me'],
    queryFn: api.me,
  });

  if (isLoading) {
    return (
      <Center mih="100vh">
        <Loader />
      </Center>
    );
  }
  if (isError || !data) {
    return <Navigate to="/login" replace state={{ from: location }} />;
  }
  if (data.scope === 'enroll') {
    return <Navigate to="/enroll" replace />;
  }
  return <>{children}</>;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/enroll" element={<EnrollPage />} />
      <Route
        path="/"
        element={
          <RequireAuth>
            <Layout />
          </RequireAuth>
        }
      >
        <Route index element={<OverviewPage />} />
        <Route path="dhcp" element={<DhcpPage />} />
        <Route path="dns" element={<DnsPage />} />
        <Route path="firewall" element={<FirewallPage />} />
        <Route path="vpn" element={<VpnPage />} />
        <Route path="audit" element={<AuditPage />} />
        <Route path="settings" element={<SettingsPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
