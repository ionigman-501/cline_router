import { Outlet, useLocation, useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AppShell,
  Badge,
  Burger,
  Button,
  Group,
  NavLink,
  Text,
  Title,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import {
  IconBrandFirefox,
  IconDashboard,
  IconHistory,
  IconNetwork,
  IconSettings,
  IconShieldLock,
  IconWorld,
} from '@tabler/icons-react';
import { api } from '../api';

const nav = [
  { label: 'Overview', path: '/', icon: IconDashboard },
  { label: 'DHCP', path: '/dhcp', icon: IconNetwork },
  { label: 'DNS', path: '/dns', icon: IconWorld },
  { label: 'Firewall', path: '/firewall', icon: IconShieldLock },
  { label: 'VPN', path: '/vpn', icon: IconBrandFirefox },
  { label: 'Audit', path: '/audit', icon: IconHistory },
  { label: 'Settings', path: '/settings', icon: IconSettings },
];

export default function Layout() {
  const navigate = useNavigate();
  const location = useLocation();
  const queryClient = useQueryClient();
  const { data: me } = useQuery({ queryKey: ['me'], queryFn: api.me });
  const [navOpened, { toggle, close }] = useDisclosure(false);

  async function logout() {
    try {
      await api.logout();
    } finally {
      queryClient.clear();
      navigate('/login');
    }
  }

  return (
    <AppShell
      header={{ height: 60 }}
      navbar={{ width: 220, breakpoint: 'sm', collapsed: { mobile: !navOpened } }}
      padding="md"
    >
      <AppShell.Header>
        <Group h="100%" px="md" justify="space-between">
          <Group>
            <Burger opened={navOpened} onClick={toggle} hiddenFrom="sm" size="sm" aria-label="Toggle navigation" />
            <Title order={4}>RouterDash</Title>
            <Badge variant="light" color="teal">
              LAN only
            </Badge>
          </Group>
          <Group>
            {me && (
              <Text size="sm" c="dimmed">
                {me.username}
              </Text>
            )}
            <Button size="xs" variant="default" onClick={() => void logout()}>
              Sign out
            </Button>
          </Group>
        </Group>
      </AppShell.Header>

      <AppShell.Navbar p="xs">
        {nav.map((item) => (
          <NavLink
            key={item.path}
            label={item.label}
            leftSection={<item.icon size={18} stroke={1.5} />}
            active={
              item.path === '/'
                ? location.pathname === '/'
                : location.pathname.startsWith(item.path)
            }
            onClick={() => {
              navigate(item.path);
              close();
            }}
          />
        ))}
      </AppShell.Navbar>

      <AppShell.Main>
        <Outlet />
      </AppShell.Main>
    </AppShell>
  );
}
