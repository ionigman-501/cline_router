import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { modals } from '@mantine/modals';
import { notifications } from '@mantine/notifications';
import { LineChart } from '@mantine/charts';
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Center,
  Group,
  Loader,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import { IconPlus, IconTrash } from '@tabler/icons-react';
import { ApiError, api } from '../api';

function errMsg(e: unknown): string {
  return e instanceof ApiError ? e.message : String(e);
}

export default function DhcpPage() {
  const queryClient = useQueryClient();
  const leasesQ = useQuery({
    queryKey: ['dhcp-leases'],
    queryFn: api.dhcpLeases,
    refetchInterval: 30_000,
  });
  const resQ = useQuery({
    queryKey: ['dhcp-reservations'],
    queryFn: api.dhcpReservations,
    refetchInterval: 60_000,
  });
  const historyQ = useQuery({
    queryKey: ['lease-history'],
    queryFn: api.dhcpHistory,
    refetchInterval: 60_000,
  });

  const [resIp, setResIp] = useState('');
  const [resMac, setResMac] = useState('');
  const [resName, setResName] = useState('');

  const notifyErr = (e: unknown) =>
    notifications.show({ color: 'red', title: 'Action failed', message: errMsg(e) });

  const expireMut = useMutation({
    mutationFn: (target: string) => api.leaseExpire(target),
    onSuccess: (_r, target) => {
      queryClient.invalidateQueries({ queryKey: ['dhcp-leases'] });
      notifications.show({
        color: 'green',
        message: `Lease ${target} expired — the client gets a fresh address on renewal.`,
      });
    },
    onError: notifyErr,
  });

  const reserveMut = useMutation({
    mutationFn: (vars: { ip: string; mac: string; name: string }) =>
      api.reservationUpdate('reserve', vars),
    onSuccess: (_r, vars) => {
      queryClient.invalidateQueries({ queryKey: ['dhcp-reservations'] });
      setResIp('');
      setResMac('');
      setResName('');
      notifications.show({
        color: 'green',
        message: `Reserved ${vars.ip} for ${vars.name}`,
      });
    },
    onError: notifyErr,
  });

  const unreserveMut = useMutation({
    mutationFn: (name: string) => api.reservationUpdate('unreserve', { name }),
    onSuccess: (_r, name) => {
      queryClient.invalidateQueries({ queryKey: ['dhcp-reservations'] });
      notifications.show({ color: 'green', message: `Removed reservation ${name}` });
    },
    onError: notifyErr,
  });

  function confirmExpire(ip: string, hostname: string) {
    modals.openConfirmModal({
      title: `Expire lease ${ip}?`,
      children: (
        <Text size="sm">
          The lease for {hostname || ip} is deleted live via the Kea control
          socket. The client will be offered a new address on its next renewal
          (reconnect or reboot to force it).
        </Text>
      ),
      labels: { confirm: 'Expire lease', cancel: 'Cancel' },
      confirmProps: { color: 'orange' },
      onConfirm: () => expireMut.mutate(ip),
    });
  }

  function confirmUnreserve(name: string, source: string) {
    modals.openConfirmModal({
      title: `Remove reservation '${name}'?`,
      children: (
        <Text size="sm">
          {source === 'ansible'
            ? "This reservation is managed by Ansible (dhcp_static_hosts in group_vars) — removing it here is temporary and it will return on the next playbook run. Remove it from group_vars to make it permanent."
            : 'The runtime reservation is removed and kea-dhcp4-server is restarted.'}
        </Text>
      ),
      labels: { confirm: 'Remove', cancel: 'Cancel' },
      confirmProps: { color: 'red' },
      onConfirm: () => unreserveMut.mutate(name),
    });
  }

  if (leasesQ.isLoading && resQ.isLoading) {
    return (
      <Center mih={300}>
        <Loader />
      </Center>
    );
  }

  const leases = leasesQ.data?.leases ?? [];
  const reservations = resQ.data?.reservations ?? [];

  return (
    <Stack gap="lg">
      <Title order={3}>DHCP (Kea)</Title>

      <Card withBorder radius="md" p="md">
        <Text fw={600} mb="sm">
          Active leases ({leases.length})
        </Text>
        {leasesQ.isError ? (
          <Alert color="orange">{errMsg(leasesQ.error)}</Alert>
        ) : leases.length === 0 ? (
          <Text size="sm" c="dimmed">
            No active leases.
          </Text>
        ) : (
          <Table striped highlightOnHover verticalSpacing={6}>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>IP address</Table.Th>
                <Table.Th>MAC address</Table.Th>
                <Table.Th>Hostname</Table.Th>
                <Table.Th>Starts</Table.Th>
                <Table.Th>Ends</Table.Th>
                <Table.Th>Left</Table.Th>
                <Table.Th>State</Table.Th>
                <Table.Th w={50} />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {leases.map((l) => (
                <Table.Tr key={`${l.ip_address}-${l.mac_address}`}>
                  <Table.Td ff="monospace">{l.ip_address}</Table.Td>
                  <Table.Td ff="monospace">{l.mac_address}</Table.Td>
                  <Table.Td>{l.hostname}</Table.Td>
                  <Table.Td>{l.starts}</Table.Td>
                  <Table.Td>{l.ends}</Table.Td>
                  <Table.Td>{l.left}</Table.Td>
                  <Table.Td>
                    <Badge
                      size="sm"
                      variant="light"
                      color={l.state === 'active' ? 'green' : 'gray'}
                    >
                      {l.state}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    <ActionIcon
                      color="orange"
                      variant="subtle"
                      aria-label={`Expire lease ${l.ip_address}`}
                      loading={expireMut.isPending}
                      onClick={() => confirmExpire(l.ip_address, l.hostname)}
                    >
                      <IconTrash size={16} />
                    </ActionIcon>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </Card>

      <Card withBorder radius="md" p="md">
        <Text fw={600} mb="sm">
          Lease history ({historyQ.data?.retention_days ?? 7} days)
        </Text>
        {historyQ.data && historyQ.data.points.length >= 2 ? (
          <LineChart
            h={220}
            data={historyQ.data.points.map((p) => ({ ts: p.ts, leases: p.count }))}
            series={[{ name: 'leases', color: 'blue.6', label: 'Active leases' }]}
            dataKey="ts"
            curveType="linear"
            xAxisProps={{
              tickFormatter: (ts: number) =>
                new Date(ts * 1000).toLocaleString(undefined, {
                  month: 'short',
                  day: 'numeric',
                  hour: '2-digit',
                }),
            }}
            valueFormatter={(value) => String(Math.round(Number(value)))}
          />
        ) : (
          <Text size="sm" c="dimmed">
            Collecting samples — one every{' '}
            {Math.round((historyQ.data?.interval_seconds ?? 300) / 60)} min.
          </Text>
        )}
      </Card>

      <Card withBorder radius="md" p="md">
        <Text fw={600} mb="sm">
          Reservations ({reservations.length})
        </Text>
        {resQ.isError ? (
          <Alert color="orange">{errMsg(resQ.error)}</Alert>
        ) : (
          <>
            {reservations.length === 0 ? (
              <Text size="sm" c="dimmed" mb="sm">
                No reservations configured.
              </Text>
            ) : (
              <Table striped highlightOnHover verticalSpacing={6} mb="sm">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Name</Table.Th>
                    <Table.Th>MAC</Table.Th>
                    <Table.Th>IP</Table.Th>
                    <Table.Th>Source</Table.Th>
                    <Table.Th w={50} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {reservations.map((r) => (
                    <Table.Tr key={`${r.ip}-${r.mac}`}>
                      <Table.Td fw={600}>{r.name}</Table.Td>
                      <Table.Td ff="monospace">{r.mac}</Table.Td>
                      <Table.Td ff="monospace">{r.ip}</Table.Td>
                      <Table.Td>
                        <Badge
                          size="sm"
                          variant="light"
                          color={r.source === 'ansible' ? 'blue' : 'teal'}
                        >
                          {r.source}
                        </Badge>
                      </Table.Td>
                      <Table.Td>
                        <ActionIcon
                          color="red"
                          variant="subtle"
                          aria-label={`Remove reservation ${r.name}`}
                          onClick={() => confirmUnreserve(r.name, r.source)}
                        >
                          <IconTrash size={16} />
                        </ActionIcon>
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
            <Group align="flex-end" grow>
              <TextInput
                label="IP"
                placeholder="192.168.1.50"
                value={resIp}
                onChange={(e) => setResIp(e.currentTarget.value)}
              />
              <TextInput
                label="MAC"
                placeholder="aa:bb:cc:dd:ee:ff"
                value={resMac}
                onChange={(e) => setResMac(e.currentTarget.value)}
              />
              <TextInput
                label="Name"
                placeholder="printer"
                value={resName}
                onChange={(e) => setResName(e.currentTarget.value)}
              />
              <Button
                leftSection={<IconPlus size={16} />}
                loading={reserveMut.isPending}
                disabled={!resIp.trim() || !resMac.trim() || !resName.trim()}
                onClick={() =>
                  reserveMut.mutate({
                    ip: resIp.trim(),
                    mac: resMac.trim(),
                    name: resName.trim(),
                  })
                }
              >
                Reserve
              </Button>
            </Group>
            <Text size="xs" c="dimmed" mt="xs">
              Runtime reservations survive playbook runs. For permanent,
              declarative hosts prefer <code>dhcp_static_hosts</code> in
              group_vars/routers/main.yml. Restarting kea-dhcp4-server briefly
              interrupts DHCP.
            </Text>
          </>
        )}
      </Card>
    </Stack>
  );
}
