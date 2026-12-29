import { useQuery } from '@tanstack/react-query';
import {
  Alert,
  Badge,
  Button,
  Card,
  Center,
  Code,
  Group,
  Loader,
  Stack,
  Table,
  Text,
  Title,
} from '@mantine/core';
import { IconDownload } from '@tabler/icons-react';
import { api } from '../api';

function actionColor(action: string): string {
  if (action.includes('.failure') || action.includes('.rejected') || action.includes('lockout'))
    return 'red';
  if (action === 'firewall.kill-switch.on') return 'red';
  if (action === 'login.success' || action === 'totp.enrolled') return 'green';
  if (action.startsWith('firewall.') || action.startsWith('dhcp.')) return 'orange';
  return 'gray';
}

export default function AuditPage() {
  const { data, isLoading, isError } = useQuery({
    queryKey: ['audit'],
    queryFn: () => api.audit(300),
    refetchInterval: 15_000,
  });

  if (isLoading) {
    return (
      <Center mih={300}>
        <Loader />
      </Center>
    );
  }
  if (isError || !data) {
    return <Alert color="red">Could not load the audit log.</Alert>;
  }

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={3}>Audit log</Title>
        {/* Same-origin cookie-authenticated download. */}
        <Button
          component="a"
          href="/api/audit.csv"
          download="routerdash-audit.csv"
          variant="default"
          size="xs"
          leftSection={<IconDownload size={14} />}
        >
          Export CSV
        </Button>
      </Group>
      <Card withBorder radius="md" p="md">
        <Text size="sm" c="dimmed" mb="sm">
          Newest first (last {data.entries.length} events, newest 300 kept in
          view). Every login, 2FA step, and configuration change is recorded
          with the acting user and source IP.
        </Text>
        {data.entries.length === 0 ? (
          <Text size="sm" c="dimmed">
            No events yet.
          </Text>
        ) : (
          <Table striped highlightOnHover verticalSpacing={6}>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Time</Table.Th>
                <Table.Th>User</Table.Th>
                <Table.Th>Action</Table.Th>
                <Table.Th>Detail</Table.Th>
                <Table.Th>Source IP</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {data.entries.map((e, i) => (
                <Table.Tr key={`${e.ts}-${i}`}>
                  <Table.Td>
                    {new Date(e.ts * 1000).toLocaleString()}
                  </Table.Td>
                  <Table.Td>{e.username ?? '-'}</Table.Td>
                  <Table.Td>
                    <Badge size="sm" variant="light" color={actionColor(e.action)}>
                      {e.action}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    {e.detail ? (
                      <Code>{e.detail.length > 80 ? `${e.detail.slice(0, 80)}…` : e.detail}</Code>
                    ) : (
                      '-'
                    )}
                  </Table.Td>
                  <Table.Td ff="monospace">{e.src_ip ?? '-'}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </Card>
    </Stack>
  );
}
