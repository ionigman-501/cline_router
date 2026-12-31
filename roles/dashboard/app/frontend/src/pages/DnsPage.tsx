import { useQuery } from '@tanstack/react-query';
import {
  Alert,
  Badge,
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
import { api, DnsZoneView } from '../api';

function ZoneCard({ title, zone }: { title: string; zone: DnsZoneView | null }) {
  if (!zone) {
    return (
      <Card withBorder radius="md" p="md">
        <Text fw={600} mb="sm">
          {title}
        </Text>
        <Text size="sm" c="dimmed">
          Not configured (dhcp_dns role vars missing).
        </Text>
      </Card>
    );
  }
  if (zone.error) {
    return (
      <Card withBorder radius="md" p="md">
        <Text fw={600} mb="sm">
          {title}
        </Text>
        <Alert color="orange">{zone.error}</Alert>
      </Card>
    );
  }
  const records = zone.records ?? [];
  return (
    <Card withBorder radius="md" p="md">
      <Group justify="space-between" mb="sm">
        <Text fw={600}>{title}</Text>
        <Group gap="xs">
          <Badge variant="light" color="blue">
            serial {zone.serial ?? '?'}
          </Badge>
          <Badge variant="light">{records.length} records</Badge>
        </Group>
      </Group>
      <Text size="xs" c="dimmed" ff="monospace" mb="sm">
        {zone.zone}
      </Text>
      {records.length === 0 ? (
        <Text size="sm" c="dimmed">
          Zone is empty.
        </Text>
      ) : (
        <Table striped highlightOnHover verticalSpacing={6}>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Name</Table.Th>
              <Table.Th>Type</Table.Th>
              <Table.Th>TTL</Table.Th>
              <Table.Th>Data</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {records.map((r, i) => (
              <Table.Tr key={`${r.name}-${r.type}-${i}`}>
                <Table.Td ff="monospace">{r.name}</Table.Td>
                <Table.Td>
                  <Badge size="sm" variant="light" color="gray">
                    {r.type}
                  </Badge>
                </Table.Td>
                <Table.Td>{r.ttl ?? '-'}</Table.Td>
                <Table.Td>
                  <Code>{r.rdata}</Code>
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}
    </Card>
  );
}

export default function DnsPage() {
  const { data, isLoading, isError } = useQuery({
    queryKey: ['dns'],
    queryFn: api.dns,
    refetchInterval: 60_000,
  });

  if (isLoading) {
    return (
      <Center mih={300}>
        <Loader />
      </Center>
    );
  }
  if (isError || !data) {
    return <Alert color="red">Could not load DNS zone data.</Alert>;
  }

  return (
    <Stack gap="lg">
      <Group>
        <Title order={3}>DNS</Title>
        {data.domain && <Badge variant="light">{data.domain}</Badge>}
      </Group>
      <Text size="sm" c="dimmed" mt="-md">
        Authoritative zones served by BIND on the router (managed by Ansible —
        edit <Code>group_vars/routers/main.yml</Code>, not the zone files).
      </Text>
      <ZoneCard title="Forward zone" zone={data.forward} />
      <ZoneCard title="Reverse zone" zone={data.reverse} />
    </Stack>
  );
}
