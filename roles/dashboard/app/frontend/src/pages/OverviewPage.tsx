import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { LineChart } from '@mantine/charts';
import {
  Alert,
  Badge,
  Card,
  Center,
  Group,
  Loader,
  SimpleGrid,
  Stack,
  Table,
  Text,
  Title,
} from '@mantine/core';
import { api, formatBytes, formatUptime } from '../api';

const PALETTE = ['blue', 'teal', 'violet', 'orange', 'pink', 'cyan'];

function StatCard({
  title,
  value,
  sub,
  badge,
  badgeColor,
}: {
  title: string;
  value: string;
  sub?: string;
  badge?: string;
  badgeColor?: string;
}) {
  return (
    <Card withBorder radius="md" p="lg">
      <Group justify="space-between" mb="xs">
        <Text size="sm" tt="uppercase" c="dimmed" fw={600}>
          {title}
        </Text>
        {badge && <Badge color={badgeColor ?? 'gray'}>{badge}</Badge>}
      </Group>
      <Text size="xl" fw={700}>
        {value}
      </Text>
      {sub && (
        <Text size="sm" c="dimmed" mt={4}>
          {sub}
        </Text>
      )}
    </Card>
  );
}

export default function OverviewPage() {
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ['system'],
    queryFn: api.system,
    refetchInterval: 10_000,
  });
  const { data: tp } = useQuery({
    queryKey: ['throughput'],
    queryFn: api.throughput,
    refetchInterval: 5_000,
  });
  const { data: svc } = useQuery({
    queryKey: ['services'],
    queryFn: api.services,
    refetchInterval: 15_000,
  });

  const ifaces = useMemo(
    () =>
      Object.keys(tp?.series ?? {})
        .filter((name) => name !== 'lo')
        .sort(),
    [tp],
  );

  const chartData = useMemo(() => {
    const rows = new Map<number, Record<string, number>>();
    Object.entries(tp?.series ?? {}).forEach(([iface, pts]) => {
      if (iface === 'lo') return;
      pts.forEach((p) => {
        const row = rows.get(p.ts) ?? { ts: p.ts };
        row[`${iface} rx`] = p.rx;
        row[`${iface} tx`] = p.tx;
        rows.set(p.ts, row);
      });
    });
    return [...rows.values()].sort((a, b) => a.ts - b.ts);
  }, [tp]);

  const chartSeries = useMemo(
    () =>
      ifaces.flatMap((iface, i) => {
        const hue = PALETTE[i % PALETTE.length];
        return [
          { name: `${iface} rx`, color: `${hue}.6`, label: `${iface} ↓` },
          { name: `${iface} tx`, color: `${hue}.3`, label: `${iface} ↑` },
        ];
      }),
    [ifaces],
  );

  if (isLoading) {
    return (
      <Center mih={300}>
        <Loader />
      </Center>
    );
  }
  if (isError || !data) {
    return (
      <Alert color="red" title="System data unavailable">
        {(error as Error)?.message ?? 'Unknown error'}
      </Alert>
    );
  }

  const memTotal = data.memory.MemTotal ?? 0;
  const memAvail = data.memory.MemAvailable ?? 0;
  const memUsedPct = memTotal ? Math.round(((memTotal - memAvail) / memTotal) * 100) : 0;

  return (
    <Stack gap="lg">
      <Title order={3}>{data.hostname}</Title>

      <SimpleGrid cols={{ base: 1, sm: 2, lg: 4 }}>
        <StatCard title="Uptime" value={formatUptime(data.uptime_seconds)} />
        <StatCard
          title="Load (1/5/15)"
          value={data.loadavg.map((l) => l.toFixed(2)).join('  ')}
        />
        <StatCard
          title="Memory"
          value={`${memUsedPct}% used`}
          sub={`${formatBytes(memTotal - memAvail)} of ${formatBytes(memTotal)}`}
        />
        <StatCard
          title="Time sync"
          value={data.chrony?.leap_status ?? 'unknown'}
          sub={
            data.chrony
              ? `stratum ${data.chrony.stratum ?? '?'} · ref ${data.chrony.ref_name ?? '?'}`
              : 'chrony not reporting'
          }
          badge={data.chrony?.leap_status === 'Normal' ? 'synced' : undefined}
          badgeColor={data.chrony?.leap_status === 'Normal' ? 'green' : undefined}
        />
      </SimpleGrid>

      {svc && svc.services.length > 0 && (
        <Card withBorder radius="md" p="md">
          <Text fw={600} mb="sm">
            Services
          </Text>
          <Group gap="xs">
            {svc.services.map((s) => (
              <Badge
                key={s.unit}
                variant="light"
                color={
                  s.state === 'active'
                    ? 'green'
                    : s.state === 'failed'
                      ? 'red'
                      : s.state === 'activating' || s.state === 'deactivating'
                        ? 'yellow'
                        : 'gray'
                }
              >
                {s.unit.replace(/\.service$/, '')}: {s.state}
              </Badge>
            ))}
          </Group>
        </Card>
      )}

      <Card withBorder radius="md" p="md">
        <Group justify="space-between" mb="sm">
          <Text fw={600}>Throughput</Text>
          <Text size="sm" c="dimmed">
            bytes/s · 5s samples · 1h server-side window
          </Text>
        </Group>
        {chartData.length < 2 || chartSeries.length === 0 ? (
          <Text size="sm" c="dimmed">
            Collecting samples…
          </Text>
        ) : (
          <LineChart
            h={260}
            data={chartData}
            series={chartSeries}
            dataKey="ts"
            curveType="linear"
            xAxisProps={{
              tickFormatter: (ts: number) => new Date(ts * 1000).toLocaleTimeString(),
            }}
            valueFormatter={(value) => `${formatBytes(Number(value))}/s`}
            withLegend
            legendProps={{ verticalAlign: 'bottom' }}
            tooltipAnimationDuration={200}
          />
        )}
      </Card>

      <Card withBorder radius="md" p="md">
        <Text fw={600} mb="sm">
          Interfaces
        </Text>
        <Table striped highlightOnHover verticalSpacing={6}>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Name</Table.Th>
              <Table.Th>State</Table.Th>
              <Table.Th>MAC</Table.Th>
              <Table.Th>Addresses</Table.Th>
              <Table.Th>RX</Table.Th>
              <Table.Th>TX</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {data.interfaces.map((iface) => (
              <Table.Tr key={iface.name}>
                <Table.Td fw={600}>{iface.name}</Table.Td>
                <Table.Td>
                  <Badge
                    size="sm"
                    color={iface.state === 'UP' ? 'green' : 'gray'}
                    variant="light"
                  >
                    {iface.state}
                  </Badge>
                </Table.Td>
                <Table.Td>
                  <Text size="sm" ff="monospace">
                    {iface.mac ?? '-'}
                  </Text>
                </Table.Td>
                <Table.Td>
                  <Text size="sm" ff="monospace">
                    {iface.addresses.length ? iface.addresses.join(', ') : '-'}
                  </Text>
                </Table.Td>
                <Table.Td>{formatBytes(iface.rx_bytes)}</Table.Td>
                <Table.Td>{formatBytes(iface.tx_bytes)}</Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </Card>
    </Stack>
  );
}
