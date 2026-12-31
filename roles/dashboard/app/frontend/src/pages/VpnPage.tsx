import { useEffect, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { notifications } from '@mantine/notifications';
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
  TextInput,
  Title,
} from '@mantine/core';
import { IconCopy, IconKey } from '@tabler/icons-react';
import { ApiError, api, formatAgo, formatBytes, WgPeerBundle } from '../api';

function CopyButton({ value, label }: { value: string; label: string }) {
  return (
    <Button
      size="xs"
      variant="default"
      leftSection={<IconCopy size={12} />}
      onClick={() => {
        navigator.clipboard
          .writeText(value)
          .then(() => notifications.show({ color: 'green', message: `${label} copied` }))
          .catch(() =>
            notifications.show({ color: 'red', message: 'Clipboard unavailable — select and copy manually' }),
          );
      }}
    >
      Copy {label}
    </Button>
  );
}

function BundleDisplay({ bundle }: { bundle: WgPeerBundle }) {
  return (
    <Stack gap="md">
      <Alert color="orange" variant="light" title={bundle.warning} icon={<IconKey size={16} />} />

      <div>
        <Group mb={4}>
          <Text fw={600} size="sm">
            Private key (one-time display)
          </Text>
          <CopyButton value={bundle.private_key} label="private key" />
        </Group>
        <Code block>{bundle.private_key}</Code>
      </div>

      <div>
        <Group mb={4}>
          <Text fw={600} size="sm">
            Client config — import into the peer's WireGuard app
          </Text>
          <CopyButton value={bundle.client_config} label="client config" />
        </Group>
        <Code block style={{ whiteSpace: 'pre' }}>
          {bundle.client_config}
        </Code>
      </div>

      <div>
        <Group mb={4}>
          <Text fw={600} size="sm">
            Ansible — paste into group_vars/routers/vault.yml, then apply
          </Text>
          <CopyButton value={bundle.group_vars_snippet} label="snippet" />
        </Group>
        <Code block style={{ whiteSpace: 'pre' }}>
          {bundle.group_vars_snippet}
        </Code>
        <Text size="xs" c="dimmed" mt={4}>
          Then run: <Code>ansible-playbook site.yml --tags wireguard</Code>. The
          peer appears in the table above once applied.
        </Text>
      </div>
    </Stack>
  );
}

export default function VpnPage() {
  const { data, isLoading, isError } = useQuery({
    queryKey: ['wireguard'],
    queryFn: api.wireguard,
    refetchInterval: 15_000,
  });

  const enabled = data?.enabled ?? false;
  const { data: info } = useQuery({
    queryKey: ['wg-onboarding'],
    queryFn: api.wgOnboarding,
    enabled,
  });

  const [peerName, setPeerName] = useState('');
  const [peerIps, setPeerIps] = useState('');
  const [bundle, setBundle] = useState<WgPeerBundle | null>(null);

  // prefill suggested IP once onboarding info arrives
  useEffect(() => {
    if (info?.suggest_ip && !peerIps) setPeerIps(info.suggest_ip);
  }, [info, peerIps]);

  const generateMut = useMutation({
    mutationFn: () => api.generatePeer(peerName.trim(), peerIps.trim()),
    onSuccess: (b) => {
      setBundle(b);
      notifications.show({ color: 'green', title: 'Keypair generated', message: `Peer '${b.name}' — copy the private key now.` });
    },
    onError: (e) =>
      notifications.show({
        color: 'red',
        title: 'Generation failed',
        message: e instanceof ApiError ? e.message : String(e),
      }),
  });

  if (isLoading) {
    return (
      <Center mih={300}>
        <Loader />
      </Center>
    );
  }
  if (isError || !data) {
    return <Alert color="red">Could not load WireGuard state.</Alert>;
  }

  return (
    <Stack gap="lg">
      <Group>
        <Title order={3}>WireGuard</Title>
        <Badge color={data.enabled ? 'green' : 'gray'} variant="light">
          {data.enabled ? data.interface : 'disabled'}
        </Badge>
      </Group>

      {!data.enabled ? (
        <Alert color="blue" variant="light" title="WireGuard is disabled">
          Set <Code>wireguard_enabled: true</Code> in group_vars/routers/main.yml,
          apply <Code>--tags wireguard</Code>, then re-run{' '}
          <Code>--tags dashboard</Code> to refresh the app environment.
        </Alert>
      ) : (
        <>
          {data.peers.length === 0 ? (
            <Alert color="gray" variant="light">
              No peers configured yet.
            </Alert>
          ) : (
            <Card withBorder radius="md" p="md">
              <Text fw={600} mb="sm">
                Peers ({data.peers.length})
              </Text>
              <Table striped highlightOnHover verticalSpacing={6}>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Public key</Table.Th>
                    <Table.Th>Endpoint</Table.Th>
                    <Table.Th>Allowed IPs</Table.Th>
                    <Table.Th>Last handshake</Table.Th>
                    <Table.Th>RX</Table.Th>
                    <Table.Th>TX</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {data.peers.map((p) => (
                    <Table.Tr key={p.public_key}>
                      <Table.Td>
                        <Code>
                          {p.public_key.slice(0, 8)}…{p.public_key.slice(-4)}
                        </Code>
                      </Table.Td>
                      <Table.Td ff="monospace">{p.endpoint ?? '-'}</Table.Td>
                      <Table.Td ff="monospace">{p.allowed_ips.join(', ')}</Table.Td>
                      <Table.Td>
                        <Badge
                          size="sm"
                          variant="light"
                          color={
                            p.latest_handshake && Date.now() / 1000 - p.latest_handshake < 300
                              ? 'green'
                              : 'gray'
                          }
                        >
                          {formatAgo(p.latest_handshake)}
                        </Badge>
                      </Table.Td>
                      <Table.Td>{formatBytes(p.transfer_rx)}</Table.Td>
                      <Table.Td>{formatBytes(p.transfer_tx)}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Card>
          )}

          <Card withBorder radius="md" p="md">
            <Text fw={600} mb={4}>
              Onboard a new peer
            </Text>
            <Text size="sm" c="dimmed" mb="sm">
              Generates a fresh X25519 keypair plus ready-to-paste client
              config and Ansible snippet. Nothing on the router is changed —
              the peer goes live when you apply the snippet with{' '}
              <Code>--tags wireguard</Code>.
            </Text>
            {info?.errors && info.errors.length > 0 && (
              <Alert color="orange" variant="light" mb="sm">
                {info.errors.join(' · ')} — placeholders will be used in the
                generated config.
              </Alert>
            )}
            <Group align="flex-end" grow>
              <TextInput
                label="Peer name"
                placeholder="laptop"
                value={peerName}
                onChange={(e) => setPeerName(e.currentTarget.value)}
              />
              <TextInput
                label="Allowed IPs (peer tunnel address)"
                placeholder={info?.suggest_ip ?? '10.44.0.2/32'}
                value={peerIps}
                onChange={(e) => setPeerIps(e.currentTarget.value)}
              />
              <Button
                leftSection={<IconKey size={16} />}
                loading={generateMut.isPending}
                disabled={!peerName.trim() || !peerIps.trim()}
                onClick={() => generateMut.mutate()}
              >
                Generate keypair
              </Button>
            </Group>
            {info?.server_public_key && (
              <Text size="xs" c="dimmed" mt="xs">
                Server public key: <Code>{info.server_public_key}</Code>
                {info.endpoint_hint && <> · current WAN endpoint: <Code>{info.endpoint_hint}</Code></>}
              </Text>
            )}

            {bundle && (
              <Stack mt="lg">
                <BundleDisplay bundle={bundle} />
                <Group>
                  <Button size="xs" variant="subtle" onClick={() => setBundle(null)}>
                    Dismiss (keys cannot be shown again)
                  </Button>
                </Group>
              </Stack>
            )}
          </Card>
        </>
      )}
    </Stack>
  );
}
