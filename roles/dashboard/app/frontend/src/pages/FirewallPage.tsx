import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { modals } from '@mantine/modals';
import { notifications } from '@mantine/notifications';
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Center,
  Group,
  Loader,
  NumberInput,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import { IconPlus, IconTrash } from '@tabler/icons-react';
import { ApiError, api } from '../api';
import StepUpModal from '../components/StepUpModal';

function errMsg(e: unknown): string {
  return e instanceof ApiError ? e.message : String(e);
}

export default function FirewallPage() {
  const queryClient = useQueryClient();
  const { data, isLoading, isError } = useQuery({
    queryKey: ['firewall'],
    queryFn: api.firewall,
    refetchInterval: 30_000,
  });

  const [killSwitchOpen, setKillSwitchOpen] = useState(false);
  const [killSwitchTarget, setKillSwitchTarget] = useState(false);

  const [blockTarget, setBlockTarget] = useState('');
  const [blockNote, setBlockNote] = useState('');
  const [fwdPort, setFwdPort] = useState<number | string>('');
  const [fwdTargetIp, setFwdTargetIp] = useState('');
  const [fwdTargetPort, setFwdTargetPort] = useState<number | string>('');
  const [fwdNote, setFwdNote] = useState('');

  const invalidate = () =>
    queryClient.invalidateQueries({ queryKey: ['firewall'] });
  const notifyErr = (e: unknown) =>
    notifications.show({ color: 'red', title: 'Action failed', message: errMsg(e) });

  const killSwitch = useMutation({
    mutationFn: (vars: { enabled: boolean; password: string; code: string }) =>
      api.killSwitch(vars.enabled, vars.password, vars.code),
    onSuccess: (_r, vars) => {
      setKillSwitchOpen(false);
      invalidate();
      notifications.show({
        color: vars.enabled ? 'red' : 'green',
        title: vars.enabled ? 'WAN kill switch ENGAGED' : 'WAN kill switch released',
        message: vars.enabled
          ? 'All outbound WAN traffic is being dropped.'
          : 'Normal firewall rules are in effect again.',
      });
    },
    onError: notifyErr,
  });

  const blocklistMut = useMutation({
    mutationFn: (vars: { action: 'add' | 'remove'; target: string; note?: string }) =>
      api.blocklistUpdate(vars.action, vars.target, vars.note ?? ''),
    onSuccess: (_r, vars) => {
      invalidate();
      setBlockTarget('');
      setBlockNote('');
      notifications.show({
        color: 'green',
        message:
          vars.action === 'add'
            ? `Blocked inbound WAN traffic from ${vars.target}`
            : `Unblocked ${vars.target}`,
      });
    },
    onError: notifyErr,
  });

  const forwardMut = useMutation({
    mutationFn: (vars: {
      action: 'add' | 'delete';
      forwardPort: number;
      targetIp?: string;
      targetPort?: number;
      note?: string;
    }) =>
      api.portForwardUpdate(
        vars.action,
        vars.forwardPort,
        vars.targetIp ?? '',
        vars.targetPort ?? 0,
        vars.note ?? '',
      ),
    onSuccess: (_r, vars) => {
      invalidate();
      setFwdPort('');
      setFwdTargetIp('');
      setFwdTargetPort('');
      setFwdNote('');
      notifications.show({
        color: 'green',
        message:
          vars.action === 'add'
            ? `Forwarding WAN port ${vars.forwardPort}`
            : `Removed forward on port ${vars.forwardPort}`,
      });
    },
    onError: notifyErr,
  });

  function confirmRemoveBlock(target: string) {
    modals.openConfirmModal({
      title: `Unblock ${target}?`,
      children: (
        <Text size="sm">
          Inbound WAN traffic from this source will be accepted again
          (subject to the normal firewall rules).
        </Text>
      ),
      labels: { confirm: 'Unblock', cancel: 'Cancel' },
      confirmProps: { color: 'red' },
      onConfirm: () => blocklistMut.mutate({ action: 'remove', target }),
    });
  }

  function confirmRemoveForward(port: number, target: string) {
    modals.openConfirmModal({
      title: `Remove forward WAN :${port} → ${target}?`,
      children: (
        <Text size="sm">
          The DNAT rule is removed immediately; existing forwarded sessions
          are torn down.
        </Text>
      ),
      labels: { confirm: 'Remove', cancel: 'Cancel' },
      confirmProps: { color: 'red' },
      onConfirm: () => forwardMut.mutate({ action: 'delete', forwardPort: port }),
    });
  }

  if (isLoading) {
    return (
      <Center mih={300}>
        <Loader />
      </Center>
    );
  }
  if (isError || !data) {
    return <Alert color="red">Could not load firewall state.</Alert>;
  }

  const killActive = data.protective_shell_active;

  return (
    <Stack gap="lg">
      <Title order={3}>Firewall</Title>

      {killActive === null ? (
        <Alert color="gray" variant="light">
          Kill switch status unavailable (protective_shell not deployed).
        </Alert>
      ) : killActive ? (
        <Alert
          color="red"
          title="WAN KILL SWITCH ACTIVE"
          styles={{ root: { border: '1px solid var(--mantine-color-red-6)' } }}
        >
          <Group justify="space-between" align="flex-start">
            <Text size="sm">
              All outbound WAN traffic is being dropped — router-forwarded LAN
              and VPN traffic included. Runtime-only: a reboot or any playbook
              run clears it.
            </Text>
            <Button
              color="green"
              onClick={() => {
                setKillSwitchTarget(false);
                setKillSwitchOpen(true);
              }}
            >
              Release kill switch
            </Button>
          </Group>
        </Alert>
      ) : (
        <Alert color="green" variant="light" title="Kill switch inactive">
          <Group justify="space-between">
            <Text size="sm">Normal firewall rules in effect.</Text>
            <Button
              color="red"
              variant="light"
              onClick={() => {
                setKillSwitchTarget(true);
                setKillSwitchOpen(true);
              }}
            >
              Engage kill switch…
            </Button>
          </Group>
        </Alert>
      )}

      <StepUpModal
        opened={killSwitchOpen}
        busy={killSwitch.isPending}
        title={killSwitchTarget ? 'Engage WAN kill switch' : 'Release WAN kill switch'}
        warning={
          killSwitchTarget
            ? 'This cuts ALL outbound WAN traffic immediately, including your own connections if you are not on the LAN.'
            : undefined
        }
        confirmLabel={killSwitchTarget ? 'Engage' : 'Release'}
        confirmColor={killSwitchTarget ? 'red' : 'green'}
        onClose={() => setKillSwitchOpen(false)}
        onConfirm={(password, code) =>
          killSwitch.mutate({ enabled: killSwitchTarget, password, code })
        }
      />

      <Card withBorder radius="md" p="md">
        <Group justify="space-between" mb="sm">
          <Text fw={600}>WAN inbound blocklist</Text>
          <Badge variant="light">
            {data.blocklist ? `${data.blocklist.length} entries` : 'n/a'}
          </Badge>
        </Group>
        {data.blocklist_error ? (
          <Alert color="orange">{data.blocklist_error}</Alert>
        ) : (
          <>
            {!data.blocklist || data.blocklist.length === 0 ? (
              <Text size="sm" c="dimmed" mb="sm">
                Blocklist empty.
              </Text>
            ) : (
              <Table striped highlightOnHover verticalSpacing={6} mb="sm">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Source (IP/CIDR)</Table.Th>
                    <Table.Th>Note</Table.Th>
                    <Table.Th w={50} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {data.blocklist.map((e) => (
                    <Table.Tr key={e.target}>
                      <Table.Td ff="monospace">{e.target}</Table.Td>
                      <Table.Td>{e.note || '-'}</Table.Td>
                      <Table.Td>
                        <ActionIcon
                          color="red"
                          variant="subtle"
                          aria-label={`Unblock ${e.target}`}
                          onClick={() => confirmRemoveBlock(e.target)}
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
                label="Block source"
                placeholder="203.0.113.66 or 198.51.100.0/24"
                value={blockTarget}
                onChange={(e) => setBlockTarget(e.currentTarget.value)}
              />
              <TextInput
                label="Note"
                placeholder="optional"
                value={blockNote}
                onChange={(e) => setBlockNote(e.currentTarget.value)}
              />
              <Button
                leftSection={<IconPlus size={16} />}
                loading={blocklistMut.isPending}
                disabled={!blockTarget.trim()}
                onClick={() =>
                  blocklistMut.mutate({
                    action: 'add',
                    target: blockTarget.trim(),
                    note: blockNote.trim(),
                  })
                }
              >
                Block
              </Button>
            </Group>
          </>
        )}
      </Card>

      <Card withBorder radius="md" p="md">
        <Group justify="space-between" mb="sm">
          <Text fw={600}>WAN port forwards (DNAT, tcp+udp)</Text>
          <Badge variant="light">
            {data.port_forwards ? `${data.port_forwards.length} entries` : 'n/a'}
          </Badge>
        </Group>
        {data.port_forwards_error ? (
          <Alert color="orange">{data.port_forwards_error}</Alert>
        ) : (
          <>
            {!data.port_forwards || data.port_forwards.length === 0 ? (
              <Text size="sm" c="dimmed" mb="sm">
                No port forwards configured.
              </Text>
            ) : (
              <Table striped highlightOnHover verticalSpacing={6} mb="sm">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>WAN port</Table.Th>
                    <Table.Th>Target</Table.Th>
                    <Table.Th>Note</Table.Th>
                    <Table.Th w={50} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {data.port_forwards.map((f) => (
                    <Table.Tr key={f.forward_port}>
                      <Table.Td ff="monospace">{f.forward_port}</Table.Td>
                      <Table.Td ff="monospace">
                        {f.target_ip}:{f.target_port}
                      </Table.Td>
                      <Table.Td>{f.note || '-'}</Table.Td>
                      <Table.Td>
                        <ActionIcon
                          color="red"
                          variant="subtle"
                          aria-label={`Remove forward ${f.forward_port}`}
                          onClick={() =>
                            confirmRemoveForward(
                              f.forward_port,
                              `${f.target_ip}:${f.target_port}`,
                            )
                          }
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
              <NumberInput
                label="WAN port"
                min={1}
                max={65535}
                value={fwdPort}
                onChange={setFwdPort}
                placeholder="8443"
              />
              <TextInput
                label="Target IP"
                placeholder="192.168.1.10"
                value={fwdTargetIp}
                onChange={(e) => setFwdTargetIp(e.currentTarget.value)}
              />
              <NumberInput
                label="Target port"
                min={1}
                max={65535}
                value={fwdTargetPort}
                onChange={setFwdTargetPort}
                placeholder="same"
              />
              <TextInput
                label="Note"
                placeholder="optional"
                value={fwdNote}
                onChange={(e) => setFwdNote(e.currentTarget.value)}
              />
              <Button
                leftSection={<IconPlus size={16} />}
                loading={forwardMut.isPending}
                disabled={!fwdPort || !fwdTargetIp.trim()}
                onClick={() =>
                  forwardMut.mutate({
                    action: 'add',
                    forwardPort: Number(fwdPort),
                    targetIp: fwdTargetIp.trim(),
                    targetPort: fwdTargetPort ? Number(fwdTargetPort) : 0,
                    note: fwdNote.trim(),
                  })
                }
              >
                Forward
              </Button>
            </Group>
          </>
        )}
      </Card>
    </Stack>
  );
}
