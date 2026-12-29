import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { modals } from '@mantine/modals';
import { notifications } from '@mantine/notifications';
import {
  Alert,
  Badge,
  Button,
  Card,
  Center,
  Group,
  Loader,
  PasswordInput,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import { IconKey, IconPlus, IconPower, IconTrash } from '@tabler/icons-react';
import { ApiError, api } from '../api';
import StepUpModal from '../components/StepUpModal';
import { creationOptionsFromJson, registrationToJson, webauthnSupported } from '../webauthn';

function errMsg(e: unknown): string {
  return e instanceof ApiError ? e.message : String(e);
}

function fmtTime(epoch: number): string {
  return new Date(epoch * 1000).toLocaleString();
}

export default function SettingsPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const { data: me } = useQuery({ queryKey: ['me'], queryFn: api.me });
  const { data: sessionsData, isLoading: sessionsLoading } = useQuery({
    queryKey: ['sessions'],
    queryFn: api.sessions,
    refetchInterval: 30_000,
  });

  const [currentPw, setCurrentPw] = useState('');
  const [newPw, setNewPw] = useState('');
  const [confirmPw, setConfirmPw] = useState('');
  const [passkeyName, setPasskeyName] = useState('');
  const [rebootOpen, setRebootOpen] = useState(false);

  const { data: passkeyData } = useQuery({
    queryKey: ['passkeys'],
    queryFn: api.passkeys,
  });

  const passwordError =
    newPw.length > 0 && newPw.length < 10
      ? 'At least 10 characters'
      : confirmPw.length > 0 && newPw !== confirmPw
        ? 'Passwords do not match'
        : null;

  const passwordMut = useMutation({
    mutationFn: () => api.changePassword(currentPw, newPw),
    onSuccess: (r) => {
      setCurrentPw('');
      setNewPw('');
      setConfirmPw('');
      queryClient.invalidateQueries({ queryKey: ['sessions'] });
      notifications.show({
        color: 'green',
        title: 'Password changed',
        message: `${r.sessions_revoked} other session(s) were signed out.`,
      });
    },
    onError: (e) =>
      notifications.show({ color: 'red', title: 'Password change failed', message: errMsg(e) }),
  });

  const reset2faMut = useMutation({
    mutationFn: api.reset2fa,
    onSuccess: () => {
      // The enrollment page caches its setup query forever (the secret is
      // single-shot); drop it so a fresh secret is fetched for re-enrollment.
      queryClient.removeQueries({ queryKey: ['totp-setup'] });
      queryClient.invalidateQueries({ queryKey: ['me'] });
      modals.closeAll();
      navigate('/enroll');
    },
    onError: (e) =>
      notifications.show({ color: 'red', title: '2FA reset failed', message: errMsg(e) }),
  });

  const revokeMut = useMutation({
    mutationFn: ({ id, others }: { id: string | null; others: boolean }) =>
      api.revokeSession(id, others),
    onSuccess: (r) => {
      queryClient.invalidateQueries({ queryKey: ['sessions'] });
      notifications.show({ color: 'green', message: `${r.revoked} session(s) revoked.` });
    },
    onError: (e) =>
      notifications.show({ color: 'red', title: 'Revoke failed', message: errMsg(e) }),
  });

  const addPasskeyMut = useMutation({
    mutationFn: async (name: string) => {
      const { registration_token, options } = await api.passkeyRegisterOptions(name);
      if (!webauthnSupported()) throw new ApiError(0, 'WebAuthn is not supported in this browser');
      const credential = (await navigator.credentials.create({
        publicKey: creationOptionsFromJson(
          options as Parameters<typeof creationOptionsFromJson>[0],
        ),
      })) as PublicKeyCredential | null;
      if (!credential) throw new ApiError(0, 'No credential returned by the browser');
      return api.passkeyRegisterVerify(registration_token, name, registrationToJson(credential));
    },
    onSuccess: (r) => {
      setPasskeyName('');
      queryClient.invalidateQueries({ queryKey: ['passkeys'] });
      notifications.show({
        color: 'green',
        title: 'Passkey registered',
        message: `'${r.name}' can now be used to sign in.`,
      });
    },
    onError: (e) =>
      notifications.show({ color: 'red', title: 'Passkey registration failed', message: errMsg(e) }),
  });

  const deletePasskeyMut = useMutation({
    mutationFn: (id: number) => api.passkeyDelete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['passkeys'] });
      notifications.show({ color: 'green', message: 'Passkey deleted.' });
    },
    onError: (e) =>
      notifications.show({ color: 'red', title: 'Delete failed', message: errMsg(e) }),
  });

  const rebootMut = useMutation({
    mutationFn: ({ password, code }: { password: string; code: string }) =>
      api.reboot(password, code),
    onSuccess: () => {
      setRebootOpen(false);
      notifications.show({
        color: 'orange',
        title: 'Router is rebooting',
        message: 'The dashboard returns in ~1–2 minutes. Your session survives the reboot.',
      });
    },
    onError: (e) =>
      notifications.show({ color: 'red', title: 'Reboot failed', message: errMsg(e) }),
  });

  function confirmReset2fa() {
    modals.openConfirmModal({
      title: 'Reconfigure two-factor authentication?',
      children: (
        <Text size="sm">
          Your authenticator entry and all backup codes stop working
          immediately, every other session is signed out, and you must scan a
          new QR code on this device before the dashboard is usable again.
        </Text>
      ),
      labels: { confirm: 'Reset and re-enroll', cancel: 'Cancel' },
      confirmProps: { color: 'orange' },
      onConfirm: () => reset2faMut.mutate(),
    });
  }

  const sessions = sessionsData?.sessions ?? [];

  return (
    <Stack gap="lg">
      <Title order={3}>Settings</Title>

      <Card withBorder radius="md" p="md">
        <Text fw={600} mb="sm">
          Password
        </Text>
        <Stack gap="sm" maw={420}>
          <PasswordInput
            label="Current password"
            value={currentPw}
            onChange={(e) => setCurrentPw(e.currentTarget.value)}
            autoComplete="current-password"
          />
          <PasswordInput
            label="New password (min 10 characters)"
            value={newPw}
            onChange={(e) => setNewPw(e.currentTarget.value)}
            autoComplete="new-password"
            error={passwordError}
          />
          <PasswordInput
            label="Confirm new password"
            value={confirmPw}
            onChange={(e) => setConfirmPw(e.currentTarget.value)}
            autoComplete="new-password"
          />
          <Group>
            <Button
              loading={passwordMut.isPending}
              disabled={!currentPw || !newPw || newPw !== confirmPw || newPw.length < 10}
              onClick={() => passwordMut.mutate()}
            >
              Change password
            </Button>
          </Group>
          <Text size="xs" c="dimmed">
            Changing your password signs out all other sessions.
          </Text>
        </Stack>
      </Card>

      <Card withBorder radius="md" p="md">
        <Group justify="space-between" mb="sm">
          <Text fw={600}>Two-factor authentication</Text>
          <Badge color={me?.totp_enabled ? 'green' : 'red'} variant="light">
            {me?.totp_enabled ? 'enrolled' : 'not enrolled'}
          </Badge>
        </Group>
        <Text size="sm" c="dimmed" mb="sm">
          TOTP via your authenticator app, with single-use backup codes.
        </Text>
        <Button color="orange" variant="light" loading={reset2faMut.isPending} onClick={confirmReset2fa}>
          Reconfigure authenticator…
        </Button>
      </Card>

      <Card withBorder radius="md" p="md">
        <Group justify="space-between" mb="sm">
          <Text fw={600}>Passkeys</Text>
          <Badge color={passkeyData?.enabled ? 'green' : 'gray'} variant="light">
            {passkeyData?.enabled ? `${passkeyData.passkeys.length} registered` : 'not configured'}
          </Badge>
        </Group>
        {!passkeyData?.enabled ? (
          <Alert color="gray" variant="light">
            Passkeys are not configured on the server (ROUTERDASH_RP_ID /
            ROUTERDASH_ORIGIN missing from the app environment).
          </Alert>
        ) : (
          <>
            <Text size="sm" c="dimmed" mb="sm">
              An additional way to pass the second factor at login (Touch ID,
              Windows Hello, a hardware key…). Your authenticator app always
              keeps working — passkeys can never lock you out. Note: passkeys
              bind to the dashboard's DNS name and do not work when browsing
              by raw IP.
            </Text>
            {passkeyData.passkeys.length > 0 && (
              <Table striped highlightOnHover verticalSpacing={6} mb="sm">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Name</Table.Th>
                    <Table.Th>Registered</Table.Th>
                    <Table.Th>Last used</Table.Th>
                    <Table.Th w={50} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {passkeyData.passkeys.map((p) => (
                    <Table.Tr key={p.id}>
                      <Table.Td>
                        <Group gap="xs">
                          <IconKey size={14} />
                          {p.name}
                        </Group>
                      </Table.Td>
                      <Table.Td>{fmtTime(p.created_at)}</Table.Td>
                      <Table.Td>{p.last_used ? fmtTime(p.last_used) : 'never'}</Table.Td>
                      <Table.Td>
                        <Button
                          size="xs"
                          variant="subtle"
                          color="red"
                          aria-label={`Delete passkey ${p.name}`}
                          onClick={() => deletePasskeyMut.mutate(p.id)}
                        >
                          <IconTrash size={14} />
                        </Button>
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
            <Group align="flex-end" grow>
              <TextInput
                label="Passkey name"
                placeholder="YubiKey / Touch ID / Windows Hello"
                value={passkeyName}
                onChange={(e) => setPasskeyName(e.currentTarget.value)}
              />
              <Button
                leftSection={<IconPlus size={16} />}
                loading={addPasskeyMut.isPending}
                disabled={!passkeyName.trim() || !webauthnSupported()}
                onClick={() => addPasskeyMut.mutate(passkeyName.trim())}
              >
                Add passkey
              </Button>
            </Group>
          </>
        )}
      </Card>

      <Card withBorder radius="md" p="md">
        <Group justify="space-between" mb="sm">
          <Text fw={600}>Active sessions</Text>
          <Button
            size="xs"
            variant="light"
            color="red"
            disabled={sessions.filter((s) => !s.current).length === 0}
            loading={revokeMut.isPending}
            onClick={() => revokeMut.mutate({ id: null, others: true })}
          >
            Revoke all others
          </Button>
        </Group>
        {sessionsLoading ? (
          <Center mih={80}>
            <Loader size="sm" />
          </Center>
        ) : sessions.length === 0 ? (
          <Text size="sm" c="dimmed">
            No active sessions.
          </Text>
        ) : (
          <Table striped highlightOnHover verticalSpacing={6}>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Signed in</Table.Th>
                <Table.Th>Last seen</Table.Th>
                <Table.Th>Source IP</Table.Th>
                <Table.Th>Expires</Table.Th>
                <Table.Th w={110} />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {sessions.map((s) => (
                <Table.Tr key={s.id}>
                  <Table.Td>{fmtTime(s.created_at)}</Table.Td>
                  <Table.Td>{fmtTime(s.last_seen)}</Table.Td>
                  <Table.Td ff="monospace">
                    {s.src_ip ?? '-'}{' '}
                    {s.current && (
                      <Badge size="xs" variant="light" color="green">
                        this device
                      </Badge>
                    )}
                  </Table.Td>
                  <Table.Td>{fmtTime(s.expires_at)}</Table.Td>
                  <Table.Td>
                    <Button
                      size="xs"
                      variant="subtle"
                      color="red"
                      disabled={s.current}
                      onClick={() => revokeMut.mutate({ id: s.id, others: false })}
                    >
                      Revoke
                    </Button>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
        {sessions.some((s) => !s.current) && (
          <Alert mt="sm" color="blue" variant="light">
            Unrecognized session? Revoke it — or change your password to sign
            out everything except this device.
          </Alert>
        )}
      </Card>

      <Card withBorder radius="md" p="md" styles={{ root: { borderColor: 'var(--mantine-color-red-8)' } }}>
        <Text fw={600} c="red" mb="sm">
          Danger zone
        </Text>
        <Group justify="space-between" align="flex-start">
          <Text size="sm" c="dimmed" maw={520}>
            Reboot the router. Every LAN, DHCP, DNS and VPN connection drops
            immediately; the dashboard returns in ~1–2 minutes. Requires
            re-authentication.
          </Text>
          <Button
            color="red"
            variant="light"
            leftSection={<IconPower size={16} />}
            onClick={() => setRebootOpen(true)}
          >
            Reboot router…
          </Button>
        </Group>
      </Card>

      <StepUpModal
        opened={rebootOpen}
        busy={rebootMut.isPending}
        title="Reboot the router"
        warning="All traffic through the router stops immediately. If you are connected via VPN or a forwarded session, you will be cut off until the router is back."
        confirmLabel="Reboot now"
        onClose={() => setRebootOpen(false)}
        onConfirm={(password, code) => rebootMut.mutate({ password, code })}
      />
    </Stack>
  );
}
