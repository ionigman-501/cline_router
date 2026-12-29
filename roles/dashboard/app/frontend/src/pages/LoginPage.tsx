import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import {
  Alert,
  Button,
  Card,
  Center,
  Divider,
  Group,
  PinInput,
  Stack,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { IconKey } from '@tabler/icons-react';
import { ApiError, api } from '../api';
import { assertionToJson, requestOptionsFromJson, webauthnSupported } from '../webauthn';

export default function LoginPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [challengeToken, setChallengeToken] = useState<string | null>(null);
  const [webauthnOptions, setWebauthnOptions] = useState<Record<string, unknown> | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submitPassword(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const result = await api.login(username, password);
      if (result.status === 'enrollment_required') {
        // Drop any cached enrollment setup from a previous attempt so the
        // enroll page always fetches a FRESH secret (its query never
        // refetches on its own — the secret is single-shot by design).
        queryClient.removeQueries({ queryKey: ['totp-setup'] });
        navigate('/enroll');
      } else if (result.status === 'mfa_required' && result.challenge_token) {
        setChallengeToken(result.challenge_token);
        setWebauthnOptions(result.webauthn_options ?? null);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Login failed');
    } finally {
      setBusy(false);
    }
  }

  async function submitMfa(code: string) {
    if (!challengeToken || code.length < 6) return;
    setBusy(true);
    setError(null);
    try {
      await api.mfa(challengeToken, code);
      await queryClient.invalidateQueries({ queryKey: ['me'] });
      navigate('/');
    } catch (err) {
      setChallengeToken(null);
      setWebauthnOptions(null);
      setMfaCode('');
      notifications.show({
        color: 'red',
        title: 'Second factor failed',
        message: err instanceof ApiError ? err.message : 'Verification failed',
      });
      setError('Enter your password again to request a new code challenge.');
    } finally {
      setBusy(false);
    }
  }

  async function submitPasskey() {
    if (!challengeToken || !webauthnOptions) return;
    setBusy(true);
    setError(null);
    try {
      const assertion = (await navigator.credentials.get({
        publicKey: requestOptionsFromJson(
          webauthnOptions as Parameters<typeof requestOptionsFromJson>[0],
        ),
      })) as PublicKeyCredential | null;
      if (!assertion) throw new Error('No passkey response');
      await api.mfaWebauthn(challengeToken, assertionToJson(assertion));
      await queryClient.invalidateQueries({ queryKey: ['me'] });
      navigate('/');
    } catch (err) {
      // A failed passkey attempt does NOT burn the TOTP challenge — the
      // authenticator code below still works for this login.
      notifications.show({
        color: 'red',
        title: 'Passkey failed',
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Center mih="100vh" p="md">
      <Card w={420} withBorder shadow="md" p="xl" radius="md">
        <Stack>
          <Title order={2} ta="center">
            RouterDash
          </Title>
          <Text size="sm" c="dimmed" ta="center">
            LAN router control panel — HTTPS + 2FA required
          </Text>

          {error && <Alert color="red" variant="light">{error}</Alert>}

          {challengeToken === null ? (
            <form onSubmit={submitPassword}>
              <Stack>
                <TextInput
                  label="Username"
                  value={username}
                  onChange={(e) => setUsername(e.currentTarget.value)}
                  autoComplete="username"
                  autoFocus
                  required
                />
                <TextInput
                  label="Password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.currentTarget.value)}
                  autoComplete="current-password"
                  required
                />
                <Button type="submit" loading={busy} fullWidth>
                  Sign in
                </Button>
              </Stack>
            </form>
          ) : (
            <Stack align="center">
              {webauthnOptions && webauthnSupported() && (
                <>
                  <Button
                    leftSection={<IconKey size={16} />}
                    variant="filled"
                    loading={busy}
                    onClick={() => void submitPasskey()}
                    fullWidth
                  >
                    Use a passkey
                  </Button>
                  <Divider label="or use your authenticator" labelPosition="center" w="100%" />
                </>
              )}
              <Text size="sm">Enter the 6-digit code from your authenticator app</Text>
              <PinInput
                length={6}
                oneTimeCode
                ariaLabel="TOTP code"
                value={mfaCode}
                onChange={(value) => {
                  setMfaCode(value);
                  if (value.length === 6) void submitMfa(value);
                }}
                disabled={busy}
              />
              <Group>
                <Button
                  variant="subtle"
                  onClick={() => {
                    setChallengeToken(null);
                    setWebauthnOptions(null);
                    setMfaCode('');
                    setError(null);
                  }}
                >
                  Back
                </Button>
              </Group>
            </Stack>
          )}
        </Stack>
      </Card>
    </Center>
  );
}
