import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Alert,
  Box,
  Button,
  Card,
  Center,
  Code,
  Grid,
  Loader,
  PinInput,
  Stack,
  Text,
  Title,
} from '@mantine/core';
import { api } from '../api';

export default function EnrollPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  // setup regenerates the secret on every call, so fetch exactly once per
  // mount (no refetch, no retry) until the user confirms successfully.
  const { data, isLoading, isError } = useQuery({
    queryKey: ['totp-setup'],
    queryFn: api.totpSetup,
    retry: false,
    refetchOnMount: false,
    refetchOnWindowFocus: false,
    staleTime: Infinity,
    gcTime: Infinity,
  });

  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function confirm(value: string) {
    if (value.length < 6) return;
    setBusy(true);
    setError(null);
    try {
      await api.totpConfirm(value);
      await queryClient.invalidateQueries({ queryKey: ['me'] });
      navigate('/');
    } catch {
      setError('Invalid code — check your authenticator and try again.');
      setCode('');
    } finally {
      setBusy(false);
    }
  }

  if (isLoading) {
    return (
      <Center mih="100vh">
        <Loader />
      </Center>
    );
  }
  if (isError || !data) {
    return (
      <Center mih="100vh" p="md">
        <Alert color="red" w={480}>
          Could not start 2FA enrollment (session may have expired).{' '}
          <Button variant="light" size="xs" onClick={() => navigate('/login')}>
            Back to login
          </Button>
        </Alert>
      </Center>
    );
  }

  return (
    <Center mih="100vh" p="md">
      <Card w={720} withBorder shadow="md" p="xl" radius="md">
        <Stack gap="lg">
          <Title order={2} ta="center">
            Set up two-factor authentication
          </Title>

          <Grid align="center">
            <Grid.Col span={{ base: 12, sm: 5 }}>
              <Center>
                <Box
                  // Server-generated inline SVG QR (segno), same origin only.
                  dangerouslySetInnerHTML={{ __html: data.qr_svg }}
                  style={{ maxWidth: 220 }}
                />
              </Center>
            </Grid.Col>
            <Grid.Col span={{ base: 12, sm: 7 }}>
              <Stack gap="xs">
                <Text size="sm">
                  Scan the QR code with your authenticator app (Aegis, FreeOTP,
                  1Password, &hellip;), or enter the key manually:
                </Text>
                <Code>{data.secret}</Code>
                <Text size="sm" c="dimmed">
                  Then confirm with a generated code below.
                </Text>
              </Stack>
            </Grid.Col>
          </Grid>

          <Alert color="yellow" variant="light" title="Backup codes — save them now">
            <Text size="sm" mb="xs">
              Each code works once if you lose your authenticator. Store them
              offline; they are never shown again.
            </Text>
            <Grid>
              {data.backup_codes.map((c) => (
                <Grid.Col key={c} span={6}>
                  <Code>{c}</Code>
                </Grid.Col>
              ))}
            </Grid>
          </Alert>

          {error && <Alert color="red" variant="light">{error}</Alert>}

          <Stack align="center" gap="xs">
            <Text size="sm">Enter the current code from your app</Text>
            <PinInput
              length={6}
              oneTimeCode
              ariaLabel="Enrollment confirmation code"
              value={code}
              onChange={(value) => {
                setCode(value);
                if (value.length === 6) void confirm(value);
              }}
              disabled={busy}
            />
          </Stack>
        </Stack>
      </Card>
    </Center>
  );
}
