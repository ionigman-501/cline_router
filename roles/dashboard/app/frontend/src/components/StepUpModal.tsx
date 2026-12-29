import { useState } from 'react';
import {
  Button,
  Group,
  Modal,
  PasswordInput,
  PinInput,
  Stack,
  Text,
} from '@mantine/core';

interface StepUpModalProps {
  opened: boolean;
  busy?: boolean;
  title: string;
  warning?: string;
  confirmLabel: string;
  confirmColor?: string;
  onClose: () => void;
  onConfirm: (password: string, code: string) => void;
}

/** Re-authentication modal for destructive actions: password + live 2FA
 * code, verified server-side before the action runs. */
export default function StepUpModal({
  opened,
  busy,
  title,
  warning,
  confirmLabel,
  confirmColor,
  onClose,
  onConfirm,
}: StepUpModalProps) {
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');

  function close() {
    setPassword('');
    setCode('');
    onClose();
  }

  return (
    <Modal opened={opened} onClose={close} title={title} centered>
      <Stack>
        {warning && (
          <Text size="sm" c="red">
            {warning}
          </Text>
        )}
        <Text size="sm" c="dimmed">
          This action requires re-authentication: your password plus a current
          code from your authenticator.
        </Text>
        <PasswordInput
          label="Password"
          value={password}
          onChange={(e) => setPassword(e.currentTarget.value)}
          autoComplete="current-password"
          autoFocus
        />
        <Group justify="center">
          <PinInput
            length={6}
            oneTimeCode
            ariaLabel="2FA code"
            value={code}
            onChange={setCode}
          />
        </Group>
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>
            Cancel
          </Button>
          <Button
            color={confirmColor ?? 'red'}
            loading={busy}
            disabled={!password || code.length < 6}
            onClick={() => {
              setPassword('');
              setCode('');
              onConfirm(password, code);
            }}
          >
            {confirmLabel}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
