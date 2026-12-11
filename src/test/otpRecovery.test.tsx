import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { LockScreen } from '@/components/auth/LockScreen';
import { useAppStore } from '@/stores/appStore';
import { StatelessOtpService } from '../../otp_service/src/otpEngine';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(),
}));

const mockedInvoke = vi.mocked(invoke);

describe('Phase 3B Part 1 — Stateless HMAC OTP Service & Zero-Knowledge Recovery', () => {
  const secret = 'test-hmac-secret-at-least-32-chars-long-99';

  it('dispatches CSPRNG OTP via Resend, verifies once, and rejects replay', async () => {
    let sentOtp = '';
    const fetchMock = vi.fn(async (_url: unknown, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as { text: string; to: string[] };
      const match = body.text.match(/\b(\d{6})\b/);
      sentOtp = match ? match[1] : '';
      return new Response(JSON.stringify({ id: 'email_123' }), { status: 200 });
    }) as unknown as typeof fetch;

    const service = new StatelessOtpService({
      hmacSecret: secret,
      resendApiKey: 're_test_key_only',
      fromEmail: 'DrawTune <security@example.com>',
      fetchImpl: fetchMock,
    });

    const req = await service.requestOtp('Maya@Studio.local', '127.0.0.1');
    expect(req.status).toBe(200);
    expect(req.accepted).toBe(true);
    expect(req.challengeToken).toBeTruthy();
    expect(sentOtp).toMatch(/^\d{6}$/);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const verifyOk = service.verifyOtp('maya@studio.local', sentOtp, req.challengeToken!);
    expect(verifyOk.verified).toBe(true);
    expect(verifyOk.verificationProof).toBeTruthy();
    expect(service.verifyResetProofToken('maya@studio.local', verifyOk.verificationProof!)).toBe(true);

    // Replay attempt must fail cleanly
    const replay = service.verifyOtp('maya@studio.local', sentOtp, req.challengeToken!);
    expect(replay.verified).toBe(false);
    expect(replay.status).toBe(409);
  });

  it('rejects expired OTPs, enforces max verify attempts, and enforces cooldown/rate limits', async () => {
    let clock = 1_700_000_000_000;
    let sentOtp = '';
    const fetchMock = vi.fn(async (_url: unknown, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as { text: string };
      sentOtp = body.text.match(/\b(\d{6})\b/)?.[1] ?? '';
      return new Response('{}', { status: 200 });
    }) as unknown as typeof fetch;

    const service = new StatelessOtpService({
      hmacSecret: secret,
      resendApiKey: 're_test_key_only',
      fromEmail: 'DrawTune <security@example.com>',
      otpTtlMs: 300_000,
      resendCooldownMs: 60_000,
      maxVerifyAttempts: 5,
      maxRequestsPerWindow: 3,
      now: () => clock,
      fetchImpl: fetchMock,
    });

    const req1 = await service.requestOtp('user@example.com', '10.0.0.1');
    expect(req1.accepted).toBe(true);

    // Immediate resend blocked by 60s cooldown
    const tooSoon = await service.requestOtp('user@example.com', '10.0.0.1');
    expect(tooSoon.accepted).toBe(false);
    expect(tooSoon.status).toBe(429);

    // Advance past 5-min TTL -> OTP must be expired
    clock += 301_000;
    const expired = service.verifyOtp('user@example.com', sentOtp, req1.challengeToken!);
    expect(expired.verified).toBe(false);
    expect(expired.status).toBe(401);
    expect(expired.message).toMatch(/expired/i);

    // Request fresh OTP and exhaust max attempts (5 wrong guesses)
    const req2 = await service.requestOtp('user@example.com', '10.0.0.1');
    expect(req2.accepted).toBe(true);
    for (let i = 0; i < 4; i += 1) {
      const wrong = service.verifyOtp('user@example.com', '000000', req2.challengeToken!);
      expect(wrong.verified).toBe(false);
      expect(wrong.status).toBe(401);
    }
    const fifth = service.verifyOtp('user@example.com', '000000', req2.challengeToken!);
    expect(fifth.verified).toBe(false);
    expect(fifth.status).toBe(429);

    // Rate limit after maxRequestsPerWindow (3 total in window)
    clock += 65_000;
    const req3 = await service.requestOtp('user@example.com', '10.0.0.1');
    expect(req3.accepted).toBe(true);
    clock += 65_000;
    const rateLimited = await service.requestOtp('user@example.com', '10.0.0.1');
    expect(rateLimited.accepted).toBe(false);
    expect(rateLimited.status).toBe(429);
  });

  it('requires RESEND_API_KEY in production and handles Resend delivery failure without leaking keys', async () => {
    expect(
      () =>
        new StatelessOtpService({
          hmacSecret: secret,
          fromEmail: 'DrawTune <security@example.com>',
          isProduction: true,
        }),
    ).toThrow(/RESEND_API_KEY is required/i);

    expect(
      () =>
        new StatelessOtpService({
          hmacSecret: secret,
          fromEmail: 'DrawTune <security@example.com>',
          isProduction: false,
        }),
    ).toThrow(/RESEND_API_KEY is missing/i);

    // Explicit dev-mode opt-in still works safely
    const devService = new StatelessOtpService({
      hmacSecret: secret,
      fromEmail: 'DrawTune <security@example.com>',
      isProduction: false,
      allowDevNoEmail: true,
    });
    const devRes = await devService.requestOtp('dev@example.com', '127.0.0.1');
    expect(devRes.accepted).toBe(true);

    // Resend API outage returns controlled 502 without leaking secrets
    const failingFetch = vi.fn(async () => new Response('upstream error', { status: 500 })) as unknown as typeof fetch;
    const prodService = new StatelessOtpService({
      hmacSecret: secret,
      resendApiKey: 're_secret_prod_key_999',
      fromEmail: 'DrawTune <security@example.com>',
      isProduction: true,
      fetchImpl: failingFetch,
    });
    const failRes = await prodService.requestOtp('user@example.com', '127.0.0.1');
    expect(failRes.status).toBe(502);
    expect(failRes.accepted).toBe(false);
    expect(failRes.message).not.toContain('re_secret_prod_key_999');
  });

  it('aborts Resend delivery on bounded timeout and returns controlled 504 without leaking secrets', async () => {
    const hangingFetch = vi.fn(
      (_url: unknown, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            const abortErr = new Error('The operation was aborted');
            abortErr.name = 'AbortError';
            reject(abortErr);
          });
        }),
    ) as unknown as typeof fetch;

    const service = new StatelessOtpService({
      hmacSecret: secret,
      resendApiKey: 're_timeout_secret_key_777',
      fromEmail: 'DrawTune <security@example.com>',
      isProduction: true,
      resendTimeoutMs: 25,
      fetchImpl: hangingFetch,
    });

    const timeoutRes = await service.requestOtp('user@example.com', '127.0.0.1');
    expect(timeoutRes.status).toBe(504);
    expect(timeoutRes.accepted).toBe(false);
    expect(timeoutRes.challengeToken).toBeUndefined();
    expect(timeoutRes.message).toMatch(/timed out/i);
    expect(timeoutRes.message).not.toContain('re_timeout_secret_key_777');
    expect(timeoutRes.message).not.toContain(secret);
  });

  describe('SCR-06 ForgotPasswordScreen UI + Zero-Knowledge Enforcement', () => {
    beforeEach(() => {
      (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
      mockedInvoke.mockReset();
      useAppStore.setState({
        isVaultUnlocked: false,
        actionError: null,
        stepUpPrompt: null,
        posture: {
          score: 100,
          backendConfirmed: true,
          cipherSuite: 'XChaCha20-Poly1305',
          kdf: 'Argon2id (64 MiB)',
          recoveryVerified: true,
          hardwareSlotBound: true,
          backupPinConfigured: true,
          behavioralPreference: 'draw',
          rhythmicModality: 'tap_rhythm',
          runtimeMode: 'tauri-native',
        },
      });
    });

    afterEach(() => {
      delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    });

    it('verifies email OTP, requires local Recovery Key, resets Master Password without unlocking vault directly', async () => {
      mockedInvoke.mockImplementation(async (cmd: string) => {
        if (cmd === 'request_password_reset_otp') {
          return {
            accepted: true,
            challengeToken: 'signed-challenge.abc',
            cooldownSeconds: 60,
            message:
              'If an account is associated with this email, a 6-digit verification code has been dispatched.',
          };
        }
        if (cmd === 'verify_password_reset_otp') {
          return {
            verified: true,
            verificationProof: 'signed-proof.xyz',
            message: 'Email ownership verified.',
          };
        }
        if (cmd === 'reset_master_password_with_recovery') {
          return null;
        }
        return null;
      });

      render(<LockScreen />);
      fireEvent.click(screen.getByRole('button', { name: /Forgot Password\?/i }));

      await waitFor(() => {
        expect(screen.getByText(/Account & Password Recovery/i)).toBeInTheDocument();
      });

      // Step 1: Email
      fireEvent.change(screen.getByPlaceholderText('maya@studio.local'), {
        target: { value: 'maya@studio.local' },
      });
      await act(async () => {
        fireEvent.click(
          screen.getByRole('button', { name: /Send 6-Digit Verification Code/i }),
        );
      });

      await waitFor(() => {
        expect(screen.getByPlaceholderText('123456')).toBeInTheDocument();
      });

      // Step 2: OTP verification (vault MUST stay locked!)
      fireEvent.change(screen.getByPlaceholderText('123456'), {
        target: { value: '482910' },
      });
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /Verify Email Code/i }));
      });

      await waitFor(() => {
        expect(
          screen.getByPlaceholderText('XXXX-XXXX-XXXX-XXXX-XXXX-XXXX'),
        ).toBeInTheDocument();
      });
      expect(useAppStore.getState().isVaultUnlocked).toBe(false);

      // Step 3: Local Recovery Key + New Master Password
      fireEvent.change(
        screen.getByPlaceholderText('XXXX-XXXX-XXXX-XXXX-XXXX-XXXX'),
        { target: { value: 'A2BC-D3EF-G4HJ-K5LM-N6PQ-R7ST' } },
      );
      fireEvent.change(screen.getByPlaceholderText('••••••••••••'), {
        target: { value: 'NewStrongVault#2026' },
      });
      await act(async () => {
        fireEvent.click(
          screen.getByRole('button', {
            name: /Reset Master Password \(Keep Vault Intact\)/i,
          }),
        );
      });

      await waitFor(() => {
        expect(screen.getByText(/Master Password updated/i)).toBeInTheDocument();
      });
      // Still locked until user explicitly authenticates with new password
      expect(useAppStore.getState().isVaultUnlocked).toBe(false);
    });
  });
});
