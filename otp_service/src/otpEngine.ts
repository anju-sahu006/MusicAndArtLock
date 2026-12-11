import crypto from 'node:crypto';

export interface OtpServiceConfig {
  hmacSecret: string;
  resendApiKey?: string;
  fromEmail: string;
  isProduction?: boolean;
  allowDevNoEmail?: boolean;
  otpTtlMs?: number;
  resendCooldownMs?: number;
  maxVerifyAttempts?: number;
  rateLimitWindowMs?: number;
  maxRequestsPerWindow?: number;
  resendTimeoutMs?: number;
  now?: () => number;
  fetchImpl?: typeof fetch;
}

class ResendTimeoutError extends Error {
  constructor() {
    super('Resend API request timed out');
    this.name = 'ResendTimeoutError';
  }
}

interface ChallengePayload {
  jti: string;
  emailHash: string;
  otpHash: string;
  iat: number;
  exp: number;
}

interface ProofPayload {
  jti: string;
  emailHash: string;
  purpose: 'password_reset';
  iat: number;
  exp: number;
}

interface ChallengeTrackState {
  attempts: number;
  used: boolean;
  exp: number;
}

export interface RequestOtpResult {
  status: number;
  accepted: boolean;
  challengeToken?: string;
  cooldownSeconds?: number;
  message: string;
}

export interface VerifyOtpResult {
  status: number;
  verified: boolean;
  verificationProof?: string;
  message: string;
}

const GENERIC_REQUEST_MESSAGE =
  'If an account is associated with this email, a 6-digit verification code has been dispatched.';

function base64UrlEncode(input: string | Buffer): string {
  return Buffer.from(input).toString('base64url');
}

function base64UrlDecode(input: string): string {
  return Buffer.from(input, 'base64url').toString('utf8');
}

function hmacHex(secret: string, data: string): string {
  return crypto.createHmac('sha256', secret).update(data).digest('hex');
}

function constantTimeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  return crypto.timingSafeEqual(bufA, bufB);
}

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export class StatelessOtpService {
  private readonly hmacSecret: string;
  private readonly resendApiKey?: string;
  private readonly fromEmail: string;
  private readonly isProduction: boolean;
  private readonly allowDevNoEmail: boolean;
  private readonly otpTtlMs: number;
  private readonly resendCooldownMs: number;
  private readonly maxVerifyAttempts: number;
  private readonly rateLimitWindowMs: number;
  private readonly maxRequestsPerWindow: number;
  private readonly resendTimeoutMs: number;
  private readonly now: () => number;
  private readonly fetchImpl: typeof fetch;

  private readonly challengeState = new Map<string, ChallengeTrackState>();
  private readonly emailRequestHistory = new Map<string, number[]>();
  private readonly ipRequestHistory = new Map<string, number[]>();

  constructor(config: OtpServiceConfig) {
    if (!config.hmacSecret || config.hmacSecret.length < 32) {
      throw new Error('OTP_HMAC_SECRET must be at least 32 characters.');
    }
    this.isProduction = Boolean(config.isProduction);
    this.allowDevNoEmail = Boolean(config.allowDevNoEmail);
    const trimmedKey = config.resendApiKey?.trim();
    if (this.isProduction && !trimmedKey) {
      throw new Error('RESEND_API_KEY is required when OTP service runs in production mode.');
    }
    if (!this.isProduction && !trimmedKey && !this.allowDevNoEmail) {
      throw new Error(
        'RESEND_API_KEY is missing. Provide RESEND_API_KEY or set allowDevNoEmail: true for explicit dev testing.',
      );
    }
    this.hmacSecret = config.hmacSecret;
    this.resendApiKey = trimmedKey || undefined;
    this.fromEmail = config.fromEmail;
    this.otpTtlMs = config.otpTtlMs ?? 5 * 60 * 1000;
    this.resendCooldownMs = config.resendCooldownMs ?? 60 * 1000;
    this.maxVerifyAttempts = config.maxVerifyAttempts ?? 5;
    this.rateLimitWindowMs = config.rateLimitWindowMs ?? 60 * 60 * 1000;
    this.maxRequestsPerWindow = config.maxRequestsPerWindow ?? 5;
    this.resendTimeoutMs =
      config.resendTimeoutMs !== undefined && config.resendTimeoutMs > 0
        ? config.resendTimeoutMs
        : 8_000;
    this.now = config.now ?? (() => Date.now());
    this.fetchImpl = config.fetchImpl ?? fetch;
  }

  private signPayload<T extends object>(payload: T): string {
    const encoded = base64UrlEncode(JSON.stringify(payload));
    const sig = hmacHex(this.hmacSecret, encoded);
    return `${encoded}.${sig}`;
  }

  private verifySignedToken<T>(token: string): T | null {
    const dotIdx = token.indexOf('.');
    if (dotIdx <= 0 || dotIdx === token.length - 1) return null;
    const encoded = token.slice(0, dotIdx);
    const sig = token.slice(dotIdx + 1);
    const expectedSig = hmacHex(this.hmacSecret, encoded);
    if (!constantTimeHexEqual(sig, expectedSig)) return null;

    try {
      return JSON.parse(base64UrlDecode(encoded)) as T;
    } catch {
      return null;
    }
  }

  private pruneExpired(): void {
    const ts = this.now();
    for (const [jti, st] of this.challengeState.entries()) {
      if (st.exp + 60_000 < ts) {
        this.challengeState.delete(jti);
      }
    }
  }

  public async requestOtp(email: string, clientIp = 'unknown'): Promise<RequestOtpResult> {
    this.pruneExpired();
    const normalized = normalizeEmail(email);
    if (!normalized || !EMAIL_REGEX.test(normalized)) {
      return {
        status: 400,
        accepted: false,
        message: 'Enter a valid email address.',
      };
    }

    const ts = this.now();
    const emailHash = hmacHex(this.hmacSecret, `email:${normalized}`);

    // Resend cooldown & per-email rate limit
    const prevEmailTimes = (this.emailRequestHistory.get(emailHash) ?? []).filter(
      (t) => ts - t < this.rateLimitWindowMs,
    );
    const lastSent = prevEmailTimes[prevEmailTimes.length - 1];
    if (lastSent !== undefined && ts - lastSent < this.resendCooldownMs) {
      const waitSec = Math.ceil((this.resendCooldownMs - (ts - lastSent)) / 1000);
      return {
        status: 429,
        accepted: false,
        cooldownSeconds: waitSec,
        message: `Please wait ${waitSec}s before requesting another verification code.`,
      };
    }
    if (prevEmailTimes.length >= this.maxRequestsPerWindow) {
      return {
        status: 429,
        accepted: false,
        message: 'Too many verification requests. Try again later.',
      };
    }

    // Per-IP rate limit
    const ipHash = hmacHex(this.hmacSecret, `ip:${clientIp}`);
    const prevIpTimes = (this.ipRequestHistory.get(ipHash) ?? []).filter(
      (t) => ts - t < this.rateLimitWindowMs,
    );
    if (prevIpTimes.length >= this.maxRequestsPerWindow * 3) {
      return {
        status: 429,
        accepted: false,
        message: 'Rate limit exceeded for this network address.',
      };
    }

    prevIpTimes.push(ts);
    this.ipRequestHistory.set(ipHash, prevIpTimes);

    // CSPRNG 6-digit code
    const otp = crypto.randomInt(100_000, 1_000_000).toString();
    const jti = crypto.randomUUID();
    const exp = ts + this.otpTtlMs;
    const otpHash = hmacHex(this.hmacSecret, `${jti}:${normalized}:${otp}`);

    const challengeToken = this.signPayload<ChallengePayload>({
      jti,
      emailHash,
      otpHash,
      iat: ts,
      exp,
    });

    this.challengeState.set(jti, { attempts: 0, used: false, exp });

    if (this.resendApiKey) {
      try {
        await this.sendViaResend(normalized, otp);
      } catch (err) {
        this.challengeState.delete(jti);
        if (err instanceof ResendTimeoutError) {
          return {
            status: 504,
            accepted: false,
            message: 'Email verification delivery timed out. Please try again shortly.',
          };
        }
        return {
          status: 502,
          accepted: false,
          message: 'Unable to deliver verification email right now. Try again shortly.',
        };
      }
    } else if (this.isProduction || !this.allowDevNoEmail) {
      this.challengeState.delete(jti);
      return {
        status: 500,
        accepted: false,
        message: 'Email delivery provider is not configured.',
      };
    }

    // Record email send timestamp only after provider accepted delivery
    prevEmailTimes.push(ts);
    this.emailRequestHistory.set(emailHash, prevEmailTimes);

    return {
      status: 200,
      accepted: true,
      challengeToken,
      cooldownSeconds: Math.ceil(this.resendCooldownMs / 1000),
      message: GENERIC_REQUEST_MESSAGE,
    };
  }

  public verifyOtp(
    email: string,
    otp: string,
    challengeToken: string,
  ): VerifyOtpResult {
    this.pruneExpired();
    const normalized = normalizeEmail(email);
    const cleanedOtp = otp.trim();

    if (!/^\d{6}$/.test(cleanedOtp)) {
      return {
        status: 400,
        verified: false,
        message: 'Enter a valid 6-digit verification code.',
      };
    }

    const payload = this.verifySignedToken<ChallengePayload>(challengeToken);
    if (!payload) {
      return {
        status: 401,
        verified: false,
        message: 'Invalid or tampered verification challenge.',
      };
    }

    const ts = this.now();
    if (ts > payload.exp) {
      return {
        status: 401,
        verified: false,
        message: 'Verification code has expired. Request a new code.',
      };
    }

    const state = this.challengeState.get(payload.jti);
    if (!state || state.used) {
      return {
        status: 409,
        verified: false,
        message: 'Verification code has already been used or invalidated.',
      };
    }

    if (state.attempts >= this.maxVerifyAttempts) {
      state.used = true;
      return {
        status: 429,
        verified: false,
        message: 'Maximum verification attempts exceeded. Request a new code.',
      };
    }

    const expectedEmailHash = hmacHex(this.hmacSecret, `email:${normalized}`);
    if (!constantTimeHexEqual(payload.emailHash, expectedEmailHash)) {
      state.attempts += 1;
      return {
        status: 401,
        verified: false,
        message: 'Verification code did not match.',
      };
    }

    const candidateOtpHash = hmacHex(
      this.hmacSecret,
      `${payload.jti}:${normalized}:${cleanedOtp}`,
    );
    if (!constantTimeHexEqual(payload.otpHash, candidateOtpHash)) {
      state.attempts += 1;
      if (state.attempts >= this.maxVerifyAttempts) {
        state.used = true;
        return {
          status: 429,
          verified: false,
          message: 'Maximum verification attempts exceeded. Request a new code.',
        };
      }
      return {
        status: 401,
        verified: false,
        message: `Invalid verification code (${this.maxVerifyAttempts - state.attempts} attempts remaining).`,
      };
    }

    // Single-use invalidation
    state.used = true;

    const verificationProof = this.signPayload<ProofPayload>({
      jti: payload.jti,
      emailHash: expectedEmailHash,
      purpose: 'password_reset',
      iat: ts,
      exp: ts + this.otpTtlMs,
    });

    return {
      status: 200,
      verified: true,
      verificationProof,
      message: 'Email ownership verified.',
    };
  }

  public verifyResetProofToken(email: string, proofToken: string): boolean {
    const payload = this.verifySignedToken<ProofPayload>(proofToken);
    if (!payload || payload.purpose !== 'password_reset') return false;
    if (this.now() > payload.exp) return false;
    const expectedEmailHash = hmacHex(this.hmacSecret, `email:${normalizeEmail(email)}`);
    return constantTimeHexEqual(payload.emailHash, expectedEmailHash);
  }

  private async sendViaResend(recipientEmail: string, otp: string): Promise<void> {
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, this.resendTimeoutMs);

    try {
      const resp = await this.fetchImpl('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${this.resendApiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: this.fromEmail,
          to: [recipientEmail],
          subject: 'DrawTune Lock — Verification Code',
          text: `Your DrawTune Lock verification code is ${otp}. It expires in 5 minutes. Note: Email verification alone never unlocks your encrypted vault.`,
          html: `<div style="font-family:Inter,system-ui,sans-serif;max-width:480px;margin:0 auto;padding:24px;background:#060B18;color:#F8FAFC;border-radius:16px;border:1px solid #1E293B;"><h2 style="margin:0 0 12px;font-size:20px;color:#22D3EE;">DrawTune Lock Verification</h2><p style="margin:0 0 16px;font-size:14px;color:#CBD5E1;">Use the 6-digit code below to verify your email address for password recovery. This code expires in <strong>5 minutes</strong>.</p><div style="padding:14px 18px;background:#0B1328;border:1px solid #3B82F6;border-radius:12px;text-align:center;font-size:26px;font-weight:700;letter-spacing:0.3em;color:#F8FAFC;">${otp}</div><p style="margin:16px 0 0;font-size:12px;color:#94A3B8;">Zero-Knowledge notice: Email verification alone never unlocks or decrypts your vault.</p></div>`,
        }),
        signal: controller.signal,
      });
      if (!resp.ok) {
        // Log HTTP status only; never log API keys, OTP codes, or user email addresses
        console.error(`[OTP Service] Resend API rejected delivery with HTTP ${resp.status}`);
        throw new Error(`Resend email delivery failed with status ${resp.status}`);
      }
    } catch (err) {
      if (timedOut || (err instanceof Error && err.name === 'AbortError')) {
        throw new ResendTimeoutError();
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }
}
