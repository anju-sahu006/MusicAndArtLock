import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { StatelessOtpService } from './otpEngine.ts';

function loadLocalEnvFile(): void {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const envPath = path.resolve(__dirname, '../.env');
  if (!fs.existsSync(envPath)) return;

  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = line.slice(0, eqIdx).trim();
    let val = line.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    if (process.env[key] === undefined) {
      process.env[key] = val;
    }
  }
}

loadLocalEnvFile();

const isProduction = process.env.NODE_ENV === 'production';
const port = Number(process.env.PORT ?? 8787);
const host = process.env.HOST ?? (isProduction ? '0.0.0.0' : '127.0.0.1');
const hmacSecret = process.env.OTP_HMAC_SECRET ?? '';
const resendApiKey = process.env.RESEND_API_KEY;
const fromEmail = process.env.OTP_FROM_EMAIL ?? 'DrawTune Lock <onboarding@resend.dev>';
const allowDevNoEmail = process.env.DEV_ALLOW_NO_EMAIL === 'true';
const trustProxy = process.env.TRUST_PROXY === 'true';

if (!hmacSecret || hmacSecret.length < 32) {
  throw new Error('Missing or short OTP_HMAC_SECRET environment variable (min 32 chars).');
}

if (isProduction && fromEmail.toLowerCase().includes('.local')) {
  console.warn(
    '[OTP Service] Warning: OTP_FROM_EMAIL uses a .local address; Resend requires onboarding@resend.dev (testing) or a verified domain.',
  );
}

const service = new StatelessOtpService({
  hmacSecret,
  resendApiKey,
  fromEmail,
  isProduction,
  allowDevNoEmail,
});

function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > 16_384) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? (JSON.parse(raw) as Record<string, unknown>) : {});
      } catch {
        reject(new Error('Invalid JSON payload'));
      }
    });
    req.on('error', reject);
  });
}

function extractClientIp(req: http.IncomingMessage): string {
  if (trustProxy) {
    const fwd = req.headers['x-forwarded-for'];
    const raw = Array.isArray(fwd) ? fwd[0] : fwd;
    const first = raw?.split(',')[0]?.trim();
    if (first) return first;
  }
  return req.socket.remoteAddress ?? 'unknown';
}

const server = http.createServer(async (req, res) => {
  res.setHeader('Content-Type', 'application/json');
  const pathname =
    new URL(req.url ?? '/', 'http://127.0.0.1').pathname.replace(/\/+$/, '') || '/';

  if (req.method === 'GET' && pathname === '/health') {
    res.writeHead(200);
    res.end(
      JSON.stringify({
        ok: true,
        stateless: true,
        emailConfigured: Boolean(resendApiKey?.trim()),
      }),
    );
    return;
  }

  try {
    const body = await readJsonBody(req);
    const clientIp = extractClientIp(req);

    if (req.method === 'POST' && pathname === '/otp/request') {
      const email = typeof body.email === 'string' ? body.email : '';
      const result = await service.requestOtp(email, clientIp);
      res.writeHead(result.status);
      res.end(JSON.stringify(result));
      return;
    }

    if (req.method === 'POST' && pathname === '/otp/verify') {
      const email = typeof body.email === 'string' ? body.email : '';
      const otp = typeof body.otp === 'string' ? body.otp : '';
      const challengeToken =
        typeof body.challengeToken === 'string' ? body.challengeToken : '';
      const result = service.verifyOtp(email, otp, challengeToken);
      res.writeHead(result.status);
      res.end(JSON.stringify(result));
      return;
    }

    res.writeHead(404);
    res.end(JSON.stringify({ error: 'Not found' }));
  } catch (err) {
    res.writeHead(400);
    res.end(
      JSON.stringify({
        error: err instanceof Error ? err.message : 'Bad request',
      }),
    );
  }
});

server.listen(port, host, () => {
  console.info(
    `DrawTune Lock Stateless OTP Microservice listening on http://${host}:${port} (Resend configured: ${Boolean(resendApiKey?.trim())})`,
  );
});
