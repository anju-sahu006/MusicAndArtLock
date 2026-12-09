import http from 'node:http';
import { StatelessOtpService } from './otpEngine.ts';

const port = Number(process.env.PORT ?? 8787);
const hmacSecret = process.env.OTP_HMAC_SECRET ?? '';
const resendApiKey = process.env.RESEND_API_KEY;
const fromEmail = process.env.OTP_FROM_EMAIL ?? 'DrawTune Lock <security@drawtunelock.local>';
const isProduction = process.env.NODE_ENV === 'production';
const allowDevNoEmail = process.env.DEV_ALLOW_NO_EMAIL === 'true';

if (!hmacSecret || hmacSecret.length < 32) {
  throw new Error('Missing or short OTP_HMAC_SECRET environment variable (min 32 chars).');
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

const server = http.createServer(async (req, res) => {
  res.setHeader('Content-Type', 'application/json');

  if (req.method === 'GET' && req.url === '/health') {
    res.writeHead(200);
    res.end(JSON.stringify({ ok: true, stateless: true }));
    return;
  }

  try {
    const body = await readJsonBody(req);
    const clientIp = req.socket.remoteAddress ?? 'unknown';

    if (req.method === 'POST' && req.url === '/otp/request') {
      const email = typeof body.email === 'string' ? body.email : '';
      const result = await service.requestOtp(email, clientIp);
      res.writeHead(result.status);
      res.end(JSON.stringify(result));
      return;
    }

    if (req.method === 'POST' && req.url === '/otp/verify') {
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

server.listen(port, () => {
  console.info(`DrawTune Lock Stateless OTP Microservice listening on port ${port}`);
});
