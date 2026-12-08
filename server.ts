import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import express from 'express';
import type { Express, NextFunction, Request, Response } from 'express';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;

const SESSION_TTL_MS = 2 * 60 * 60 * 1000; // 2 hours absolute
const SESSION_IDLE_MS = 30 * 60 * 1000; // 30 minutes idle
const CSRF_TTL_MS = 60 * 60 * 1000; // 1 hour
const LOGIN_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const LOGIN_LOCKOUT_MS = 15 * 60 * 1000; // 15 minutes lockout
const MAX_FAILED_ATTEMPTS = 5;

export interface AdminRecord {
  username: string;
  salt: string;
  hash: string;
  createdAt: string;
  updatedAt: string;
}

interface AdminSession {
  username: string;
  createdAt: number;
  lastSeenAt: number;
  expiresAt: number;
  uaHash: string;
}

interface CsrfEntry {
  expiresAt: number;
  uaHash: string;
}

interface RateLimitEntry {
  count: number;
  firstAttemptAt: number;
  lockedUntil: number;
}

interface AuthenticatedRequest extends Request {
  adminSession?: AdminSession;
  adminTokenHash?: string;
}

export interface CreateAppOptions {
  storePath?: string;
  envUsername?: string;
  envPassword?: string;
  enableVite?: boolean;
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function constantTimeStringEqual(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function hashPassword(password: string, existingSalt?: string): Promise<{ salt: string; hash: string }> {
  const salt = existingSalt || crypto.randomBytes(16).toString('hex');
  return new Promise((resolve, reject) => {
    crypto.scrypt(
      password,
      salt,
      SCRYPT_KEYLEN,
      { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P },
      (err, derivedKey) => {
        if (err) {
          reject(err);
          return;
        }
        resolve({ salt, hash: derivedKey.toString('hex') });
      }
    );
  });
}

async function verifyPassword(password: string, salt: string, expectedHashHex: string): Promise<boolean> {
  if (!salt || !expectedHashHex || !/^[0-9a-f]+$/i.test(expectedHashHex)) {
    return false;
  }
  const expectedBuf = Buffer.from(expectedHashHex, 'hex');
  const { hash } = await hashPassword(password, salt);
  const actualBuf = Buffer.from(hash, 'hex');
  if (expectedBuf.length !== actualBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

function getUserAgentHash(req: Request): string {
  return sha256Hex(req.get('user-agent') || '');
}

function getClientIp(req: Request): string {
  const raw = req.ip || req.socket.remoteAddress || 'unknown';
  return String(raw).trim();
}

function getExpectedHost(req: Request): string {
  const raw = req.get('x-forwarded-host') || req.get('host') || '';
  return raw.split(',')[0].trim().toLowerCase();
}

function validateSameOrigin(req: Request): boolean {
  const expectedHost = getExpectedHost(req);
  if (!expectedHost) {
    return false;
  }

  const origin = req.get('origin');
  if (origin !== undefined) {
    if (!origin || origin === 'null') {
      return false;
    }
    try {
      const parsed = new URL(origin);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return false;
      }
      return parsed.host.toLowerCase() === expectedHost;
    } catch {
      return false;
    }
  }

  const referer = req.get('referer');
  if (referer !== undefined) {
    try {
      const parsed = new URL(referer);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return false;
      }
      return parsed.host.toLowerCase() === expectedHost;
    } catch {
      return false;
    }
  }

  return true;
}

function validateUsername(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length < 3 || trimmed.length > 30) return null;
  return trimmed;
}

function validatePassword(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  if (raw.length < 4 || raw.length > 64) return null;
  return raw;
}

function readStoredAdmin(storePath: string): AdminRecord | null {
  try {
    if (!fs.existsSync(storePath)) {
      return null;
    }
    const raw = fs.readFileSync(storePath, 'utf8');
    const parsed = JSON.parse(raw) as Partial<AdminRecord>;
    if (
      typeof parsed.username === 'string' &&
      parsed.username.trim().length >= 3 &&
      typeof parsed.salt === 'string' &&
      /^[0-9a-f]{32,}$/i.test(parsed.salt) &&
      typeof parsed.hash === 'string' &&
      /^[0-9a-f]{128}$/i.test(parsed.hash)
    ) {
      return {
        username: parsed.username.trim(),
        salt: parsed.salt,
        hash: parsed.hash,
        createdAt: typeof parsed.createdAt === 'string' ? parsed.createdAt : new Date().toISOString(),
        updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : new Date().toISOString(),
      };
    }
    return null;
  } catch {
    return null;
  }
}

function writeInitialAdminAtomic(storePath: string, record: AdminRecord): void {
  const dir = path.dirname(storePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(storePath, JSON.stringify(record, null, 2), {
    encoding: 'utf8',
    mode: 0o600,
    flag: 'wx',
  });
}

function updateStoredAdminAtomic(storePath: string, record: AdminRecord): void {
  const dir = path.dirname(storePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = `${storePath}.${crypto.randomBytes(8).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(record, null, 2), {
    encoding: 'utf8',
    mode: 0o600,
  });
  fs.renameSync(tmpPath, storePath);
}

export async function createApp(options: CreateAppOptions = {}): Promise<Express> {
  const storePath = options.storePath || path.resolve(__dirname, 'data', 'admin-auth.json');
  const envPassword =
    options.envPassword !== undefined ? options.envPassword : (process.env.ADMIN_PASSWORD || '');
  const envUsernameRaw =
    options.envUsername !== undefined ? options.envUsername : (process.env.ADMIN_USERNAME || '');
  const envManaged = envPassword.length > 0;
  const envUsername = envUsernameRaw.trim() || 'admin';

  let envAdminRecord: AdminRecord | null = null;
  if (envManaged) {
    const { salt, hash } = await hashPassword(envPassword);
    const nowIso = new Date().toISOString();
    envAdminRecord = {
      username: envUsername,
      salt,
      hash,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
  }

  let setupInProgress = false;

  const sessions = new Map<string, AdminSession>();
  const csrfTokens = new Map<string, CsrfEntry>();
  const loginAttempts = new Map<string, RateLimitEntry>();

  const cleanupExpired = () => {
    const now = Date.now();
    for (const [key, session] of sessions.entries()) {
      if (now > session.expiresAt || now - session.lastSeenAt > SESSION_IDLE_MS) {
        sessions.delete(key);
      }
    }
    for (const [key, entry] of csrfTokens.entries()) {
      if (now > entry.expiresAt) {
        csrfTokens.delete(key);
      }
    }
    for (const [ip, rl] of loginAttempts.entries()) {
      if (now > rl.lockedUntil && now - rl.firstAttemptAt > LOGIN_WINDOW_MS) {
        loginAttempts.delete(ip);
      }
    }
  };

  const cleanupInterval = setInterval(cleanupExpired, 5 * 60 * 1000);
  cleanupInterval.unref();

  function getActiveAdmin(): AdminRecord | null {
    if (envManaged) {
      return envAdminRecord;
    }
    return readStoredAdmin(storePath);
  }

  function issueCsrfToken(req: Request): string {
    cleanupExpired();
    const raw = crypto.randomBytes(32).toString('hex');
    csrfTokens.set(sha256Hex(raw), {
      expiresAt: Date.now() + CSRF_TTL_MS,
      uaHash: getUserAgentHash(req),
    });
    return raw;
  }

  function issueSessionToken(req: Request, username: string): string {
    cleanupExpired();
    const raw = crypto.randomBytes(32).toString('hex');
    const now = Date.now();
    sessions.set(sha256Hex(raw), {
      username,
      createdAt: now,
      lastSeenAt: now,
      expiresAt: now + SESSION_TTL_MS,
      uaHash: getUserAgentHash(req),
    });
    return raw;
  }

  function extractBearerToken(req: Request): string | null {
    const header = req.get('authorization');
    if (!header || !header.startsWith('Bearer ')) {
      return null;
    }
    const token = header.slice(7).trim();
    if (!/^[0-9a-f]{64}$/i.test(token)) {
      return null;
    }
    return token;
  }

  function resolveValidSession(req: Request): { session: AdminSession; tokenHash: string } | null {
    const rawToken = extractBearerToken(req);
    if (!rawToken) return null;
    const tokenHash = sha256Hex(rawToken);
    const session = sessions.get(tokenHash);
    if (!session) return null;

    const now = Date.now();
    if (now > session.expiresAt || now - session.lastSeenAt > SESSION_IDLE_MS) {
      sessions.delete(tokenHash);
      return null;
    }
    if (session.uaHash !== getUserAgentHash(req)) {
      return null;
    }
    session.lastSeenAt = now;
    return { session, tokenHash };
  }

  function checkRateLimit(req: Request, res: Response): boolean {
    const ip = getClientIp(req);
    const now = Date.now();
    const entry = loginAttempts.get(ip);
    if (entry && entry.lockedUntil > now) {
      const retrySec = Math.max(1, Math.ceil((entry.lockedUntil - now) / 1000));
      res.setHeader('Retry-After', String(retrySec));
      res.status(429).json({
        error: 'Muitas tentativas seguidas. Aguarde alguns minutos e tente novamente.',
      });
      return false;
    }
    return true;
  }

  function recordFailedAttempt(req: Request): void {
    const ip = getClientIp(req);
    const now = Date.now();
    const existing = loginAttempts.get(ip);
    if (!existing || now - existing.firstAttemptAt > LOGIN_WINDOW_MS) {
      loginAttempts.set(ip, {
        count: 1,
        firstAttemptAt: now,
        lockedUntil: 0,
      });
      return;
    }
    const nextCount = existing.count + 1;
    existing.count = nextCount;
    if (nextCount >= MAX_FAILED_ATTEMPTS) {
      existing.lockedUntil = now + LOGIN_LOCKOUT_MS;
    }
  }

  function clearFailedAttempts(req: Request): void {
    loginAttempts.delete(getClientIp(req));
  }

  function requireCsrf(req: Request, res: Response, next: NextFunction): void {
    if (!validateSameOrigin(req)) {
      res.status(403).json({ error: 'Origem da requisição não autorizada.' });
      return;
    }
    if (req.get('x-requested-with') !== 'XMLHttpRequest') {
      res.status(403).json({ error: 'Cabeçalho de segurança ausente.' });
      return;
    }
    const rawCsrf = req.get('x-csrf-token');
    if (!rawCsrf || !/^[0-9a-f]{64}$/i.test(rawCsrf)) {
      res.status(403).json({ error: 'Token CSRF ausente ou inválido.' });
      return;
    }
    const csrfHash = sha256Hex(rawCsrf);
    const entry = csrfTokens.get(csrfHash);
    if (!entry || Date.now() > entry.expiresAt || entry.uaHash !== getUserAgentHash(req)) {
      if (entry && Date.now() > entry.expiresAt) {
        csrfTokens.delete(csrfHash);
      }
      res.status(403).json({ error: 'Token CSRF expirado ou inválido. Recarregue o painel.' });
      return;
    }
    next();
  }

  function consumeCsrfToken(req: Request): string {
    const rawCsrf = req.get('x-csrf-token');
    if (rawCsrf) {
      csrfTokens.delete(sha256Hex(rawCsrf));
    }
    return issueCsrfToken(req);
  }

  function requireAdminAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
    const resolved = resolveValidSession(req);
    if (!resolved) {
      res.status(401).json({ error: 'Sessão inválida ou expirada. Entre novamente no painel.' });
      return;
    }
    req.adminSession = resolved.session;
    req.adminTokenHash = resolved.tokenHash;
    next();
  }

  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  app.use('/data', (_req, res) => {
    res.status(404).end();
  });

  app.use('/api/admin', (_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });

  app.use('/api', express.json({ limit: '16kb' }));

  app.get('/api/admin/status', (req: Request, res: Response) => {
    const admin = getActiveAdmin();
    const resolved = resolveValidSession(req);
    const csrfToken = issueCsrfToken(req);
    res.json({
      configured: Boolean(admin),
      authenticated: Boolean(resolved && admin),
      username: resolved && admin ? resolved.session.username : undefined,
      envManaged,
      csrfToken,
    });
  });

  app.get('/api/admin/session', requireAdminAuth, (req: AuthenticatedRequest, res: Response) => {
    res.json({
      authenticated: true,
      username: req.adminSession?.username,
      envManaged,
    });
  });

  app.post('/api/admin/setup', requireCsrf, async (req: Request, res: Response) => {
    if (!checkRateLimit(req, res)) {
      return;
    }

    if (setupInProgress || getActiveAdmin()) {
      res.status(409).json({
        error: 'O administrador inicial já foi configurado. Use o login para entrar.',
      });
      return;
    }

    const username = validateUsername(req.body?.username);
    if (!username) {
      res.status(400).json({ error: 'O usuário precisa ter entre 3 e 30 caracteres.' });
      return;
    }

    const password = validatePassword(req.body?.password);
    if (!password) {
      res.status(400).json({ error: 'A senha precisa ter entre 4 e 64 caracteres.' });
      return;
    }

    setupInProgress = true;
    try {
      if (getActiveAdmin()) {
        res.status(409).json({
          error: 'O administrador inicial já foi configurado. Use o login para entrar.',
        });
        return;
      }

      const { salt, hash } = await hashPassword(password);
      const nowIso = new Date().toISOString();
      writeInitialAdminAtomic(storePath, {
        username,
        salt,
        hash,
        createdAt: nowIso,
        updatedAt: nowIso,
      });

      clearFailedAttempts(req);
      const token = issueSessionToken(req, username);
      const csrfToken = consumeCsrfToken(req);
      res.status(201).json({
        ok: true,
        username,
        token,
        csrfToken,
      });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === 'EEXIST') {
        res.status(409).json({
          error: 'O administrador inicial já foi configurado. Use o login para entrar.',
        });
        return;
      }
      res.status(500).json({ error: 'Não foi possível salvar o acesso inicial.' });
    } finally {
      setupInProgress = false;
    }
  });

  app.post('/api/admin/login', requireCsrf, async (req: Request, res: Response) => {
    if (!checkRateLimit(req, res)) {
      return;
    }

    const admin = getActiveAdmin();
    if (!admin) {
      res.status(409).json({
        error: 'Nenhum administrador cadastrado ainda. Crie o primeiro acesso.',
      });
      return;
    }

    const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!username || !password) {
      recordFailedAttempt(req);
      res.status(401).json({ error: 'Usuário ou senha incorretos.' });
      return;
    }

    const userMatches = constantTimeStringEqual(username, admin.username);
    const passMatches = await verifyPassword(password, admin.salt, admin.hash);

    if (!userMatches || !passMatches) {
      recordFailedAttempt(req);
      res.status(401).json({ error: 'Usuário ou senha incorretos.' });
      return;
    }

    clearFailedAttempts(req);
    const token = issueSessionToken(req, admin.username);
    const csrfToken = consumeCsrfToken(req);
    res.json({
      ok: true,
      username: admin.username,
      token,
      csrfToken,
    });
  });

  app.post(
    '/api/admin/credentials',
    requireCsrf,
    requireAdminAuth,
    async (req: AuthenticatedRequest, res: Response) => {
      if (!checkRateLimit(req, res)) {
        return;
      }

      if (envManaged) {
        res.status(409).json({
          error:
            'As credenciais são definidas pelas variáveis de ambiente do servidor (ADMIN_USERNAME e ADMIN_PASSWORD).',
        });
        return;
      }

      const admin = getActiveAdmin();
      if (!admin) {
        res.status(409).json({ error: 'Administrador não configurado.' });
        return;
      }

      const currentPassword =
        typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
      const newUsername = validateUsername(req.body?.username);
      const newPassword = validatePassword(req.body?.newPassword);

      if (!currentPassword) {
        res.status(400).json({ error: 'Informe a senha atual para confirmar a alteração.' });
        return;
      }
      if (!newUsername) {
        res.status(400).json({ error: 'O novo usuário precisa ter entre 3 e 30 caracteres.' });
        return;
      }
      if (!newPassword) {
        res.status(400).json({ error: 'A nova senha precisa ter entre 4 e 64 caracteres.' });
        return;
      }

      const currentOk = await verifyPassword(currentPassword, admin.salt, admin.hash);
      if (!currentOk) {
        recordFailedAttempt(req);
        res.status(401).json({ error: 'Senha atual incorreta.' });
        return;
      }

      clearFailedAttempts(req);
      const { salt, hash } = await hashPassword(newPassword);
      updateStoredAdminAtomic(storePath, {
        username: newUsername,
        salt,
        hash,
        createdAt: admin.createdAt,
        updatedAt: new Date().toISOString(),
      });

      // Invalidate all existing sessions and issue a fresh token only for the current caller
      sessions.clear();
      const token = issueSessionToken(req, newUsername);
      const csrfToken = consumeCsrfToken(req);

      res.json({
        ok: true,
        username: newUsername,
        token,
        csrfToken,
      });
    }
  );

  app.post(
    '/api/admin/logout',
    requireCsrf,
    requireAdminAuth,
    (req: AuthenticatedRequest, res: Response) => {
      if (req.adminTokenHash) {
        sessions.delete(req.adminTokenHash);
      }
      const csrfToken = consumeCsrfToken(req);
      res.json({ ok: true, csrfToken });
    }
  );

  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'Rota da API não encontrada.' });
  });

  const resolveStoreHtmlPath = (): string => {
    const distCandidate = path.resolve(
      __dirname,
      'dist',
      'assets',
      'aistudio',
      'lojinha-shopee_46688816.html'
    );
    const publicCandidate = path.resolve(
      __dirname,
      'public',
      'assets',
      'aistudio',
      'lojinha-shopee_46688816.html'
    );
    if (process.env.NODE_ENV === 'production' && fs.existsSync(distCandidate)) {
      return distCandidate;
    }
    return publicCandidate;
  };

  const serveStoreHtml = (_req: Request, res: Response) => {
    const htmlPath = resolveStoreHtmlPath();
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
    res.sendFile(htmlPath);
  };

  app.get(['/', '/index.html', '/assets/aistudio/lojinha-shopee_46688816.html'], serveStoreHtml);

  const shouldEnableVite =
    options.enableVite !== undefined
      ? options.enableVite
      : process.env.NODE_ENV !== 'production';

  if (shouldEnableVite) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
    }
  }

  return app;
}

const isEntryPoint =
  Boolean(process.argv[1]) && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isEntryPoint) {
  const PORT = Number(process.env.PORT) || 3000;
  createApp()
    .then((app) => {
      app.listen(PORT, '0.0.0.0', () => {
        console.log(`Lojinha Souza server listening on http://0.0.0.0:${PORT}`);
      });
    })
    .catch((err) => {
      console.error('Failed to start server:', err);
      process.exit(1);
    });
}
