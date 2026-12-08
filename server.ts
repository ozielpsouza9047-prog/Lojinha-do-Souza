import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import express from 'express';
import type { Express, NextFunction, Request, Response } from 'express';
import { createClient } from '@supabase/supabase-js';
import type { SupabaseClient } from '@supabase/supabase-js';
import {
  assertNoInlineOrBlobMedia,
  buildInitialImportPreviewPlan,
  extractOriginalHtmlCatalog,
  parseDataUriToBinary,
  sanitizeSlug,
  type InitialImportRuntimeContext,
  type SupabaseTableColumnInfo,
  type SupabaseTableRuntimeState,
} from './src/lib/storeCatalog.ts';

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

interface SupabaseAdminSessionState {
  accessToken: string;
  refreshToken?: string;
  userId: string;
  email: string;
  expiresAt: number;
  isStoreAdmin: boolean;
  adminCheckNote: string;
  discoveredBuckets: Array<{ name: string; public: boolean }>;
}

interface AdminSession {
  username: string;
  createdAt: number;
  lastSeenAt: number;
  expiresAt: number;
  uaHash: string;
  supabaseAuth?: SupabaseAdminSessionState;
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
  storeHtmlPath?: string;
  envUsername?: string;
  envPassword?: string;
  enableVite?: boolean;
  supabaseUrl?: string;
  supabasePublishableKey?: string;
}

export interface SupabaseForeignKeyMeta {
  table: string;
  column: string;
  inferred?: boolean;
}

export interface SupabaseColumnSchema {
  name: string;
  type: string;
  format?: string;
  required: boolean;
  isPrimaryKey?: boolean;
  primaryKeyInferred?: boolean;
  foreignKey?: SupabaseForeignKeyMeta | null;
  description?: string;
}

export interface SupabaseTableSchema {
  name: string;
  columns: SupabaseColumnSchema[];
  schemaSource: 'openapi' | 'sample_row' | 'empty_without_openapi' | 'rls_blocked';
  selectAllowed: boolean;
  rlsStatus: 'public_select_allowed' | 'rls_blocked_or_denied';
  rowCount: number | null;
  readError?: string;
  idKind?: 'uuid' | 'integer' | 'text' | 'unknown';
}

export interface StoreGroupCompatibility {
  groupKey: string;
  groupLabel: string;
  matchingTables: string[];
  status: 'candidate_found' | 'missing_table';
  notes: string;
}

export interface IdCompatibilityFinding {
  table: string;
  idColumn: string | null;
  idType: string;
  compatibleWithStoreTextIds: boolean | null;
  recommendation: string;
}

export interface SupabaseInspectionResult {
  configured: boolean;
  validUrl: boolean;
  reachable: boolean;
  apiKeyAccepted: boolean;
  probeStatus: number | null;
  probeCode?: string;
  openApiStatus: number | null;
  openApiAvailable: boolean;
  tables: SupabaseTableSchema[];
  storeGroupsMapping: StoreGroupCompatibility[];
  idCompatibility: IdCompatibilityFinding[];
  error?: string;
  checkedAt: string;
}

export type StoreDataGroupStatus =
  | 'ready'
  | 'empty'
  | 'rls_denied'
  | 'schema_unconfirmed'
  | 'error'
  | 'not_configured';

export interface StoreDataGroupMeta {
  table: string;
  status: StoreDataGroupStatus;
  count: number | null;
  fallback: boolean;
  httpStatus: number | null;
  errorCode: string | null;
  detectedColumns: string[];
  note: string;
}

export interface StorePlatformDto {
  key: string;
  label?: string;
  color?: string;
  buyLabel?: string;
}

export interface StoreShowcaseDto {
  id: string;
  name: string;
  platform: string;
}

export interface StoreCategoryDto {
  key: string;
  label: string;
}

export interface StoreProductDto {
  id: string;
  store: string;
  cat: string;
  catLabel: string;
  badge: string;
  name: string;
  img: string;
  alt: string;
  rating: string;
  ratingText: string;
  price?: string;
  discount?: string;
  pitch: string;
  specs: string[];
  buy: string;
  buyLabel?: string;
  hidden?: boolean;
}

export interface StoreReelDto {
  id: string;
  productId: string;
  extraIds?: string[];
  title: string;
  video: string;
  duration: number;
  customBuy?: string;
  customName?: string;
  customPrice?: string;
  customImg?: string;
}

export interface StoreBannerDto {
  title: string;
  sub: string;
  img: string;
}

export interface StoreSettingsDto {
  storeName?: string;
  avatarUrl?: string;
  socials?: {
    facebook?: string;
    instagram?: string;
    whatsapp?: string;
    threads?: string;
  };
}

export interface PublicStoreDataResponse {
  ok: boolean;
  configured: boolean;
  checkedAt: string;
  groups: {
    store_settings: StoreDataGroupMeta;
    platforms: StoreDataGroupMeta;
    categories: StoreDataGroupMeta;
    products: StoreDataGroupMeta;
    product_media: StoreDataGroupMeta;
    affiliate_links: StoreDataGroupMeta;
    banners: StoreDataGroupMeta;
  };
  data: {
    storeSettings: StoreSettingsDto | null;
    platforms: Record<string, StorePlatformDto> | null;
    stores: StoreShowcaseDto[] | null;
    categories: StoreCategoryDto[] | null;
    products: StoreProductDto[] | null;
    reels: StoreReelDto[] | null;
    banners: Record<string, StoreBannerDto> | null;
  };
}

function inferSampleColumnMeta(colName: string, val: unknown): SupabaseColumnSchema {
  let type = 'unknown';
  let format: string | undefined;

  if (val === null || val === undefined) {
    type = 'nullable';
  } else if (Array.isArray(val)) {
    type = 'array';
  } else if (typeof val === 'boolean') {
    type = 'boolean';
  } else if (typeof val === 'number') {
    type = Number.isInteger(val) ? 'integer' : 'number';
  } else if (typeof val === 'object') {
    type = 'json';
  } else if (typeof val === 'string') {
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(val)) {
      type = 'string';
      format = 'uuid';
    } else if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(val)) {
      type = 'string';
      format = 'date-time';
    } else if (/^data:image\//i.test(val)) {
      type = 'string';
      format = 'data-uri';
    } else if (/^https?:\/\//i.test(val)) {
      type = 'string';
      format = 'uri';
    } else {
      type = 'string';
    }
  }

  return {
    name: colName,
    type,
    format,
    required: false,
    isPrimaryKey: colName === 'id',
    primaryKeyInferred: colName === 'id',
    foreignKey: null,
  };
}

function inferForeignKeysFromNames(tables: SupabaseTableSchema[]): void {
  const tableSet = new Set(tables.map((t) => t.name.toLowerCase()));
  const guessTarget = (colName: string): string | null => {
    const low = colName.toLowerCase();
    const candidates: string[] = [];
    if (low === 'store' || low === 'store_id' || low === 'vitrine_id' || low === 'loja_id') {
      candidates.push('stores', 'lojas', 'vitrines', 'store', 'loja', 'vitrine');
    } else if (low === 'productid' || low === 'product_id' || low === 'produto_id') {
      candidates.push('products', 'produtos', 'produto');
    } else if (low === 'category_id' || low === 'categoria_id' || low === 'cat') {
      candidates.push('categories', 'categorias', 'categoria');
    } else if (low === 'platform_id' || low === 'plataforma_id') {
      candidates.push('platforms', 'plataformas', 'plataforma');
    } else if (low.endsWith('_id')) {
      const stem = low.slice(0, -3);
      candidates.push(stem, `${stem}s`, `${stem}es`);
    }
    for (const c of candidates) {
      if (tableSet.has(c)) return c;
    }
    return null;
  };

  for (const tbl of tables) {
    for (const col of tbl.columns) {
      if (col.foreignKey) continue;
      const target = guessTarget(col.name);
      if (target && target !== tbl.name.toLowerCase()) {
        col.foreignKey = { table: target, column: 'id', inferred: true };
      }
    }
  }
}

function detectTableIdKind(tbl: SupabaseTableSchema): 'uuid' | 'integer' | 'text' | 'unknown' {
  const idCol = tbl.columns.find((c) => c.name === 'id' || c.isPrimaryKey);
  if (!idCol) return 'unknown';
  if (idCol.format === 'uuid') return 'uuid';
  if (idCol.type === 'integer' || idCol.format === 'int4' || idCol.format === 'int8' || idCol.format === 'bigint') {
    return 'integer';
  }
  if (idCol.type === 'string' || idCol.type === 'text') return 'text';
  return 'unknown';
}

function buildStoreCompatibility(tables: SupabaseTableSchema[]): {
  storeGroupsMapping: StoreGroupCompatibility[];
  idCompatibility: IdCompatibilityFinding[];
} {
  const names = tables.map((t) => t.name);
  const matchNames = (patterns: RegExp[]): string[] =>
    names.filter((n) => patterns.some((rx) => rx.test(n)));

  const groupSpecs: Array<{ groupKey: string; groupLabel: string; patterns: RegExp[] }> = [
    { groupKey: 'products', groupLabel: '1. Produtos (14 iniciais + novos + ocultos + links de afiliado)', patterns: [/^produtos?$/i, /^products?$/i, /^loja_produtos$/i, /^store_products$/i] },
    { groupKey: 'categories', groupLabel: '2. Categorias (6 fixas da loja)', patterns: [/^categorias?$/i, /^categories?$/i, /^loja_categorias$/i, /^store_categories$/i] },
    { groupKey: 'stores', groupLabel: '3. Vitrines e Plataformas (3 vitrines / 5 plataformas)', patterns: [/^vitrines?$/i, /^lojas?$/i, /^stores?$/i, /^plataformas?$/i, /^platforms?$/i, /^loja_vitrines$/i, /^store_platforms$/i] },
    { groupKey: 'banners', groupLabel: '4. Banners por vitrine', patterns: [/^banners?$/i, /^loja_banners$/i, /^store_banners$/i, /^vitrine_banners$/i] },
    { groupKey: 'reels', groupLabel: '5. Vídeos e Reels (5 iniciais + novos)', patterns: [/^reels?$/i, /^videos?$/i, /^loja_videos$/i, /^store_videos$/i, /^videos_reels$/i] },
    { groupKey: 'socials', groupLabel: '6. Redes sociais (4 links)', patterns: [/^redes_sociais$/i, /^redes$/i, /^socials?$/i, /^social_links$/i] },
    { groupKey: 'store_config', groupLabel: '7. Perfil e configurações da loja (nome e avatar)', patterns: [/^store_config$/i, /^store_settings$/i, /^store_profile$/i, /^configuracoes$/i, /^configuracao$/i, /^config$/i, /^settings$/i, /^loja_config$/i, /^perfis$/i, /^profiles?$/i] },
    { groupKey: 'click_stats', groupLabel: '8. Estatísticas de cliques', patterns: [/^click_stats$/i, /^clicks?$/i, /^cliques?$/i, /^cliques_produtos$/i, /^product_clicks$/i, /^estatisticas$/i] },
  ];

  const storeGroupsMapping: StoreGroupCompatibility[] = groupSpecs.map((spec) => {
    const matched = matchNames(spec.patterns);
    return {
      groupKey: spec.groupKey,
      groupLabel: spec.groupLabel,
      matchingTables: matched,
      status: matched.length > 0 ? 'candidate_found' : 'missing_table',
      notes:
        matched.length > 0
          ? `Tabela(s) compatível(is) encontrada(s): ${matched.join(', ')}. Conferir colunas e RLS antes de migrar.`
          : 'Nenhuma tabela encontrada com esse domínio entre as detectadas.',
    };
  });

  const idCompatibility: IdCompatibilityFinding[] = tables.map((tbl) => {
    const idCol = tbl.columns.find((c) => c.name === 'id' || c.isPrimaryKey) || null;
    const idKind = detectTableIdKind(tbl);
    tbl.idKind = idKind;

    if (!idCol) {
      return {
        table: tbl.name,
        idColumn: null,
        idType: tbl.schemaSource === 'empty_without_openapi'
          ? 'indisponível (tabela vazia com OpenAPI restrito)'
          : tbl.schemaSource === 'rls_blocked'
            ? 'indisponível (leitura bloqueada por RLS)'
            : 'não identificado',
        compatibleWithStoreTextIds: null,
        recommendation:
          'Conferir no SQL/Painel do Supabase o tipo da coluna id (uuid/bigint vs text) e se existe coluna textual (slug/codigo/external_id) para os IDs da loja ("blusa", "loja-shopee", "r-blusa", "casa").',
      };
    }

    const idType = idCol.format ? `${idCol.type} (${idCol.format})` : idCol.type;
    if (idKind === 'uuid' || idKind === 'integer') {
      const altSlugCol = tbl.columns.find((c) =>
        ['slug', 'external_id', 'codigo', 'code', 'key', 'store_key', 'item_id'].includes(c.name.toLowerCase())
      );
      return {
        table: tbl.name,
        idColumn: idCol.name,
        idType,
        compatibleWithStoreTextIds: false,
        recommendation: altSlugCol
          ? `Incompatível gravar IDs textuais da loja diretamente em "${idCol.name}" (${idType}); utilizar a coluna "${altSlugCol.name}" para mapear os IDs da loja.`
          : `Incompatível gravar IDs textuais ("blusa", "loja-shopee", "r-blusa", "casa") diretamente em "${idCol.name}" (${idType}). Necessário mapeamento ou coluna textual auxiliar (sem alterar o banco sem autorização).`,
      };
    }

    if (idKind === 'text') {
      return {
        table: tbl.name,
        idColumn: idCol.name,
        idType,
        compatibleWithStoreTextIds: true,
        recommendation: `Compatível com os IDs textuais da loja ("blusa", "loja-shopee", "r-blusa", "casa").`,
      };
    }

    return {
      table: tbl.name,
      idColumn: idCol.name,
      idType,
      compatibleWithStoreTextIds: null,
      recommendation: 'Tipo do identificador nulo ou indeterminado na amostra atual; confirmar no SQL do Supabase.',
    };
  });

  return { storeGroupsMapping, idCompatibility };
}

function normalizeSupabaseUrl(raw: string): string | null {
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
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

  const envSupabaseUrlRaw =
    options.supabaseUrl !== undefined ? options.supabaseUrl : (process.env.SUPABASE_URL || '');
  const envSupabaseKeyRaw =
    options.supabasePublishableKey !== undefined
      ? options.supabasePublishableKey
      : (process.env.SUPABASE_PUBLISHABLE_KEY || '');
  const supabaseUrl = normalizeSupabaseUrl(envSupabaseUrlRaw);
  const supabasePublishableKey = envSupabaseKeyRaw.trim();
  const supabaseConfigured = Boolean(supabaseUrl && supabasePublishableKey);
  const supabaseClient: SupabaseClient | null =
    supabaseUrl && supabasePublishableKey
      ? createClient(supabaseUrl, supabasePublishableKey, {
          auth: {
            persistSession: false,
            autoRefreshToken: false,
            detectSessionInUrl: false,
          },
        })
      : null;

  let cachedHealth: { expiresAt: number; payload: Record<string, unknown> } | null = null;
  let cachedStoreData: { expiresAt: number; payload: PublicStoreDataResponse } | null = null;

  const resolveStoreHtmlPath = (): string => {
    if (options.storeHtmlPath) {
      return options.storeHtmlPath;
    }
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

  function createAuthedSupabaseClient(accessToken: string): SupabaseClient | null {
    if (!supabaseUrl || !supabasePublishableKey || !accessToken) {
      return null;
    }
    return createClient(supabaseUrl, supabasePublishableKey, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
        detectSessionInUrl: false,
      },
      global: {
        headers: {
          Authorization: `Bearer ${accessToken}`,
        },
      },
    });
  }

  async function fetchOpenApiDefinitionsWithAuth(
    accessToken?: string
  ): Promise<{ available: boolean; defs: Record<string, { required?: string[]; properties?: Record<string, { type?: string; format?: string; description?: string }> }> }> {
    if (!supabaseUrl || !supabasePublishableKey) {
      return { available: false, defs: {} };
    }
    try {
      const restHeaders: Record<string, string> = {
        apikey: supabasePublishableKey,
        Accept: 'application/openapi+json, application/json',
      };
      if (accessToken) {
        restHeaders.Authorization = `Bearer ${accessToken}`;
      } else {
        const isNewPublishableFormat =
          supabasePublishableKey.startsWith('sb_publishable_') ||
          supabasePublishableKey.startsWith('sb_secret_');
        if (!isNewPublishableFormat) {
          restHeaders.Authorization = `Bearer ${supabasePublishableKey}`;
        }
      }
      const res = await fetch(`${supabaseUrl}/rest/v1/`, {
        method: 'GET',
        headers: restHeaders,
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) {
        return { available: false, defs: {} };
      }
      const spec = (await res.json()) as {
        definitions?: Record<string, { required?: string[]; properties?: Record<string, { type?: string; format?: string; description?: string }> }>;
        components?: { schemas?: Record<string, { required?: string[]; properties?: Record<string, { type?: string; format?: string; description?: string }> }> };
      };
      return { available: true, defs: spec.definitions || spec.components?.schemas || {} };
    } catch {
      return { available: false, defs: {} };
    }
  }

  async function verifySupabaseAdminSession(
    accessToken: string,
    expiresAt: number,
    refreshToken?: string
  ): Promise<SupabaseAdminSessionState | null> {
    const authedClient = createAuthedSupabaseClient(accessToken);
    if (!authedClient) return null;

    const userRes = await authedClient.auth.getUser(accessToken);
    const user = userRes.data?.user;
    if (userRes.error || !user) {
      return null;
    }

    let isStoreAdmin = false;
    let adminCheckNote = 'Verificação administrativa pendente.';
    try {
      const profileRes = await authedClient
        .from('admin_profiles')
        .select('*')
        .limit(20)
        .abortSignal(AbortSignal.timeout(5000));

      if (profileRes.error) {
        adminCheckNote = `admin_profiles inacessível para este usuário (${profileRes.error.code || profileRes.status || 'erro'}).`;
      } else {
        const rows = Array.isArray(profileRes.data)
          ? (profileRes.data as Array<Record<string, unknown>>)
          : [];
        const matched = rows.some((r) => {
          const rowUserId = String(r.user_id || r.auth_user_id || r.id || '');
          const activeFlag = r.is_active === undefined ? true : Boolean(r.is_active);
          return activeFlag && rowUserId === user.id;
        });
        if (matched) {
          isStoreAdmin = true;
          adminCheckNote = 'Administrador verificado em admin_profiles com sessão Supabase Auth.';
        } else {
          adminCheckNote =
            'Usuário autenticado no Supabase Auth, mas sem registro ativo correspondente em admin_profiles.';
        }
      }
    } catch {
      adminCheckNote = 'Timeout ao verificar autorização administrativa em admin_profiles.';
    }

    let discoveredBuckets: Array<{ name: string; public: boolean }> = [];
    try {
      const bucketsRes = await authedClient.storage.listBuckets();
      if (!bucketsRes.error && Array.isArray(bucketsRes.data)) {
        discoveredBuckets = bucketsRes.data.map((b) => ({
          name: String(b.name || b.id || ''),
          public: Boolean(b.public),
        }));
      }
    } catch {
      discoveredBuckets = [];
    }

    return {
      accessToken,
      refreshToken,
      userId: user.id,
      email: user.email || '',
      expiresAt,
      isStoreAdmin,
      adminCheckNote,
      discoveredBuckets,
    };
  }

  async function collectImportRuntimeContext(
    supabaseAuth?: SupabaseAdminSessionState
  ): Promise<InitialImportRuntimeContext> {
    const activeClient =
      supabaseAuth && Date.now() < supabaseAuth.expiresAt
        ? createAuthedSupabaseClient(supabaseAuth.accessToken)
        : supabaseClient;

    const openApi = await fetchOpenApiDefinitionsWithAuth(
      supabaseAuth && Date.now() < supabaseAuth.expiresAt ? supabaseAuth.accessToken : undefined
    );

    const targetTables = [
      'platforms',
      'categories',
      'products',
      'product_media',
      'affiliate_links',
      'store_settings',
      'banners',
    ];

    const tableStates: Record<string, SupabaseTableRuntimeState> = {};

    if (activeClient) {
      await Promise.all(
        targetTables.map(async (tableName) => {
          let columns: SupabaseTableColumnInfo[] = [];
          const def = openApi.defs[tableName];
          if (def?.properties) {
            const reqSet = new Set(Array.isArray(def.required) ? def.required : []);
            columns = Object.entries(def.properties).map(([colName, colMeta]) => {
              const desc = typeof colMeta?.description === 'string' ? colMeta.description : undefined;
              const isPrimaryKey = Boolean(desc && desc.includes('<pk/>'));
              const fkMatch = desc?.match(/<fk\s+table=['"]([^'"]+)['"]\s+column=['"]([^'"]+)['"]\s*\/>/);
              return {
                name: colName,
                type: typeof colMeta?.type === 'string' ? colMeta.type : 'unknown',
                format: typeof colMeta?.format === 'string' ? colMeta.format : undefined,
                required: reqSet.has(colName),
                isPrimaryKey,
                foreignKey: fkMatch ? { table: fkMatch[1], column: fkMatch[2] } : null,
              };
            });
          }

          try {
            const res = await activeClient
              .from(tableName)
              .select('*', { count: 'exact' })
              .limit(500)
              .abortSignal(AbortSignal.timeout(5000));

            if (res.error) {
              tableStates[tableName] = {
                rowCount: null,
                columns,
                existingSlugs: [],
                uuidBySlug: {},
                selectAllowed: false,
              };
              return;
            }

            const rows = Array.isArray(res.data) ? (res.data as Array<Record<string, unknown>>) : [];
            if (columns.length === 0 && rows.length > 0) {
              columns = Object.entries(rows[0] || {}).map(([colName, val]) => {
                const inferred = inferSampleColumnMeta(colName, val);
                return {
                  name: inferred.name,
                  type: inferred.type,
                  format: inferred.format,
                  required: inferred.required,
                  isPrimaryKey: inferred.isPrimaryKey,
                  foreignKey: inferred.foreignKey || null,
                };
              });
            }

            const existingSlugs: string[] = [];
            const uuidBySlug: Record<string, string> = {};
            for (const row of rows) {
              const rawSlug = row.slug ?? row.key ?? row.code ?? row.external_id;
              if (typeof rawSlug === 'string' && rawSlug.trim()) {
                const s = sanitizeSlug(rawSlug);
                existingSlugs.push(s);
                if (typeof row.id === 'string' && row.id.trim()) {
                  uuidBySlug[s] = row.id.trim();
                }
              }
            }

            tableStates[tableName] = {
              rowCount: typeof res.count === 'number' ? res.count : rows.length,
              columns,
              existingSlugs,
              uuidBySlug,
              selectAllowed: true,
            };
          } catch {
            tableStates[tableName] = {
              rowCount: null,
              columns,
              existingSlugs: [],
              uuidBySlug: {},
              selectAllowed: false,
            };
          }
        })
      );
    }

    const authConnected = Boolean(supabaseAuth && Date.now() < supabaseAuth.expiresAt);
    return {
      supabaseConfigured,
      supabaseAuthConnected: authConnected,
      supabaseAdminVerified: Boolean(authConnected && supabaseAuth?.isStoreAdmin),
      supabaseAuthEmail: authConnected ? supabaseAuth?.email || null : null,
      openApiAvailable: openApi.available,
      discoveredBuckets: authConnected ? supabaseAuth?.discoveredBuckets || [] : [],
      tableStates,
    };
  }

  interface PublicTableReadOutcome {
    table: string;
    rows: Record<string, unknown>[];
    count: number | null;
    status: 'ok' | 'empty' | 'rls_denied' | 'error' | 'not_configured';
    httpStatus: number | null;
    errorCode: string | null;
    detectedColumns: string[];
    note: string;
  }

  async function readPublicTableReadOnly(tableName: string): Promise<PublicTableReadOutcome> {
    if (!supabaseConfigured || !supabaseClient) {
      return {
        table: tableName,
        rows: [],
        count: null,
        status: 'not_configured',
        httpStatus: null,
        errorCode: null,
        detectedColumns: [],
        note: 'Supabase não configurado no servidor; mantendo fallback do HTML.',
      };
    }

    try {
      const res = await supabaseClient
        .from(tableName)
        .select('*', { count: 'exact' })
        .limit(500)
        .abortSignal(AbortSignal.timeout(5000));

      const httpStatus = typeof res.status === 'number' ? res.status : null;
      if (res.error) {
        const rawCode = typeof res.error.code === 'string' ? res.error.code.trim() : '';
        const errorCode = /^[A-Za-z0-9_]{1,20}$/.test(rawCode) ? rawCode : null;
        const msg = (res.error.message || '').toLowerCase();
        const isRlsOrAuth =
          httpStatus === 401 ||
          httpStatus === 403 ||
          rawCode === '42501' ||
          msg.includes('permission denied') ||
          msg.includes('row-level security');
        return {
          table: tableName,
          rows: [],
          count: null,
          status: isRlsOrAuth ? 'rls_denied' : 'error',
          httpStatus,
          errorCode,
          detectedColumns: [],
          note: isRlsOrAuth
            ? 'Leitura pública bloqueada pela política RLS atual; mantendo fallback do HTML.'
            : 'Falha ao consultar tabela pública; mantendo fallback do HTML.',
        };
      }

      const rows = Array.isArray(res.data) ? (res.data as Record<string, unknown>[]) : [];
      const totalCount = typeof res.count === 'number' ? res.count : rows.length;
      if (rows.length === 0) {
        return {
          table: tableName,
          rows: [],
          count: totalCount,
          status: 'empty',
          httpStatus,
          errorCode: null,
          detectedColumns: [],
          note: 'Tabela vazia no Supabase; mantendo fallback do HTML.',
        };
      }

      const detectedColumns = Object.keys(rows[0] || {});
      return {
        table: tableName,
        rows,
        count: totalCount,
        status: 'ok',
        httpStatus,
        errorCode: null,
        detectedColumns,
        note: 'Registros públicos lidos; aguardando validação de colunas para mapeamento.',
      };
    } catch {
      return {
        table: tableName,
        rows: [],
        count: null,
        status: 'error',
        httpStatus: null,
        errorCode: 'TIMEOUT_OR_NETWORK',
        detectedColumns: [],
        note: 'Timeout ou falha de rede na consulta pública; mantendo fallback do HTML.',
      };
    }
  }

  function adaptStoreGroupMeta(outcome: PublicTableReadOutcome): StoreDataGroupMeta {
    if (outcome.status === 'ok') {
      return {
        table: outcome.table,
        status: 'schema_unconfirmed',
        count: outcome.count,
        fallback: true,
        httpStatus: outcome.httpStatus,
        errorCode: outcome.errorCode,
        detectedColumns: outcome.detectedColumns,
        note: 'Tabela retornou registros, mas as colunas exatas ainda não foram confirmadas para adaptação segura; mantendo fallback do HTML.',
      };
    }
    return {
      table: outcome.table,
      status: outcome.status,
      count: outcome.count,
      fallback: true,
      httpStatus: outcome.httpStatus,
      errorCode: outcome.errorCode,
      detectedColumns: outcome.detectedColumns,
      note: outcome.note,
    };
  }

  async function readPublicStoreData(): Promise<PublicStoreDataResponse> {
    const checkedAt = new Date().toISOString();
    const tableNames = [
      'store_settings',
      'platforms',
      'categories',
      'products',
      'product_media',
      'affiliate_links',
      'banners',
    ] as const;

    const settled = await Promise.allSettled(tableNames.map((t) => readPublicTableReadOnly(t)));
    const byTable: Record<string, PublicTableReadOutcome> = {};
    tableNames.forEach((name, idx) => {
      const item = settled[idx];
      if (item && item.status === 'fulfilled') {
        byTable[name] = item.value;
      } else {
        byTable[name] = {
          table: name,
          rows: [],
          count: null,
          status: 'error',
          httpStatus: null,
          errorCode: 'UNEXPECTED',
          detectedColumns: [],
          note: 'Erro inesperado na consulta; mantendo fallback do HTML.',
        };
      }
    });

    return {
      ok: true,
      configured: supabaseConfigured,
      checkedAt,
      groups: {
        store_settings: adaptStoreGroupMeta(byTable.store_settings),
        platforms: adaptStoreGroupMeta(byTable.platforms),
        categories: adaptStoreGroupMeta(byTable.categories),
        products: adaptStoreGroupMeta(byTable.products),
        product_media: adaptStoreGroupMeta(byTable.product_media),
        affiliate_links: adaptStoreGroupMeta(byTable.affiliate_links),
        banners: adaptStoreGroupMeta(byTable.banners),
      },
      data: {
        storeSettings: null,
        platforms: null,
        stores: null,
        categories: null,
        products: null,
        reels: null,
        banners: null,
      },
    };
  }

  async function inspectSupabaseReadOnly(): Promise<SupabaseInspectionResult> {
    const checkedAt = new Date().toISOString();
    if (!envSupabaseUrlRaw.trim() || !supabasePublishableKey) {
      return {
        configured: false,
        validUrl: Boolean(supabaseUrl),
        reachable: false,
        apiKeyAccepted: false,
        probeStatus: null,
        openApiStatus: null,
        openApiAvailable: false,
        tables: [],
        storeGroupsMapping: [],
        idCompatibility: [],
        error: 'SUPABASE_URL e/ou SUPABASE_PUBLISHABLE_KEY não estão configuradas no ambiente do servidor.',
        checkedAt,
      };
    }

    if (!supabaseUrl || !supabaseClient) {
      return {
        configured: false,
        validUrl: false,
        reachable: false,
        apiKeyAccepted: false,
        probeStatus: null,
        openApiStatus: null,
        openApiAvailable: false,
        tables: [],
        storeGroupsMapping: [],
        idCompatibility: [],
        error: 'SUPABASE_URL inválida no ambiente do servidor.',
        checkedAt,
      };
    }

    try {
      const probeRes = await supabaseClient
        .from('__lojinha_probe_nonexistent__')
        .select('*', { count: 'exact' })
        .limit(0);
      const probeStatus = typeof probeRes.status === 'number' ? probeRes.status : null;
      const probeCode = probeRes.error?.code || '';
      const probeMsg = (probeRes.error?.message || '').toLowerCase();
      const apiKeyAccepted =
        probeStatus === 404 ||
        probeCode === 'PGRST205' ||
        probeCode === '42P01' ||
        (probeStatus !== 401 && !probeMsg.includes('invalid api key') && !probeMsg.includes('no api key'));

      const restUrl = `${supabaseUrl}/rest/v1/`;
      const isNewPublishableFormat =
        supabasePublishableKey.startsWith('sb_publishable_') ||
        supabasePublishableKey.startsWith('sb_secret_');
      const restHeaders: Record<string, string> = {
        apikey: supabasePublishableKey,
        Accept: 'application/openapi+json, application/json',
      };
      if (!isNewPublishableFormat) {
        restHeaders.Authorization = `Bearer ${supabasePublishableKey}`;
      }

      const response = await fetch(restUrl, {
        method: 'GET',
        headers: restHeaders,
        signal: AbortSignal.timeout(8000),
      });

      if (!response.ok) {
        let tables: SupabaseTableSchema[] = [];
        if (apiKeyAccepted) {
          const candidateTables = [
            'products', 'produtos', 'produto', 'store_products', 'loja_produtos',
            'categories', 'categorias', 'categoria', 'store_categories', 'loja_categorias',
            'stores', 'lojas', 'loja', 'vitrines', 'vitrine', 'loja_vitrines',
            'platforms', 'plataformas', 'plataforma', 'store_platforms',
            'banners', 'banner', 'loja_banners', 'store_banners', 'vitrine_banners',
            'reels', 'reel', 'videos', 'video', 'loja_videos', 'store_videos', 'videos_reels',
            'socials', 'social_links', 'redes_sociais', 'redes', 'social',
            'store_config', 'store_settings', 'store_profile', 'settings', 'configuracoes', 'configuracao', 'config', 'loja_config',
            'click_stats', 'clicks', 'cliques', 'cliques_produtos', 'product_clicks', 'estatisticas',
            'affiliate_links', 'links', 'profiles', 'perfis', 'admins', 'users',
          ];
          const probed = await Promise.all(
            candidateTables.map(async (tableName): Promise<SupabaseTableSchema | null> => {
              const tblRes = await supabaseClient
                .from(tableName)
                .select('*', { count: 'exact' })
                .limit(1);
              const tblCode = tblRes.error?.code || '';
              if (tblRes.status === 404 || tblCode === 'PGRST205' || tblCode === '42P01') {
                return null;
              }
              let columns: SupabaseColumnSchema[] = [];
              const selectAllowed = !tblRes.error;
              const rowCount = selectAllowed && typeof tblRes.count === 'number' ? tblRes.count : null;
              let schemaSource: SupabaseTableSchema['schemaSource'] = selectAllowed
                ? 'empty_without_openapi'
                : 'rls_blocked';
              if (selectAllowed && Array.isArray(tblRes.data) && tblRes.data.length > 0) {
                const sample = tblRes.data[0] as Record<string, unknown>;
                columns = Object.entries(sample).map(([colName, val]) => inferSampleColumnMeta(colName, val));
                schemaSource = 'sample_row';
              }
              return {
                name: tableName,
                columns,
                schemaSource,
                selectAllowed,
                rlsStatus: selectAllowed ? 'public_select_allowed' : 'rls_blocked_or_denied',
                rowCount,
                readError: tblRes.error ? tblRes.error.message : undefined,
              };
            })
          );
          tables = probed.filter((t): t is SupabaseTableSchema => t !== null);
          inferForeignKeysFromNames(tables);
        }

        const { storeGroupsMapping, idCompatibility } = buildStoreCompatibility(tables);
        return {
          configured: true,
          validUrl: true,
          reachable: response.status < 500 || apiKeyAccepted,
          apiKeyAccepted,
          probeStatus,
          probeCode: probeCode || undefined,
          openApiStatus: response.status,
          openApiAvailable: false,
          tables,
          storeGroupsMapping,
          idCompatibility,
          error: !apiKeyAccepted
            ? `Chave recusada pelo Supabase (HTTP ${probeStatus ?? response.status}).`
            : `OpenAPI desabilitado ou restrito no Supabase (HTTP ${response.status}).`,
          checkedAt,
        };
      }

      const spec = (await response.json()) as {
        definitions?: Record<
          string,
          {
            required?: string[];
            properties?: Record<
              string,
              { type?: string; format?: string; description?: string }
            >;
          }
        >;
        components?: {
          schemas?: Record<
            string,
            {
              required?: string[];
              properties?: Record<
                string,
                { type?: string; format?: string; description?: string }
              >;
            }
          >;
        };
      };

      const rawDefs = spec.definitions || spec.components?.schemas || {};
      const tableNames = Object.keys(rawDefs).slice(0, 40);
      const tables: SupabaseTableSchema[] = [];

      for (const tableName of tableNames) {
        if (!/^[a-zA-Z0-9_]+$/.test(tableName)) {
          continue;
        }
        const def = rawDefs[tableName] || {};
        const reqSet = new Set(Array.isArray(def.required) ? def.required : []);
        const props = def.properties || {};
        const columns: SupabaseColumnSchema[] = Object.entries(props).map(([colName, colMeta]) => {
          const desc = typeof colMeta?.description === 'string' ? colMeta.description : undefined;
          const isPrimaryKey = Boolean(desc && desc.includes('<pk/>'));
          const fkMatch = desc?.match(/<fk\s+table=['"]([^'"]+)['"]\s+column=['"]([^'"]+)['"]\s*\/>/);
          return {
            name: colName,
            type: typeof colMeta?.type === 'string' ? colMeta.type : 'unknown',
            format: typeof colMeta?.format === 'string' ? colMeta.format : undefined,
            required: reqSet.has(colName),
            isPrimaryKey,
            foreignKey: fkMatch ? { table: fkMatch[1], column: fkMatch[2] } : null,
            description: desc,
          };
        });

        const { count, error } = await supabaseClient
          .from(tableName)
          .select('*', { count: 'exact' })
          .limit(0);

        const selectAllowed = !error;
        tables.push({
          name: tableName,
          columns,
          schemaSource: 'openapi',
          selectAllowed,
          rlsStatus: selectAllowed ? 'public_select_allowed' : 'rls_blocked_or_denied',
          rowCount: selectAllowed && typeof count === 'number' ? count : null,
          readError: error ? error.message : undefined,
        });
      }

      inferForeignKeysFromNames(tables);
      const { storeGroupsMapping, idCompatibility } = buildStoreCompatibility(tables);
      return {
        configured: true,
        validUrl: true,
        reachable: true,
        apiKeyAccepted: true,
        probeStatus,
        probeCode: probeCode || undefined,
        openApiStatus: response.status,
        openApiAvailable: true,
        tables,
        storeGroupsMapping,
        idCompatibility,
        checkedAt,
      };
    } catch (err) {
      return {
        configured: true,
        validUrl: true,
        reachable: false,
        apiKeyAccepted: false,
        probeStatus: null,
        openApiStatus: null,
        openApiAvailable: false,
        tables: [],
        storeGroupsMapping: [],
        idCompatibility: [],
        error: err instanceof Error ? err.message : 'Falha de rede ao consultar o Supabase.',
        checkedAt,
      };
    }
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

  const jsonSmall = express.json({ limit: '16kb' });
  const jsonMediaUpload = express.json({ limit: '12mb' });
  app.use('/api', (req: Request, res: Response, next: NextFunction) => {
    if (req.path === '/admin/supabase/upload-media' && req.method === 'POST') {
      jsonMediaUpload(req, res, next);
      return;
    }
    jsonSmall(req, res, next);
  });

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

  app.get('/api/supabase/health', async (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('X-Content-Type-Options', 'nosniff');

    const now = Date.now();
    if (cachedHealth && now < cachedHealth.expiresAt) {
      res.json(cachedHealth.payload);
      return;
    }

    const result = await inspectSupabaseReadOnly();
    const payload = {
      configured: supabaseConfigured,
      validUrl: result.validUrl,
      reachable: result.reachable,
      apiKeyAccepted: result.apiKeyAccepted,
      probeStatus: result.probeStatus,
      probeCode: result.probeCode || null,
      openApiStatus: result.openApiStatus,
      openApiAvailable: result.openApiAvailable,
      tableCount: result.tables.length,
      checkedAt: result.checkedAt,
    };
    cachedHealth = { expiresAt: now + 15_000, payload };
    res.json(payload);
  });

  app.get('/api/store/data', async (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('X-Content-Type-Options', 'nosniff');

    const now = Date.now();
    if (cachedStoreData && now < cachedStoreData.expiresAt) {
      res.json(cachedStoreData.payload);
      return;
    }

    const payload = await readPublicStoreData();
    cachedStoreData = { expiresAt: now + 15_000, payload };
    res.json(payload);
  });

  app.get(
    '/api/admin/supabase/schema',
    requireAdminAuth,
    async (_req: AuthenticatedRequest, res: Response) => {
      const result = await inspectSupabaseReadOnly();
      res.json(result);
    }
  );

  app.get(
    '/api/admin/supabase/session',
    requireAdminAuth,
    async (req: AuthenticatedRequest, res: Response) => {
      let supa = req.adminSession?.supabaseAuth;
      if (supa && supabaseConfigured && supabaseClient && supa.refreshToken && Date.now() >= supa.expiresAt - 5 * 60 * 1000) {
        try {
          const refreshRes = await supabaseClient.auth.refreshSession({ refresh_token: supa.refreshToken });
          if (refreshRes.data?.session?.access_token) {
            const nextSession = refreshRes.data.session;
            const newExpires = nextSession.expires_at ? nextSession.expires_at * 1000 : Date.now() + 55 * 60 * 1000;
            const updatedState = await verifySupabaseAdminSession(nextSession.access_token, newExpires, nextSession.refresh_token);
            if (updatedState && req.adminSession) {
              req.adminSession.supabaseAuth = updatedState;
              supa = updatedState;
            }
          }
        } catch {
          // ignore refresh error, fallback to current status
        }
      }
      const connected = Boolean(supa && Date.now() < supa.expiresAt);
      if (supa && !connected && req.adminSession) {
        delete req.adminSession.supabaseAuth;
      }
      res.json({
        configured: supabaseConfigured,
        connected,
        email: connected ? supa?.email : null,
        userId: connected ? supa?.userId : null,
        isStoreAdmin: connected ? Boolean(supa?.isStoreAdmin) : false,
        adminCheckNote: connected
          ? supa?.adminCheckNote
          : 'Nenhuma sessão Supabase Auth ativa nesta sessão administrativa.',
        discoveredBuckets: connected ? supa?.discoveredBuckets || [] : [],
        expiresAt: connected ? new Date(supa!.expiresAt).toISOString() : null,
      });
    }
  );

  app.post(
    '/api/admin/supabase/session',
    requireCsrf,
    requireAdminAuth,
    async (req: AuthenticatedRequest, res: Response) => {
      if (!checkRateLimit(req, res)) {
        return;
      }
      if (!supabaseConfigured || !supabaseClient) {
        res.status(503).json({
          error: 'Supabase não configurado no ambiente do servidor.',
        });
        return;
      }

      const email = typeof req.body?.email === 'string' ? req.body.email.trim() : '';
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      if (!email || !password || email.length > 160 || password.length > 200) {
        res.status(400).json({ error: 'Informe e-mail e senha da conta administrativa do Supabase Auth.' });
        return;
      }

      try {
        const authRes = await supabaseClient.auth.signInWithPassword({ email, password });
        if (authRes.error || !authRes.data?.session?.access_token) {
          recordFailedAttempt(req);
          res.status(401).json({
            error: authRes.error?.message || 'Credenciais recusadas pelo Supabase Auth.',
          });
          return;
        }

        const supaSession = authRes.data.session;
        const expiresAt = supaSession.expires_at
          ? supaSession.expires_at * 1000
          : Date.now() + 55 * 60 * 1000;
        const verifiedState = await verifySupabaseAdminSession(supaSession.access_token, expiresAt, supaSession.refresh_token);
        if (!verifiedState) {
          res.status(401).json({ error: 'Não foi possível validar o token emitido pelo Supabase Auth.' });
          return;
        }

        clearFailedAttempts(req);
        if (req.adminSession) {
          req.adminSession.supabaseAuth = verifiedState;
        }
        const csrfToken = consumeCsrfToken(req);
        res.json({
          ok: true,
          connected: true,
          email: verifiedState.email,
          userId: verifiedState.userId,
          isStoreAdmin: verifiedState.isStoreAdmin,
          adminCheckNote: verifiedState.adminCheckNote,
          discoveredBuckets: verifiedState.discoveredBuckets,
          expiresAt: new Date(verifiedState.expiresAt).toISOString(),
          csrfToken,
        });
      } catch {
        res.status(502).json({ error: 'Falha ao autenticar com o Supabase Auth.' });
      }
    }
  );

  app.post(
    '/api/admin/supabase/logout',
    requireCsrf,
    requireAdminAuth,
    (req: AuthenticatedRequest, res: Response) => {
      if (req.adminSession?.supabaseAuth) {
        delete req.adminSession.supabaseAuth;
      }
      const csrfToken = consumeCsrfToken(req);
      res.json({ ok: true, connected: false, csrfToken });
    }
  );

  app.get(
    '/api/admin/supabase/import-preview',
    requireAdminAuth,
    async (req: AuthenticatedRequest, res: Response) => {
      try {
        const htmlPath = resolveStoreHtmlPath();
        const catalog = extractOriginalHtmlCatalog(htmlPath);
        const runtimeCtx = await collectImportRuntimeContext(req.adminSession?.supabaseAuth);
        const preview = buildInitialImportPreviewPlan(catalog, runtimeCtx);
        res.json(preview);
      } catch (err) {
        res.status(500).json({
          error:
            err instanceof Error
              ? err.message
              : 'Não foi possível montar a prévia do catálogo original.',
        });
      }
    }
  );

  app.post(
    '/api/admin/supabase/upload-media',
    requireCsrf,
    requireAdminAuth,
    async (req: AuthenticatedRequest, res: Response) => {
      const supa = req.adminSession?.supabaseAuth;
      if (!supa || Date.now() >= supa.expiresAt) {
        res.status(401).json({
          error: 'Sessão Supabase Auth necessária para enviar arquivos ao Storage.',
        });
        return;
      }
      if (!supa.isStoreAdmin) {
        res.status(403).json({
          error: 'Usuário Supabase Auth não possui autorização administrativa confirmada para upload.',
        });
        return;
      }

      const authedClient = createAuthedSupabaseClient(supa.accessToken);
      if (!authedClient) {
        res.status(503).json({ error: 'Cliente Supabase indisponível.' });
        return;
      }

      const bucketName = typeof req.body?.bucket === 'string' ? req.body.bucket.trim() : '';
      if (!bucketName || !/^[a-z0-9._-]+$/i.test(bucketName)) {
        res.status(400).json({ error: 'Informe um nome válido de bucket existente no Storage.' });
        return;
      }

      const folderRaw = typeof req.body?.folder === 'string' ? req.body.folder.trim() : 'products';
      const folder =
        folderRaw === 'reels' || folderRaw === 'banners' || folderRaw === 'profile'
          ? folderRaw
          : 'products';
      const slug = typeof req.body?.slug === 'string' ? sanitizeSlug(req.body.slug) : '';
      const source = typeof req.body?.source === 'string' ? req.body.source.trim() : 'inline_payload';

      let dataUri = '';
      if (source === 'catalog_product_image') {
        if (!slug) {
          res.status(400).json({ error: 'Informe o slug do produto original para envio.' });
          return;
        }
        const catalog = extractOriginalHtmlCatalog(resolveStoreHtmlPath());
        const product = catalog.products.find((p) => p.slug === slug);
        if (!product) {
          res.status(404).json({ error: `Produto "${slug}" não encontrado no catálogo original.` });
          return;
        }
        if (product.mediaSourceKind !== 'data_uri') {
          res.status(400).json({ error: `Produto "${slug}" não possui imagem Base64 para upload.` });
          return;
        }
        dataUri = product.rawImgDataUri;
      } else {
        const rawUrl = req.body?.dataUri;
        if (typeof rawUrl === 'string' && /^blob:/i.test(rawUrl.trim())) {
          res.status(400).json({
            error: 'URLs blob: temporárias não são aceitas. Envie o arquivo binário em dataUri.',
          });
          return;
        }
        dataUri = typeof rawUrl === 'string' ? rawUrl : '';
      }

      const parsedMedia = parseDataUriToBinary(dataUri, slug || 'media', folder);
      if (!parsedMedia.ok) {
        res.status(400).json({ error: parsedMedia.error });
        return;
      }

      // Check bucket exists first without ever creating buckets
      const bucketsRes = await authedClient.storage.listBuckets();
      if (bucketsRes.error) {
        res.status(403).json({
          error: `Não foi possível listar os buckets existentes: ${bucketsRes.error.message}`,
        });
        return;
      }
      const existingBucket = (bucketsRes.data || []).find((b) => b.name === bucketName || b.id === bucketName);
      if (!existingBucket) {
        res.status(404).json({
          error: `Bucket "${bucketName}" não existe ou não está acessível. Nenhum bucket é criado automaticamente.`,
        });
        return;
      }

      const uploadRes = await authedClient.storage
        .from(existingBucket.name)
        .upload(parsedMedia.media.objectPath, parsedMedia.media.buffer, {
          contentType: parsedMedia.media.contentType,
          upsert: true,
        });

      if (uploadRes.error) {
        res.status(403).json({
          error: `Falha ao enviar mídia ao bucket "${existingBucket.name}": ${uploadRes.error.message}`,
        });
        return;
      }

      const pubRes = authedClient.storage
        .from(existingBucket.name)
        .getPublicUrl(parsedMedia.media.objectPath);

      const csrfToken = consumeCsrfToken(req);
      res.json({
        ok: true,
        bucket: existingBucket.name,
        path: parsedMedia.media.objectPath,
        publicUrl: pubRes.data?.publicUrl || null,
        contentType: parsedMedia.media.contentType,
        bytes: parsedMedia.media.bytes,
        csrfToken,
      });
    }
  );

  app.post(
    '/api/admin/supabase/import-initial',
    requireCsrf,
    requireAdminAuth,
    async (req: AuthenticatedRequest, res: Response) => {
      if (req.body?.confirmImport !== true) {
        res.status(400).json({
          code: 'CONFIRMATION_REQUIRED',
          error: 'Confirmação explícita obrigatória (confirmImport: true) após revisar a prévia.',
        });
        return;
      }

      const supa = req.adminSession?.supabaseAuth;
      if (!supa || Date.now() >= supa.expiresAt) {
        res.status(401).json({
          code: 'SUPABASE_AUTH_REQUIRED',
          error: 'Sessão autenticada do Supabase Auth obrigatória para gravar no banco.',
        });
        return;
      }
      if (!supa.isStoreAdmin) {
        res.status(403).json({
          code: 'SUPABASE_ADMIN_REQUIRED',
          error: supa.adminCheckNote || 'Autorização administrativa no Supabase não confirmada.',
        });
        return;
      }

      const htmlPath = resolveStoreHtmlPath();
      const catalog = extractOriginalHtmlCatalog(htmlPath);
      const runtimeCtx = await collectImportRuntimeContext(supa);
      const plan = buildInitialImportPreviewPlan(catalog, runtimeCtx);

      if (!plan.targetTables.platforms.columnsConfirmed ||
          !plan.targetTables.categories.columnsConfirmed ||
          !plan.targetTables.products.columnsConfirmed ||
          !plan.targetTables.product_media.columnsConfirmed ||
          !plan.targetTables.affiliate_links.columnsConfirmed ||
          !plan.targetTables.store_settings.columnsConfirmed) {
        res.status(409).json({
          code: 'SCHEMA_NOT_CONFIRMED',
          error:
            'Importação bloqueada por segurança: as colunas exatas das tabelas ainda não foram confirmadas pelo catálogo OpenAPI/esquema.',
          blockers: plan.blockers,
        });
        return;
      }

      // Enforce anti-Base64 / anti-blob rule before any DB write
      const bucketName = typeof req.body?.bucket === 'string' ? req.body.bucket.trim() : '';
      const uploadedImageUrlBySlug =
        req.body?.uploadedImageUrlBySlug && typeof req.body.uploadedImageUrlBySlug === 'object'
          ? (req.body.uploadedImageUrlBySlug as Record<string, string>)
          : {};

      const resolvedProductMediaUrls: Record<string, string> = {};
      for (const product of catalog.products) {
        const candidateUrl =
          uploadedImageUrlBySlug[product.slug] ||
          (product.mediaSourceKind === 'persistent_url' ? product.rawImgDataUri : '');
        const check = assertNoInlineOrBlobMedia(candidateUrl, `products.${product.slug}.image`);
        if (!check.ok) {
          res.status(400).json({
            code: 'MEDIA_NOT_UPLOADED_OR_INVALID',
            error: check.message,
            productSlug: product.slug,
            requiredBucketUpload: !bucketName,
          });
          return;
        }
        if (!check.value) {
          res.status(400).json({
            code: 'MEDIA_UPLOAD_REQUIRED',
            error: `Produto "${product.slug}" precisa de URL persistente no Storage antes de gravar no banco.`,
          });
          return;
        }
        resolvedProductMediaUrls[product.slug] = check.value;
      }

      const authedClient = createAuthedSupabaseClient(supa.accessToken);
      if (!authedClient) {
        res.status(503).json({ error: 'Cliente Supabase indisponível.' });
        return;
      }

      // Column-safe helper: only sends fields present in confirmed column set
      const pickConfirmed = (
        payload: Record<string, unknown>,
        confirmedCols: string[]
      ): Record<string, unknown> => {
        const colSet = new Set(confirmedCols);
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(payload)) {
          if (v !== undefined && colSet.has(k)) {
            out[k] = v;
          }
        }
        return out;
      };

      const platformCols = plan.targetTables.platforms.detectedColumns;
      const categoryCols = plan.targetTables.categories.detectedColumns;
      const productCols = plan.targetTables.products.detectedColumns;

      if (!platformCols.includes('slug') || !categoryCols.includes('slug') || !productCols.includes('slug')) {
        res.status(409).json({
          code: 'SLUG_COLUMN_UNCONFIRMED',
          error: 'Coluna única "slug" não confirmada em platforms/categories/products para upsert idempotente.',
        });
        return;
      }

      // 1. Upsert platforms & resolve real UUID map
      const platformPayloads = catalog.platforms.map((p) =>
        pickConfirmed(
          {
            slug: p.slug,
            name: p.label,
            label: p.label,
            color: p.color,
            buy_label: p.buyLabel,
            is_active: true,
          },
          platformCols
        )
      );
      const platUpsert = await authedClient
        .from('platforms')
        .upsert(platformPayloads, { onConflict: 'slug' })
        .select('id, slug');
      if (platUpsert.error) {
        res.status(400).json({ error: `Erro ao gravar platforms: ${platUpsert.error.message}` });
        return;
      }
      const platformUuidBySlug: Record<string, string> = {};
      for (const row of (platUpsert.data || []) as Array<Record<string, unknown>>) {
        if (typeof row.slug === 'string' && typeof row.id === 'string') {
          platformUuidBySlug[row.slug] = row.id;
        }
      }

      // 2. Upsert categories & resolve real UUID map
      const categoryPayloads = catalog.categories.map((c, idx) =>
        pickConfirmed(
          {
            slug: c.slug,
            name: c.label,
            label: c.label,
            sort_order: idx + 1,
            is_active: true,
          },
          categoryCols
        )
      );
      const catUpsert = await authedClient
        .from('categories')
        .upsert(categoryPayloads, { onConflict: 'slug' })
        .select('id, slug');
      if (catUpsert.error) {
        res.status(400).json({ error: `Erro ao gravar categories: ${catUpsert.error.message}` });
        return;
      }
      const categoryUuidBySlug: Record<string, string> = {};
      for (const row of (catUpsert.data || []) as Array<Record<string, unknown>>) {
        if (typeof row.slug === 'string' && typeof row.id === 'string') {
          categoryUuidBySlug[row.slug] = row.id;
        }
      }

      // 3. Upsert products using real UUID relations
      const productPayloads = catalog.products.map((p, idx) => {
        const categoryId = categoryUuidBySlug[p.categorySlug];
        const platformId = platformUuidBySlug[p.platformSlug];
        return pickConfirmed(
          {
            slug: p.slug,
            name: p.name,
            title: p.name,
            badge: p.badge,
            alt_text: p.alt,
            rating: p.rating,
            rating_text: p.ratingText,
            price: p.price,
            discount: p.discount,
            pitch: p.pitch,
            description: p.pitch,
            specs: p.specs,
            store_slug: p.storeSlug,
            category_id: categoryId,
            platform_id: platformId,
            image_url: resolvedProductMediaUrls[p.slug],
            is_hidden: p.hidden,
            is_active: !p.hidden,
            sort_order: idx + 1,
          },
          productCols
        );
      });

      const prodUpsert = await authedClient
        .from('products')
        .upsert(productPayloads, { onConflict: 'slug' })
        .select('id, slug');
      if (prodUpsert.error) {
        res.status(400).json({ error: `Erro ao gravar products: ${prodUpsert.error.message}` });
        return;
      }

      const productUuidBySlug: Record<string, string> = {};
      for (const row of (prodUpsert.data || []) as Array<Record<string, unknown>>) {
        if (typeof row.slug === 'string' && typeof row.id === 'string') {
          productUuidBySlug[row.slug] = row.id;
        }
      }

      // Ensure every product has resolved real UUIDs before child writes
      for (const p of catalog.products) {
        if (!categoryUuidBySlug[p.categorySlug] || !platformUuidBySlug[p.platformSlug] || !productUuidBySlug[p.slug]) {
          res.status(409).json({
            code: 'UUID_RELATION_MISSING',
            error: `Relação UUID não resolvida para o produto "${p.slug}".`,
          });
          return;
        }
      }

      const linkCols = plan.targetTables.affiliate_links.detectedColumns;
      const mediaCols = plan.targetTables.product_media.detectedColumns;
      const settingsCols = plan.targetTables.store_settings.detectedColumns;

      // 4. Upsert affiliate_links using resolved product_id and platform_id UUIDs (no assumption of slug on affiliate_links)
      let affiliateLinksImported = 0;
      if (linkCols.length > 0 && linkCols.includes('product_id') && linkCols.includes('platform_id')) {
        for (const p of catalog.products) {
          const prodUuid = productUuidBySlug[p.slug];
          const platUuid = platformUuidBySlug[p.platformSlug];
          if (!prodUuid || !platUuid) continue;

          const linkPayload = pickConfirmed(
            {
              product_id: prodUuid,
              platform_id: platUuid,
              url: p.affiliateUrl,
              affiliate_url: p.affiliateUrl,
              cta_label: p.buyLabel,
              buy_label: p.buyLabel,
              is_primary: true,
              is_active: true,
            },
            linkCols
          );

          // Check existing affiliate link by product_id + platform_id
          const existingLinkRes = await authedClient
            .from('affiliate_links')
            .select('id')
            .eq('product_id', prodUuid)
            .eq('platform_id', platUuid)
            .limit(1);

          const existingRows = Array.isArray(existingLinkRes.data) ? existingLinkRes.data : [];
          if (existingRows.length > 0) {
            const linkId = (existingRows[0] as { id: string }).id;
            const upd = await authedClient.from('affiliate_links').update(linkPayload).eq('id', linkId);
            if (!upd.error) affiliateLinksImported++;
          } else {
            const ins = await authedClient.from('affiliate_links').insert(linkPayload);
            if (!ins.error) affiliateLinksImported++;
          }
        }
      }

      // 5. Upsert product_media (product images + reels metadata linked strictly to valid product UUIDs)
      let productMediaImported = 0;
      if (mediaCols.length > 0 && mediaCols.includes('product_id')) {
        for (const p of catalog.products) {
          const prodUuid = productUuidBySlug[p.slug];
          if (!prodUuid) continue;

          const imgPayload = pickConfirmed(
            {
              product_id: prodUuid,
              media_type: 'image',
              kind: 'image',
              url: resolvedProductMediaUrls[p.slug],
              media_url: resolvedProductMediaUrls[p.slug],
              alt_text: p.alt,
              is_primary: true,
              sort_order: 1,
            },
            mediaCols
          );

          const exImg = await authedClient
            .from('product_media')
            .select('id')
            .eq('product_id', prodUuid)
            .eq('media_type', 'image')
            .limit(1);
          const exImgRows = Array.isArray(exImg.data) ? exImg.data : [];
          if (exImgRows.length > 0) {
            const mediaId = (exImgRows[0] as { id: string }).id;
            const upd = await authedClient.from('product_media').update(imgPayload).eq('id', mediaId);
            if (!upd.error) productMediaImported++;
          } else {
            const ins = await authedClient.from('product_media').insert(imgPayload);
            if (!ins.error) productMediaImported++;
          }
        }

        for (const r of catalog.reels) {
          const reelUrlCheck = assertNoInlineOrBlobMedia(r.rawVideo, `reels.${r.slug}.video`);
          if (!reelUrlCheck.ok) {
            res.status(400).json({ error: reelUrlCheck.message });
            return;
          }
          const linkedProdUuid = productUuidBySlug[r.productSlug];
          if (!linkedProdUuid) continue; // Reels without real product link are strictly ignored

          const reelPayload = pickConfirmed(
            {
              product_id: linkedProdUuid,
              media_type: 'reel',
              kind: 'reel',
              title: r.title,
              url: reelUrlCheck.value || null,
              media_url: reelUrlCheck.value || null,
              duration_seconds: r.duration,
              duration: r.duration,
              extra_product_slugs: r.extraProductSlugs,
              is_active: true,
            },
            mediaCols
          );

          const exReel = await authedClient
            .from('product_media')
            .select('id')
            .eq('product_id', linkedProdUuid)
            .eq('media_type', 'reel')
            .limit(1);
          const exReelRows = Array.isArray(exReel.data) ? exReel.data : [];
          if (exReelRows.length > 0) {
            const reelId = (exReelRows[0] as { id: string }).id;
            const upd = await authedClient.from('product_media').update(reelPayload).eq('id', reelId);
            if (!upd.error) productMediaImported++;
          } else {
            const ins = await authedClient.from('product_media').insert(reelPayload);
            if (!ins.error) productMediaImported++;
          }
        }
      }

      // 6. Store settings (vitrines, profile, socials) — validate avatarUrl against Base64/blob
      const avatarCheck = assertNoInlineOrBlobMedia(
        catalog.profileAndSocials.rawAvatarUrl,
        'store_settings.avatar_url'
      );
      if (!avatarCheck.ok) {
        res.status(400).json({ error: avatarCheck.message });
        return;
      }

      let storeSettingsUpdated = false;
      if (settingsCols.length > 0) {
        const settingsPayload = pickConfirmed(
          {
            slug: 'default',
            key: 'default',
            store_name: catalog.profileAndSocials.storeName,
            avatar_url: avatarCheck.value || null,
            socials: catalog.profileAndSocials.socials,
            vitrines: catalog.stores.map((s) => ({
              id: s.slug,
              name: s.name,
              platform: s.platformSlug,
              platform_id: platformUuidBySlug[s.platformSlug] || null,
            })),
            stores: catalog.stores.map((s) => ({
              id: s.slug,
              name: s.name,
              platform: s.platformSlug,
              platform_id: platformUuidBySlug[s.platformSlug] || null,
            })),
          },
          settingsCols
        );
        if (Object.keys(settingsPayload).length > 0) {
          const conflictCol = settingsCols.includes('slug')
            ? 'slug'
            : settingsCols.includes('key')
              ? 'key'
              : undefined;
          const settingsRes = conflictCol
            ? await authedClient.from('store_settings').upsert(settingsPayload, { onConflict: conflictCol }).select('id')
            : await authedClient.from('store_settings').upsert(settingsPayload).select('id');
          if (settingsRes.error) {
            res.status(400).json({ error: `Erro ao gravar store_settings: ${settingsRes.error.message}` });
            return;
          }
          storeSettingsUpdated = true;
        }
      }

      cachedStoreData = null;
      const csrfToken = consumeCsrfToken(req);
      res.json({
        ok: true,
        imported: {
          platforms: Object.keys(platformUuidBySlug).length,
          categories: Object.keys(categoryUuidBySlug).length,
          products: Object.keys(productUuidBySlug).length,
          affiliateLinks: affiliateLinksImported,
          productMedia: productMediaImported,
          storeSettings: storeSettingsUpdated ? 1 : 0,
        },
        csrfToken,
      });
    }
  );

  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'Rota da API não encontrada.' });
  });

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
