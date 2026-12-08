import fs from 'node:fs';
import vm from 'node:vm';

export type MediaSourceKind = 'data_uri' | 'blob_url' | 'persistent_url' | 'empty';

export interface CatalogPlatformSeed {
  slug: string;
  label: string;
  color: string;
  buyLabel: string;
  visualMeta: {
    grad: string;
    tileInk?: string;
    pillBg: string;
    pillInk: string;
  };
}

export interface CatalogStoreSeed {
  slug: string;
  name: string;
  platformSlug: string;
}

export interface CatalogCategorySeed {
  slug: string;
  label: string;
}

export interface CatalogProductSeed {
  slug: string;
  sourceGroup: 'PRODUCTS' | 'MAIS';
  storeSlug: string;
  platformSlug: string;
  categorySlug: string;
  categoryLabel: string;
  badge: string;
  name: string;
  alt: string;
  rating: string;
  ratingText: string;
  price: string | null;
  discount: string | null;
  pitch: string;
  specs: string[];
  affiliateUrl: string;
  buyLabel: string;
  hidden: boolean;
  mediaSourceKind: MediaSourceKind;
  inlineMediaBytes: number;
  storageObjectPath: string;
  rawMediaPreview: string;
  rawImgDataUri: string;
}

export interface CatalogReelSeed {
  slug: string;
  productSlug: string;
  extraProductSlugs: string[];
  title: string;
  duration: number;
  customBuy: string | null;
  customName: string | null;
  customPrice: string | null;
  videoSourceKind: MediaSourceKind;
  customImgSourceKind: MediaSourceKind;
  rawVideo: string;
  rawCustomImg: string;
}

export interface CatalogBannerSeed {
  storeSlug: string;
  title: string;
  sub: string;
  imgSourceKind: MediaSourceKind;
  rawImg: string;
}

export interface CatalogProfileAndSocialsSeed {
  storeName: string;
  avatarSourceKind: MediaSourceKind;
  rawAvatarUrl: string;
  socials: {
    facebook: string;
    instagram: string;
    whatsapp: string;
    threads: string;
  };
}

export interface OriginalStoreCatalog {
  extractedAt: string;
  platforms: CatalogPlatformSeed[];
  stores: CatalogStoreSeed[];
  categories: CatalogCategorySeed[];
  products: CatalogProductSeed[];
  reels: CatalogReelSeed[];
  banners: CatalogBannerSeed[];
  profileAndSocials: CatalogProfileAndSocialsSeed;
  integrity: {
    uniqueSlugsOk: boolean;
    duplicateSlugs: string[];
    missingCategoryRefs: string[];
    missingStoreRefs: string[];
    missingReelProductRefs: string[];
    inlineBase64ProductsCount: number;
    blobUrlsCount: number;
  };
}

export interface SupabaseTableColumnInfo {
  name: string;
  type: string;
  format?: string;
  required: boolean;
  isPrimaryKey?: boolean;
  foreignKey?: { table: string; column: string; inferred?: boolean } | null;
}

export interface SupabaseTableRuntimeState {
  rowCount: number | null;
  columns: SupabaseTableColumnInfo[];
  existingSlugs: string[];
  uuidBySlug: Record<string, string>;
  selectAllowed: boolean;
}

export interface InitialImportRuntimeContext {
  supabaseConfigured: boolean;
  supabaseAuthConnected: boolean;
  supabaseAdminVerified: boolean;
  supabaseAuthEmail: string | null;
  openApiAvailable: boolean;
  discoveredBuckets: Array<{ name: string; public: boolean }>;
  tableStates: Record<string, SupabaseTableRuntimeState>;
}

export interface InitialImportPreviewPlan {
  generatedAt: string;
  readyToImport: boolean;
  requiresExplicitConfirmation: boolean;
  autoImportDisabled: true;
  supabaseConfigured: boolean;
  supabaseAuthConnected: boolean;
  supabaseAdminVerified: boolean;
  supabaseAuthEmail: string | null;
  openApiAvailable: boolean;
  discoveredBuckets: Array<{ name: string; public: boolean }>;
  blockers: string[];
  counts: {
    platforms: number;
    categories: number;
    vitrines: number;
    products: number;
    affiliateLinks: number;
    reels: number;
    banners: number;
    inlineBase64Images: number;
    blobMedia: number;
  };
  targetTables: {
    platforms: {
      table: 'platforms';
      existingCount: number | null;
      columnsConfirmed: boolean;
      detectedColumns: string[];
      uuidBySlug: Record<string, string>;
      items: Array<{ slug: string; label: string; color: string; buyLabel: string; action: string }>;
    };
    categories: {
      table: 'categories';
      existingCount: number | null;
      columnsConfirmed: boolean;
      detectedColumns: string[];
      uuidBySlug: Record<string, string>;
      items: Array<{ slug: string; label: string; action: string }>;
    };
    products: {
      table: 'products';
      existingCount: number | null;
      columnsConfirmed: boolean;
      detectedColumns: string[];
      items: Array<{
        slug: string;
        name: string;
        sourceGroup: 'PRODUCTS' | 'MAIS';
        categorySlug: string;
        categoryUuid: string | null;
        platformSlug: string;
        platformUuid: string | null;
        storeSlug: string;
        mediaSourceKind: MediaSourceKind;
        storageObjectPath: string;
        action: string;
      }>;
    };
    affiliate_links: {
      table: 'affiliate_links';
      existingCount: number | null;
      columnsConfirmed: boolean;
      detectedColumns: string[];
      items: Array<{
        productSlug: string;
        platformSlug: string;
        affiliateUrl: string;
        buyLabel: string;
        action: string;
      }>;
    };
    product_media: {
      table: 'product_media';
      existingCount: number | null;
      columnsConfirmed: boolean;
      detectedColumns: string[];
      productImages: Array<{
        productSlug: string;
        mediaSourceKind: MediaSourceKind;
        inlineMediaBytes: number;
        storageObjectPath: string;
        action: string;
      }>;
      reels: Array<{
        slug: string;
        productSlug: string;
        extraProductSlugs: string[];
        title: string;
        duration: number;
        videoSourceKind: MediaSourceKind;
        action: string;
      }>;
    };
    store_settings: {
      table: 'store_settings';
      existingCount: number | null;
      columnsConfirmed: boolean;
      detectedColumns: string[];
      vitrines: Array<{ slug: string; name: string; platformSlug: string; platformUuid: string | null }>;
      profileAndSocials: {
        storeName: string;
        avatarSourceKind: MediaSourceKind;
        socials: CatalogProfileAndSocialsSeed['socials'];
      };
      action: string;
    };
    banners: {
      table: 'banners';
      existingCount: number | null;
      columnsConfirmed: boolean;
      detectedColumns: string[];
      items: CatalogBannerSeed[];
      action: string;
    };
  };
  integrity: OriginalStoreCatalog['integrity'];
}

export interface DecodedMediaBinary {
  buffer: Buffer;
  contentType: string;
  extension: string;
  objectPath: string;
  bytes: number;
}

const MAX_IMAGE_BYTES = 10 * 1024 * 1024; // 10 MB
const MAX_VIDEO_BYTES = 50 * 1024 * 1024; // 50 MB

const MIME_TO_EXT: Record<string, string> = {
  'image/jpeg': 'jpg',
  'image/jpg': 'jpg',
  'image/png': 'png',
  'image/webp': 'webp',
  'image/avif': 'avif',
  'video/mp4': 'mp4',
  'video/webm': 'webm',
};

export function sanitizeSlug(raw: string): string {
  return String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
}

export function classifyMediaValue(raw: unknown): MediaSourceKind {
  if (typeof raw !== 'string') return 'empty';
  const trimmed = raw.trim();
  if (!trimmed) return 'empty';
  if (/^data:/i.test(trimmed)) return 'data_uri';
  if (/^blob:/i.test(trimmed)) return 'blob_url';
  if (/^https?:\/\//i.test(trimmed) || /^\/[^/]/.test(trimmed)) return 'persistent_url';
  return 'empty';
}

export function assertNoInlineOrBlobMedia(
  raw: unknown,
  fieldLabel: string
): { ok: true; value: string } | { ok: false; reason: string; message: string } {
  if (raw === null || raw === undefined || raw === '') {
    return { ok: true, value: '' };
  }
  if (typeof raw !== 'string') {
    return {
      ok: false,
      reason: 'invalid_media_type',
      message: `Campo "${fieldLabel}" precisa ser uma URL persistente em texto.`,
    };
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: true, value: '' };
  }
  const kind = classifyMediaValue(trimmed);
  if (kind === 'data_uri') {
    return {
      ok: false,
      reason: 'inline_base64_not_allowed',
      message: `Bloqueado: "${fieldLabel}" contém Base64 inline (data:). Envie o arquivo para um bucket do Storage antes de persistir no banco.`,
    };
  }
  if (kind === 'blob_url') {
    return {
      ok: false,
      reason: 'blob_url_not_allowed',
      message: `Bloqueado: "${fieldLabel}" contém URL temporária blob:. Envie o arquivo para um bucket do Storage antes de persistir no banco.`,
    };
  }
  if (kind !== 'persistent_url') {
    return {
      ok: false,
      reason: 'invalid_media_url',
      message: `Campo "${fieldLabel}" não é uma URL HTTP(S) ou caminho de mídia válido.`,
    };
  }
  return { ok: true, value: trimmed };
}

export function parseDataUriToBinary(
  dataUri: string,
  slug: string,
  folder: 'products' | 'reels' | 'banners' | 'profile'
): { ok: true; media: DecodedMediaBinary } | { ok: false; error: string } {
  const safeSlug = sanitizeSlug(slug);
  if (!safeSlug) {
    return { ok: false, error: 'Slug inválido para gerar o caminho do arquivo no Storage.' };
  }
  const match = dataUri
    .trim()
    .match(/^data:((image\/(?:jpeg|jpg|png|webp|avif))|(video\/(?:mp4|webm)));base64,([A-Za-z0-9+/=\s]+)$/i);
  if (!match) {
    return {
      ok: false,
      error:
        'Formato de mídia não suportado. Use apenas Base64 de imagem (JPEG, PNG, WebP, AVIF) ou vídeo (MP4, WebM) conforme os buckets reais.',
    };
  }
  const rawMime = match[1].toLowerCase();
  const contentType = rawMime === 'image/jpg' ? 'image/jpeg' : rawMime;
  const extension = MIME_TO_EXT[contentType];
  if (!extension) {
    return { ok: false, error: `MIME type não permitido: ${contentType}` };
  }
  const base64Clean = match[4].replace(/\s+/g, '');
  const buffer = Buffer.from(base64Clean, 'base64');
  if (!buffer.length) {
    return { ok: false, error: 'Arquivo Base64 vazio.' };
  }
  const isVideo = contentType.startsWith('video/');
  const maxBytes = isVideo ? MAX_VIDEO_BYTES : MAX_IMAGE_BYTES;
  if (buffer.length > maxBytes) {
    return {
      ok: false,
      error: `Arquivo excede o limite de ${(maxBytes / (1024 * 1024)).toFixed(0)} MB para envio.`,
    };
  }
  return {
    ok: true,
    media: {
      buffer,
      contentType,
      extension,
      objectPath: `${folder}/${safeSlug}.${extension}`,
      bytes: buffer.length,
    },
  };
}

function extractDeclarationBlock(scriptText: string, varName: string): string {
  const rx = new RegExp(`var\\s+${varName}\\s*=\\s*([^;\\n]+(?:\\n(?![\\s\\S]*?var\\s+))?)`);
  const startIdx = scriptText.search(new RegExp(`var\\s+${varName}\\s*=`));
  if (startIdx === -1) {
    throw new Error(`Declaração "var ${varName}" não encontrada no HTML original.`);
  }
  const eqIdx = scriptText.indexOf('=', startIdx);
  let i = eqIdx + 1;
  while (i < scriptText.length && /\s/.test(scriptText[i])) i++;
  const firstChar = scriptText[i];

  if (firstChar === '[' || firstChar === '{') {
    const openChar = firstChar;
    const closeChar = firstChar === '[' ? ']' : '}';
    let depth = 0;
    let quote: string | null = null;
    let escaped = false;
    for (let j = i; j < scriptText.length; j++) {
      const ch = scriptText[j];
      if (quote) {
        if (escaped) {
          escaped = false;
        } else if (ch === '\\') {
          escaped = true;
        } else if (ch === quote) {
          quote = null;
        }
        continue;
      }
      if (ch === '"' || ch === "'" || ch === '`') {
        quote = ch;
        continue;
      }
      if (ch === openChar) depth++;
      else if (ch === closeChar) {
        depth--;
        if (depth === 0) {
          return `var ${varName} = ${scriptText.slice(i, j + 1)};`;
        }
      }
    }
    throw new Error(`Bloco balanceado não fechado para "var ${varName}".`);
  }

  const semiIdx = scriptText.indexOf(';', i);
  if (semiIdx === -1) {
    throw new Error(`Ponto e vírgula ausente para "var ${varName}".`);
  }
  void rx;
  return `var ${varName} = ${scriptText.slice(i, semiIdx)};`;
}

export function extractOriginalHtmlCatalog(htmlPath: string): OriginalStoreCatalog {
  const html = fs.readFileSync(htmlPath, 'utf8');
  const scriptMatches = Array.from(html.matchAll(/<script>([\s\S]*?)<\/script>/g));
  const catalogScript = scriptMatches.find((m) => m[1].includes('var PRODUCTS ='));
  if (!catalogScript) {
    throw new Error('Bloco <script> do catálogo original não encontrado no HTML.');
  }

  const scriptBody = catalogScript[1];
  const varNames = [
    'PRODUCTS',
    'MAIS',
    'PLATFORMS',
    'STORES',
    'storeName',
    'avatarUrl',
    'REELS',
    'SOCIAL',
    'BANNERS',
    'CAT_LABELS',
  ];
  const isolatedSnippet = varNames.map((name) => extractDeclarationBlock(scriptBody, name)).join('\n');

  const rawSandbox: Record<string, unknown> = {};
  vm.createContext(rawSandbox);
  vm.runInContext(isolatedSnippet, rawSandbox, { timeout: 1000 });
  const sandbox = JSON.parse(JSON.stringify(rawSandbox)) as Record<string, unknown>;

  const rawPlatforms = (sandbox.PLATFORMS || {}) as Record<string, Record<string, unknown>>;
  const rawStores = Array.isArray(sandbox.STORES) ? (sandbox.STORES as Array<Record<string, unknown>>) : [];
  const rawCats = (sandbox.CAT_LABELS || {}) as Record<string, string>;
  const rawProducts = Array.isArray(sandbox.PRODUCTS) ? (sandbox.PRODUCTS as Array<Record<string, unknown>>) : [];
  const rawMais = Array.isArray(sandbox.MAIS) ? (sandbox.MAIS as Array<Record<string, unknown>>) : [];
  const rawReels = Array.isArray(sandbox.REELS) ? (sandbox.REELS as Array<Record<string, unknown>>) : [];
  const rawSocial = (sandbox.SOCIAL || {}) as Record<string, unknown>;
  const rawBanners = (sandbox.BANNERS || {}) as Record<string, Record<string, unknown>>;
  const rawStoreName = typeof sandbox.storeName === 'string' ? sandbox.storeName : 'Lojinha Souza';
  const rawAvatarUrl = typeof sandbox.avatarUrl === 'string' ? sandbox.avatarUrl : '';

  const platforms: CatalogPlatformSeed[] = Object.entries(rawPlatforms).map(([slug, meta]) => ({
    slug: sanitizeSlug(slug),
    label: String(meta.label || slug),
    color: String(meta.color || '#6b4fbb'),
    buyLabel: String(meta.buyLabel || 'Ver na loja'),
    visualMeta: {
      grad: String(meta.grad || meta.color || '#6b4fbb'),
      tileInk: typeof meta.tileInk === 'string' ? meta.tileInk : undefined,
      pillBg: String(meta.pillBg || meta.color || '#6b4fbb'),
      pillInk: String(meta.pillInk || '#ffffff'),
    },
  }));

  const stores: CatalogStoreSeed[] = rawStores.map((s) => ({
    slug: sanitizeSlug(String(s.id || '')),
    name: String(s.name || ''),
    platformSlug: sanitizeSlug(String(s.platform || 'outra')),
  }));

  const storeMap = new Map(stores.map((s) => [s.slug, s]));
  const platformMap = new Map(platforms.map((p) => [p.slug, p]));

  const categories: CatalogCategorySeed[] = Object.entries(rawCats).map(([slug, label]) => ({
    slug: sanitizeSlug(slug),
    label: String(label || slug),
  }));
  const categorySet = new Set(categories.map((c) => c.slug));

  const mapRawProduct = (
    p: Record<string, unknown>,
    sourceGroup: 'PRODUCTS' | 'MAIS'
  ): CatalogProductSeed => {
    const slug = sanitizeSlug(String(p.id || ''));
    const storeSlug = sanitizeSlug(String(p.store || 'loja-shopee'));
    const matchedStore = storeMap.get(storeSlug);
    const platformSlug = matchedStore ? matchedStore.platformSlug : 'outra';
    const platformMeta = platformMap.get(platformSlug);
    const imgRaw = typeof p.img === 'string' ? p.img : '';
    const mediaSourceKind = classifyMediaValue(imgRaw);
    let inlineMediaBytes = 0;
    let storageObjectPath = `products/${slug}.jpg`;

    if (mediaSourceKind === 'data_uri') {
      const decoded = parseDataUriToBinary(imgRaw, slug || 'item', 'products');
      if (decoded.ok) {
        inlineMediaBytes = decoded.media.bytes;
        storageObjectPath = decoded.media.objectPath;
      } else {
        inlineMediaBytes = imgRaw.length;
      }
    }

    return {
      slug,
      sourceGroup,
      storeSlug,
      platformSlug,
      categorySlug: sanitizeSlug(String(p.cat || '')),
      categoryLabel: String(p.catLabel || ''),
      badge: String(p.badge || ''),
      name: String(p.name || ''),
      alt: String(p.alt || ''),
      rating: String(p.rating || ''),
      ratingText: String(p.ratingText || ''),
      price: typeof p.price === 'string' && p.price.trim() ? p.price.trim() : null,
      discount: typeof p.discount === 'string' && p.discount.trim() ? p.discount.trim() : null,
      pitch: String(p.pitch || ''),
      specs: Array.isArray(p.specs) ? p.specs.map((x) => String(x)) : [],
      affiliateUrl: String(p.buy || ''),
      buyLabel: typeof p.buyLabel === 'string' && p.buyLabel.trim()
        ? p.buyLabel.trim()
        : (platformMeta?.buyLabel || 'Ver na loja'),
      hidden: Boolean(p.hidden),
      mediaSourceKind,
      inlineMediaBytes,
      storageObjectPath,
      rawMediaPreview:
        mediaSourceKind === 'data_uri'
          ? `${imgRaw.slice(0, 32)}… (${Math.round(inlineMediaBytes / 1024)} KB Base64)`
          : imgRaw.slice(0, 80),
      rawImgDataUri: imgRaw,
    };
  };

  const products: CatalogProductSeed[] = [
    ...rawProducts.map((p) => mapRawProduct(p, 'PRODUCTS')),
    ...rawMais.map((p) => mapRawProduct(p, 'MAIS')),
  ];

  const productSet = new Set(products.map((p) => p.slug));

  const reels: CatalogReelSeed[] = rawReels.map((r) => {
    const rawVideo = typeof r.video === 'string' ? r.video : '';
    const rawCustomImg = typeof r.customImg === 'string' ? r.customImg : '';
    return {
      slug: sanitizeSlug(String(r.id || '')),
      productSlug: sanitizeSlug(String(r.productId || '')),
      extraProductSlugs: Array.isArray(r.extraIds) ? r.extraIds.map((x) => sanitizeSlug(String(x))) : [],
      title: String(r.title || ''),
      duration: typeof r.duration === 'number' && Number.isFinite(r.duration) ? r.duration : 30,
      customBuy: typeof r.customBuy === 'string' && r.customBuy.trim() ? r.customBuy.trim() : null,
      customName: typeof r.customName === 'string' && r.customName.trim() ? r.customName.trim() : null,
      customPrice: typeof r.customPrice === 'string' && r.customPrice.trim() ? r.customPrice.trim() : null,
      videoSourceKind: classifyMediaValue(rawVideo),
      customImgSourceKind: classifyMediaValue(rawCustomImg),
      rawVideo,
      rawCustomImg,
    };
  });

  const banners: CatalogBannerSeed[] = Object.entries(rawBanners).map(([storeSlug, b]) => {
    const rawImg = typeof b?.img === 'string' ? b.img : '';
    return {
      storeSlug: sanitizeSlug(storeSlug),
      title: String(b?.title || ''),
      sub: String(b?.sub || ''),
      imgSourceKind: classifyMediaValue(rawImg),
      rawImg,
    };
  });

  const profileAndSocials: CatalogProfileAndSocialsSeed = {
    storeName: rawStoreName,
    avatarSourceKind: classifyMediaValue(rawAvatarUrl),
    rawAvatarUrl,
    socials: {
      facebook: String(rawSocial.facebook || ''),
      instagram: String(rawSocial.instagram || ''),
      whatsapp: String(rawSocial.whatsapp || ''),
      threads: String(rawSocial.threads || ''),
    },
  };

  // Uniqueness and referential integrity checks across all groups
  const duplicateSlugs: string[] = [];
  const checkUnique = (prefix: string, list: string[]) => {
    const seen = new Set<string>();
    for (const s of list) {
      if (!s) {
        duplicateSlugs.push(`${prefix}:<vazio>`);
        continue;
      }
      if (seen.has(s)) duplicateSlugs.push(`${prefix}:${s}`);
      seen.add(s);
    }
  };
  checkUnique('platforms', platforms.map((x) => x.slug));
  checkUnique('categories', categories.map((x) => x.slug));
  checkUnique('stores', stores.map((x) => x.slug));
  checkUnique('products', products.map((x) => x.slug));
  checkUnique('reels', reels.map((x) => x.slug));

  const missingCategoryRefs = products
    .filter((p) => !categorySet.has(p.categorySlug))
    .map((p) => `${p.slug}->${p.categorySlug}`);
  const missingStoreRefs = products
    .filter((p) => !storeMap.has(p.storeSlug))
    .map((p) => `${p.slug}->${p.storeSlug}`);
  const missingReelProductRefs = reels
    .filter((r) => !productSet.has(r.productSlug))
    .map((r) => `${r.slug}->${r.productSlug}`);

  const inlineBase64ProductsCount = products.filter((p) => p.mediaSourceKind === 'data_uri').length;
  const blobUrlsCount =
    products.filter((p) => p.mediaSourceKind === 'blob_url').length +
    reels.filter((r) => r.videoSourceKind === 'blob_url' || r.customImgSourceKind === 'blob_url').length +
    banners.filter((b) => b.imgSourceKind === 'blob_url').length +
    (profileAndSocials.avatarSourceKind === 'blob_url' ? 1 : 0);

  return {
    extractedAt: new Date().toISOString(),
    platforms,
    stores,
    categories,
    products,
    reels,
    banners,
    profileAndSocials,
    integrity: {
      uniqueSlugsOk: duplicateSlugs.length === 0,
      duplicateSlugs,
      missingCategoryRefs,
      missingStoreRefs,
      missingReelProductRefs,
      inlineBase64ProductsCount,
      blobUrlsCount,
    },
  };
}

export function buildInitialImportPreviewPlan(
  catalog: OriginalStoreCatalog,
  ctx: InitialImportRuntimeContext
): InitialImportPreviewPlan {
  const getState = (name: string): SupabaseTableRuntimeState =>
    ctx.tableStates[name] || {
      rowCount: null,
      columns: [],
      existingSlugs: [],
      uuidBySlug: {},
      selectAllowed: false,
    };

  const platformsState = getState('platforms');
  const categoriesState = getState('categories');
  const productsState = getState('products');
  const mediaState = getState('product_media');
  const linksState = getState('affiliate_links');
  const settingsState = getState('store_settings');
  const bannersState = getState('banners');

  const blockers: string[] = [];
  if (!ctx.supabaseConfigured) {
    blockers.push('SUPABASE_URL e/ou SUPABASE_PUBLISHABLE_KEY não configurados no servidor.');
  }
  if (!ctx.supabaseAuthConnected) {
    blockers.push(
      'Sessão Supabase Auth administrativa não conectada no painel. Conecte um usuário administrador autenticado do Supabase Auth (nunca usando service_role no frontend).'
    );
  } else if (!ctx.supabaseAdminVerified) {
    blockers.push(
      'Usuário conectado no Supabase Auth não foi confirmado como administrador autorizado (admin_profiles / is_store_admin).'
    );
  }

  const requiredTables = [
    'platforms',
    'categories',
    'products',
    'product_media',
    'affiliate_links',
    'store_settings',
    'banners',
  ];
  const unconfirmedTables = requiredTables.filter((t) => getState(t).columns.length === 0);
  if (unconfirmedTables.length > 0) {
    blockers.push(
      `Colunas/esquema exatos ainda não confirmados para: ${unconfirmedTables.join(', ')} (OpenAPI indisponível e tabelas vazias). Confirme o esquema real antes de gravar para evitar erros de coluna.`
    );
  }

  if (catalog.integrity.inlineBase64ProductsCount > 0 && ctx.discoveredBuckets.length === 0) {
    blockers.push(
      `${catalog.integrity.inlineBase64ProductsCount} produtos possuem imagem Base64 inline que deve ir para um bucket existente do Supabase Storage antes da gravação no banco (nenhum bucket confirmado/acessível ainda).`
    );
  }
  if (catalog.integrity.blobUrlsCount > 0) {
    blockers.push('Existem URLs blob: temporárias que precisam ser substituídas por upload no Storage.');
  }
  if (!catalog.integrity.uniqueSlugsOk) {
    blockers.push(`Slugs duplicados detectados: ${catalog.integrity.duplicateSlugs.join(', ')}`);
  }

  const platformUuidBySlug = platformsState.uuidBySlug;
  const categoryUuidBySlug = categoriesState.uuidBySlug;
  const existingProductSlugs = new Set(productsState.existingSlugs);
  const existingPlatformSlugs = new Set(platformsState.existingSlugs);
  const existingCategorySlugs = new Set(categoriesState.existingSlugs);

  const platformsAction = (slug: string) =>
    platformsState.columns.length === 0
      ? 'blocked_schema_unconfirmed'
      : existingPlatformSlugs.has(slug)
        ? 'upsert_existing_by_slug'
        : 'insert_new';

  const categoriesAction = (slug: string) =>
    categoriesState.columns.length === 0
      ? 'blocked_schema_unconfirmed'
      : existingCategorySlugs.has(slug)
        ? 'upsert_existing_by_slug'
        : 'insert_new';

  const productsAction = (p: CatalogProductSeed) => {
    if (productsState.columns.length === 0) return 'blocked_schema_unconfirmed';
    if (p.mediaSourceKind === 'data_uri' && ctx.discoveredBuckets.length === 0) {
      return 'requires_storage_bucket_for_image';
    }
    return existingProductSlugs.has(p.slug) ? 'upsert_existing_by_slug' : 'insert_new';
  };

  return {
    generatedAt: new Date().toISOString(),
    readyToImport: blockers.length === 0,
    requiresExplicitConfirmation: true,
    autoImportDisabled: true,
    supabaseConfigured: ctx.supabaseConfigured,
    supabaseAuthConnected: ctx.supabaseAuthConnected,
    supabaseAdminVerified: ctx.supabaseAdminVerified,
    supabaseAuthEmail: ctx.supabaseAuthEmail,
    openApiAvailable: ctx.openApiAvailable,
    discoveredBuckets: ctx.discoveredBuckets,
    blockers,
    counts: {
      platforms: catalog.platforms.length,
      categories: catalog.categories.length,
      vitrines: catalog.stores.length,
      products: catalog.products.length,
      affiliateLinks: catalog.products.length,
      reels: catalog.reels.length,
      banners: catalog.banners.length,
      inlineBase64Images: catalog.integrity.inlineBase64ProductsCount,
      blobMedia: catalog.integrity.blobUrlsCount,
    },
    targetTables: {
      platforms: {
        table: 'platforms',
        existingCount: platformsState.rowCount,
        columnsConfirmed: platformsState.columns.length > 0,
        detectedColumns: platformsState.columns.map((c) => c.name),
        uuidBySlug: platformUuidBySlug,
        items: catalog.platforms.map((p) => ({
          slug: p.slug,
          label: p.label,
          color: p.color,
          buyLabel: p.buyLabel,
          action: platformsAction(p.slug),
        })),
      },
      categories: {
        table: 'categories',
        existingCount: categoriesState.rowCount,
        columnsConfirmed: categoriesState.columns.length > 0,
        detectedColumns: categoriesState.columns.map((c) => c.name),
        uuidBySlug: categoryUuidBySlug,
        items: catalog.categories.map((c) => ({
          slug: c.slug,
          label: c.label,
          action: categoriesAction(c.slug),
        })),
      },
      products: {
        table: 'products',
        existingCount: productsState.rowCount,
        columnsConfirmed: productsState.columns.length > 0,
        detectedColumns: productsState.columns.map((c) => c.name),
        items: catalog.products.map((p) => ({
          slug: p.slug,
          name: p.name,
          sourceGroup: p.sourceGroup,
          categorySlug: p.categorySlug,
          categoryUuid: categoryUuidBySlug[p.categorySlug] || null,
          platformSlug: p.platformSlug,
          platformUuid: platformUuidBySlug[p.platformSlug] || null,
          storeSlug: p.storeSlug,
          mediaSourceKind: p.mediaSourceKind,
          storageObjectPath: p.storageObjectPath,
          action: productsAction(p),
        })),
      },
      affiliate_links: {
        table: 'affiliate_links',
        existingCount: linksState.rowCount,
        columnsConfirmed: linksState.columns.length > 0,
        detectedColumns: linksState.columns.map((c) => c.name),
        items: catalog.products.map((p) => ({
          productSlug: p.slug,
          platformSlug: p.platformSlug,
          affiliateUrl: p.affiliateUrl,
          buyLabel: p.buyLabel,
          action: linksState.columns.length === 0 ? 'blocked_schema_unconfirmed' : 'upsert_by_product_slug',
        })),
      },
      product_media: {
        table: 'product_media',
        existingCount: mediaState.rowCount,
        columnsConfirmed: mediaState.columns.length > 0,
        detectedColumns: mediaState.columns.map((c) => c.name),
        productImages: catalog.products.map((p) => ({
          productSlug: p.slug,
          mediaSourceKind: p.mediaSourceKind,
          inlineMediaBytes: p.inlineMediaBytes,
          storageObjectPath: p.storageObjectPath,
          action:
            p.mediaSourceKind === 'data_uri'
              ? 'upload_base64_to_bucket_then_save_url'
              : p.mediaSourceKind === 'blob_url'
                ? 'blocked_blob_url'
                : 'save_persistent_url',
        })),
        reels: catalog.reels.map((r) => ({
          slug: r.slug,
          productSlug: r.productSlug,
          extraProductSlugs: r.extraProductSlugs,
          title: r.title,
          duration: r.duration,
          videoSourceKind: r.videoSourceKind,
          action:
            mediaState.columns.length === 0
              ? 'blocked_schema_unconfirmed'
              : 'upsert_reel_metadata_by_slug',
        })),
      },
      store_settings: {
        table: 'store_settings',
        existingCount: settingsState.rowCount,
        columnsConfirmed: settingsState.columns.length > 0,
        detectedColumns: settingsState.columns.map((c) => c.name),
        vitrines: catalog.stores.map((s) => ({
          slug: s.slug,
          name: s.name,
          platformSlug: s.platformSlug,
          platformUuid: platformUuidBySlug[s.platformSlug] || null,
        })),
        profileAndSocials: {
          storeName: catalog.profileAndSocials.storeName,
          avatarSourceKind: catalog.profileAndSocials.avatarSourceKind,
          socials: catalog.profileAndSocials.socials,
        },
        action:
          settingsState.columns.length === 0
            ? 'blocked_schema_unconfirmed'
            : 'upsert_settings_and_vitrines',
      },
      banners: {
        table: 'banners',
        existingCount: bannersState.rowCount,
        columnsConfirmed: bannersState.columns.length > 0,
        detectedColumns: bannersState.columns.map((c) => c.name),
        items: catalog.banners,
        action:
          bannersState.columns.length === 0
            ? 'blocked_schema_unconfirmed'
            : catalog.banners.length === 0
              ? 'no_initial_banners_to_import'
              : 'upsert_banners_by_store_slug',
      },
    },
    integrity: catalog.integrity,
  };
}
