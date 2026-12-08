import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createApp } from '../server.ts';
import {
  assertNoInlineOrBlobMedia,
  buildInitialImportPreviewPlan,
  extractOriginalHtmlCatalog,
  parseDataUriToBinary,
} from '../src/lib/storeCatalog.ts';

const HTML_PATH = path.resolve(process.cwd(), 'public/assets/aistudio/lojinha-shopee_46688816.html');

test('extractOriginalHtmlCatalog preserva 14 produtos, 6 categorias, 5 plataformas, 3 vitrines e 5 Reels com slugs únicos', () => {
  const catalog = extractOriginalHtmlCatalog(HTML_PATH);

  assert.equal(catalog.platforms.length, 5);
  assert.equal(catalog.categories.length, 6);
  assert.equal(catalog.stores.length, 3);
  assert.equal(catalog.products.length, 14);
  assert.equal(catalog.reels.length, 5);

  assert.equal(catalog.integrity.uniqueSlugsOk, true);
  assert.deepEqual(catalog.integrity.duplicateSlugs, []);
  assert.deepEqual(catalog.integrity.missingCategoryRefs, []);
  assert.deepEqual(catalog.integrity.missingStoreRefs, []);
  assert.deepEqual(catalog.integrity.missingReelProductRefs, []);
  assert.equal(catalog.integrity.inlineBase64ProductsCount, 14);
  assert.equal(catalog.integrity.blobUrlsCount, 0);

  const blusa = catalog.products.find((p) => p.slug === 'blusa');
  assert.ok(blusa);
  assert.equal(blusa.storeSlug, 'loja-shopee');
  assert.equal(blusa.platformSlug, 'shopee');
  assert.equal(blusa.categorySlug, 'moda');
  assert.equal(blusa.mediaSourceKind, 'data_uri');
  assert.ok(blusa.inlineMediaBytes > 1000);
});

test('guarda anti-Base64 e anti-blob rejeita mídias inline/temporárias e decodifica imagens válidas para upload', () => {
  const catalog = extractOriginalHtmlCatalog(HTML_PATH);
  const firstProduct = catalog.products[0];

  const base64Check = assertNoInlineOrBlobMedia(firstProduct.rawImgDataUri, 'products.image_url');
  assert.equal(base64Check.ok, false);
  if (!base64Check.ok) {
    assert.equal(base64Check.reason, 'inline_base64_not_allowed');
  }

  const blobCheck = assertNoInlineOrBlobMedia('blob:https://example.com/1234', 'reels.video');
  assert.equal(blobCheck.ok, false);
  if (!blobCheck.ok) {
    assert.equal(blobCheck.reason, 'blob_url_not_allowed');
  }

  const okCheck = assertNoInlineOrBlobMedia('https://example.supabase.co/storage/v1/object/public/media/products/balanca.jpg', 'products.image_url');
  assert.equal(okCheck.ok, true);

  const decoded = parseDataUriToBinary(firstProduct.rawImgDataUri, firstProduct.slug, 'products');
  assert.equal(decoded.ok, true);
  if (decoded.ok) {
    assert.equal(decoded.media.objectPath, `products/${firstProduct.slug}.jpg`);
    assert.ok(decoded.media.bytes > 1000);
  }

  const svgRejected = parseDataUriToBinary('data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=', 'bad', 'products');
  assert.equal(svgRejected.ok, false);
});

test('buildInitialImportPreviewPlan bloqueia gravação quando esquema, Supabase Auth ou bucket não estão confirmados', () => {
  const catalog = extractOriginalHtmlCatalog(HTML_PATH);
  const plan = buildInitialImportPreviewPlan(catalog, {
    supabaseConfigured: true,
    supabaseAuthConnected: false,
    supabaseAdminVerified: false,
    supabaseAuthEmail: null,
    openApiAvailable: false,
    discoveredBuckets: [],
    tableStates: {},
  });

  assert.equal(plan.readyToImport, false);
  assert.equal(plan.autoImportDisabled, true);
  assert.equal(plan.requiresExplicitConfirmation, true);
  assert.equal(plan.counts.products, 14);
  assert.equal(plan.counts.inlineBase64Images, 14);
  assert.ok(plan.blockers.length >= 3);
});

test('HTML da loja nunca referencia SUPABASE_SERVICE_ROLE_KEY', () => {
  const html = fs.readFileSync(HTML_PATH, 'utf8');
  assert.equal(html.includes('SERVICE_ROLE'), false);
  assert.equal(html.includes('service_role'), false);
});

test('rotas administrativas /api/admin/supabase/* exigem autenticação, CSRF e bloqueiam gravação sem sessão Supabase Auth e esquema confirmado', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lojinha-test-'));
  const storePath = path.join(tmpDir, 'admin.json');

  const app = await createApp({
    storePath,
    storeHtmlPath: HTML_PATH,
    envUsername: 'oziel-test',
    envPassword: 'test-password-123',
    enableVite: false,
    supabaseUrl: '',
    supabasePublishableKey: '',
  });

  const server = await new Promise<import('node:http').Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });

  try {
    const addr = server.address() as import('node:net').AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    // 1. Sem auth admin -> 401
    const unauthPreview = await fetch(`${baseUrl}/api/admin/supabase/import-preview`);
    assert.equal(unauthPreview.status, 401);

    // 2. Abertura da loja pública não executa importação
    const storeRes = await fetch(`${baseUrl}/api/store/data`);
    assert.equal(storeRes.status, 200);
    const storeJson = (await storeRes.json()) as { configured: boolean; data: { products: unknown } };
    assert.equal(storeJson.configured, false);
    assert.equal(storeJson.data.products, null);

    // 3. Login admin local + CSRF
    const statusRes = await fetch(`${baseUrl}/api/admin/status`);
    const statusJson = (await statusRes.json()) as { csrfToken: string };
    const loginRes = await fetch(`${baseUrl}/api/admin/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        'X-CSRF-Token': statusJson.csrfToken,
      },
      body: JSON.stringify({ username: 'oziel-test', password: 'test-password-123' }),
    });
    assert.equal(loginRes.status, 200);
    const loginJson = (await loginRes.json()) as { token: string; csrfToken: string };

    // 4. Prévia autenticada funciona sem alterar o banco
    const previewRes = await fetch(`${baseUrl}/api/admin/supabase/import-preview`, {
      headers: {
        Authorization: `Bearer ${loginJson.token}`,
        'X-Requested-With': 'XMLHttpRequest',
      },
    });
    assert.equal(previewRes.status, 200);
    const previewJson = (await previewRes.json()) as {
      readyToImport: boolean;
      autoImportDisabled: boolean;
      counts: { products: number; categories: number; platforms: number; vitrines: number; reels: number };
    };
    assert.equal(previewJson.readyToImport, false);
    assert.equal(previewJson.autoImportDisabled, true);
    assert.equal(previewJson.counts.products, 14);
    assert.equal(previewJson.counts.categories, 6);
    assert.equal(previewJson.counts.platforms, 5);
    assert.equal(previewJson.counts.vitrines, 3);
    assert.equal(previewJson.counts.reels, 5);

    // 5. Upload de mídia e importação inicial bloqueados sem sessão Supabase Auth e sem confirmação
    const uploadRes = await fetch(`${baseUrl}/api/admin/supabase/upload-media`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${loginJson.token}`,
        'X-Requested-With': 'XMLHttpRequest',
        'X-CSRF-Token': loginJson.csrfToken,
      },
      body: JSON.stringify({ bucket: 'media', source: 'catalog_product_image', slug: 'balanca' }),
    });
    assert.equal(uploadRes.status, 401);

    const importNoConfirm = await fetch(`${baseUrl}/api/admin/supabase/import-initial`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${loginJson.token}`,
        'X-Requested-With': 'XMLHttpRequest',
        'X-CSRF-Token': loginJson.csrfToken,
      },
      body: JSON.stringify({ confirmImport: false }),
    });
    assert.equal(importNoConfirm.status, 400);

    const importNoSupaAuth = await fetch(`${baseUrl}/api/admin/supabase/import-initial`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${loginJson.token}`,
        'X-Requested-With': 'XMLHttpRequest',
        'X-CSRF-Token': loginJson.csrfToken,
      },
      body: JSON.stringify({ confirmImport: true }),
    });
    assert.equal(importNoSupaAuth.status, 401);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
