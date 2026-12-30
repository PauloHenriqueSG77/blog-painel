'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createApp } = require('../src/app');
const { hashPassword, verifyPassword, escapeHtml, RateLimiter } = require('../src/security');
const { validatePost, parseId } = require('../src/validate');
const { detectImageType, saveImage } = require('../src/upload');

const PNG_1PX = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=',
  'base64');

test('senha: hash scrypt com salt, nunca texto puro', () => {
  const stored = hashPassword('segredo-forte');
  assert.match(stored, /^scrypt\$/);
  assert.ok(!stored.includes('segredo-forte'));
  assert.ok(verifyPassword('segredo-forte', stored));
  assert.ok(!verifyPassword('errada', stored));
});

test('validação e escape de XSS', () => {
  assert.ok(validatePost({ title: 'ab', body: 'x' }).error);
  assert.ok(validatePost({ title: 'Título ok', body: '' }).error);
  assert.equal(validatePost({ title: 'Título ok', body: 'texto' }).title, 'Título ok');
  assert.equal(escapeHtml('<script>alert(1)</script>'), '&lt;script&gt;alert(1)&lt;/script&gt;');
  assert.equal(parseId('1 OR 1=1'), null);
  assert.equal(parseId('42'), 42);
});

test('upload: tipo pelos magic bytes, executável renomeado é recusado', () => {
  assert.equal(detectImageType(PNG_1PX).ext, 'png');
  assert.equal(detectImageType(Buffer.from('MZ\x90\x00 programa falso renomeado')), null);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'blog-up-'));
  assert.ok(saveImage(Buffer.from('#!/bin/sh\necho oi'), dir).error);
  const saved = saveImage(PNG_1PX, dir);
  assert.match(saved.filename, /^[a-f0-9]{32}\.png$/);
  assert.ok(saveImage(Buffer.alloc(3 * 1024 * 1024, 1), dir).error);
});

test('rate limit de login', () => {
  const limiter = new RateLimiter(3, 1000);
  assert.ok(limiter.allow('ip:user', 0));
  assert.ok(limiter.allow('ip:user', 1));
  assert.ok(limiter.allow('ip:user', 2));
  assert.ok(!limiter.allow('ip:user', 3));
  assert.ok(limiter.allow('ip:user', 2000));
});

async function startServer(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'blog-'));
  const server = createApp({
    dbPath: path.join(dir, 'test.db'),
    uploadsDir: path.join(dir, 'uploads'),
    adminUser: 'admin',
    adminPassword: 'senha-de-teste',
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  return { server, base: `http://127.0.0.1:${server.address().port}` };
}

async function login(base) {
  const res = await fetch(`${base}/login`, {
    method: 'POST', redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'username=admin&password=senha-de-teste',
  });
  assert.equal(res.status, 302);
  const cookie = res.headers.get('set-cookie');
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /SameSite=Lax/);
  return cookie.split(';')[0];
}

async function csrfFrom(base, cookie) {
  const html = await (await fetch(`${base}/admin/novo`, { headers: { Cookie: cookie } })).text();
  return /name="csrf" value="([a-f0-9]+)"/.exec(html)[1];
}

test('integração: público lê, admin cria/edita/exclui, XSS e SQLi neutralizados', async (t) => {
  const { base } = await startServer(t);

  const home = await (await fetch(`${base}/`)).text();
  assert.match(home, /Bem-vindo ao meu blog/);

  // Sem sessão, painel não abre.
  const blocked = await fetch(`${base}/admin`, { redirect: 'manual' });
  assert.equal(blocked.status, 302);
  assert.equal(blocked.headers.get('location'), '/login');

  // Login errado: erro genérico, sem dizer se o usuário existe.
  const wrong = await fetch(`${base}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'username=ninguem&password=x',
  });
  assert.equal(wrong.status, 401);
  assert.match(await wrong.text(), /Credenciais inválidas/);

  const cookie = await login(base);
  const csrf = await csrfFrom(base, cookie);

  // Criar com XSS + SQL injection no título: grava como dado, exibe escapado.
  const form = new FormData();
  form.set('csrf', csrf);
  form.set('title', `<script>alert(1)</script>'; DROP TABLE posts; --`);
  form.set('body', 'Corpo do post de teste.');
  form.set('image', new Blob([PNG_1PX], { type: 'image/png' }), 'foto.png');
  const created = await fetch(`${base}/admin/posts`, {
    method: 'POST', redirect: 'manual', headers: { Cookie: cookie }, body: form,
  });
  assert.equal(created.status, 302);

  const homeAfter = await (await fetch(`${base}/`)).text();
  assert.ok(!homeAfter.includes('<script>alert(1)</script>'));
  assert.match(homeAfter, /&lt;script&gt;/);
  const imagePath = /\/uploads\/[a-f0-9]{32}\.png/.exec(homeAfter)[0];
  const image = await fetch(`${base}${imagePath}`);
  assert.equal(image.status, 200);
  assert.equal(image.headers.get('content-type'), 'image/png');
  assert.equal(image.headers.get('x-content-type-options'), 'nosniff');

  // Upload inválido é recusado.
  const badForm = new FormData();
  badForm.set('csrf', csrf);
  badForm.set('title', 'Post com arquivo falso');
  badForm.set('body', 'texto');
  badForm.set('image', new Blob([Buffer.from('MZ programa falso')], { type: 'image/png' }), 'foto.png');
  const badUpload = await fetch(`${base}/admin/posts`, {
    method: 'POST', headers: { Cookie: cookie }, body: badForm,
  });
  assert.equal(badUpload.status, 400);

  // Sem CSRF, não grava.
  const noCsrf = new FormData();
  noCsrf.set('title', 'Sem csrf aqui');
  noCsrf.set('body', 'texto');
  const forbidden = await fetch(`${base}/admin/posts`, {
    method: 'POST', headers: { Cookie: cookie }, body: noCsrf,
  });
  assert.equal(forbidden.status, 403);

  // Editar e excluir o próprio post.
  const panel = await (await fetch(`${base}/admin`, { headers: { Cookie: cookie } })).text();
  const postId = /\/admin\/posts\/(\d+)\/editar/.exec(panel)[1];
  const editForm = new FormData();
  editForm.set('csrf', csrf);
  editForm.set('title', 'Título editado');
  editForm.set('body', 'Corpo editado.');
  const edited = await fetch(`${base}/admin/posts/${postId}`, {
    method: 'POST', redirect: 'manual', headers: { Cookie: cookie }, body: editForm,
  });
  assert.equal(edited.status, 302);
  assert.match(await (await fetch(`${base}/post/${postId}`)).text(), /Título editado/);

  const deleted = await fetch(`${base}/admin/posts/${postId}/excluir`, {
    method: 'POST', redirect: 'manual',
    headers: { Cookie: cookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: `csrf=${csrf}`,
  });
  assert.equal(deleted.status, 302);
  assert.equal((await fetch(`${base}/post/${postId}`)).status, 404);
});

test('IDOR: admin não edita nem exclui post de outro autor', async (t) => {
  const { server, base } = await startServer(t);
  const other = server.db.prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)')
    .run('outro', hashPassword('outra-senha'));
  const info = server.db.prepare('INSERT INTO posts (author_id, title, body) VALUES (?, ?, ?)')
    .run(Number(other.lastInsertRowid), 'Post de outro autor', 'não mexa');
  const postId = Number(info.lastInsertRowid);

  const cookie = await login(base);
  const csrf = await csrfFrom(base, cookie);

  assert.equal((await fetch(`${base}/admin/posts/${postId}/editar`, { headers: { Cookie: cookie } })).status, 404);

  const form = new FormData();
  form.set('csrf', csrf);
  form.set('title', 'Invadido');
  form.set('body', 'x');
  const edit = await fetch(`${base}/admin/posts/${postId}`, {
    method: 'POST', headers: { Cookie: cookie }, body: form,
  });
  assert.equal(edit.status, 404);

  const del = await fetch(`${base}/admin/posts/${postId}/excluir`, {
    method: 'POST',
    headers: { Cookie: cookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: `csrf=${csrf}`,
  });
  assert.equal(del.status, 404);
  assert.match(await (await fetch(`${base}/post/${postId}`)).text(), /Post de outro autor/);
});

test('login: rate limit após 5 tentativas', async (t) => {
  const { base } = await startServer(t);
  let last;
  for (let i = 0; i < 6; i += 1) {
    last = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'username=admin&password=errada',
    });
    await last.text();
  }
  assert.equal(last.status, 429);
});
