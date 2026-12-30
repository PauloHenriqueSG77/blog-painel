'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { openDatabase, seedAdmin, seedSamplePosts } = require('./db');
const { verifyPassword, escapeHtml, randomToken, tokenHash, RateLimiter } = require('./security');
const { validatePost, validateLogin, parseId } = require('./validate');
const { saveImage, MAX_IMAGE_BYTES, SAFE_FILENAME, CONTENT_TYPES } = require('./upload');

const MAX_BODY_BYTES = MAX_IMAGE_BYTES + 64 * 1024;
const SESSION_MS = 8 * 60 * 60 * 1000;

function createApp(options = {}) {
  const dbPath = options.dbPath || process.env.DB_PATH || path.join(__dirname, '..', 'data.db');
  const uploadsDir = options.uploadsDir || path.join(__dirname, '..', 'uploads');
  const adminUser = options.adminUser || process.env.ADMIN_USER || 'admin';
  // Senha demo só para rodar local. Em produção, defina ADMIN_PASSWORD no ambiente.
  const adminPassword = options.adminPassword || process.env.ADMIN_PASSWORD || 'trocar-esta-senha';
  const db = openDatabase(dbPath);
  const adminId = seedAdmin(db, adminUser, adminPassword);
  seedSamplePosts(db, adminId);
  const loginLimiter = new RateLimiter(5, 10 * 60 * 1000); // 5 tentativas / 10 min

  const queries = {
    userByName: db.prepare('SELECT id, username, password_hash FROM users WHERE username = ?'),
    posts: db.prepare('SELECT id, title, body, image, created_at FROM posts ORDER BY id DESC'),
    postById: db.prepare('SELECT id, author_id, title, body, image, created_at FROM posts WHERE id = ?'),
    insertPost: db.prepare('INSERT INTO posts (author_id, title, body, image) VALUES (?, ?, ?, ?)'),
    // IDOR/BOLA: editar/excluir exige ser o autor, conferido no próprio UPDATE/DELETE.
    updatePost: db.prepare(`UPDATE posts SET title = ?, body = ?, image = COALESCE(?, image),
      updated_at = datetime('now') WHERE id = ? AND author_id = ?`),
    deletePost: db.prepare('DELETE FROM posts WHERE id = ? AND author_id = ?'),
    insertSession: db.prepare('INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at) VALUES (?, ?, ?, ?)'),
    sessionByHash: db.prepare('SELECT user_id, csrf_token, expires_at FROM sessions WHERE token_hash = ?'),
    deleteSession: db.prepare('DELETE FROM sessions WHERE token_hash = ?'),
  };

  function send(res, status, body, contentType = 'text/html; charset=utf-8', extra = {}) {
    res.writeHead(status, {
      'Content-Type': contentType,
      'Content-Security-Policy': "default-src 'self'; img-src 'self'; style-src 'self'; script-src 'none'; base-uri 'none'; form-action 'self'",
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      ...extra,
    });
    res.end(body);
  }

  // Erro genérico: nada de stack, SQL ou detalhe interno para o usuário.
  function fail(res, status, message) {
    send(res, status, layout('Erro', `<h1>${status}</h1><p>${escapeHtml(message)}</p><p><a href="/">Voltar</a></p>`));
  }

  function layout(title, content, session) {
    const nav = session
      ? '<a href="/admin">Painel</a> · <a href="/admin/novo">Novo post</a>'
      : '<a href="/login">Entrar</a>';
    return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} · Blog do Paulo</title><link rel="stylesheet" href="/style.css"></head>
<body><header><a class="brand" href="/">Blog do Paulo ツ</a><nav>${nav}</nav></header>
<main>${content}</main><footer>Paulo Henrique · Feira de Santana - BA <span class="oguro">oguro</span></footer></body></html>`;
  }

  function postCard(post) {
    const img = post.image && SAFE_FILENAME.test(post.image)
      ? `<img class="cover" src="/uploads/${post.image}" alt="">` : '';
    return `<article class="card">${img}<h2><a href="/post/${post.id}">${escapeHtml(post.title)}</a></h2>
<p>${escapeHtml(post.body.slice(0, 220))}${post.body.length > 220 ? '…' : ''}</p>
<small>${escapeHtml(post.created_at)}</small></article>`;
  }

  function parseCookies(req) {
    const cookies = {};
    for (const part of String(req.headers.cookie || '').split(';')) {
      const [name, ...rest] = part.trim().split('=');
      if (name) cookies[name] = rest.join('=');
    }
    return cookies;
  }

  function currentSession(req) {
    const token = parseCookies(req).session;
    if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;
    const row = queries.sessionByHash.get(tokenHash(token));
    if (!row || row.expires_at < Date.now()) return null;
    return { userId: row.user_id, csrf: row.csrf_token, token };
  }

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = []; let size = 0;
      req.on('data', (chunk) => {
        size += chunk.length;
        if (size > MAX_BODY_BYTES) { reject(new Error('payload')); req.destroy(); return; }
        chunks.push(chunk);
      });
      req.on('end', () => resolve(Buffer.concat(chunks)));
      req.on('error', reject);
    });
  }

  // Parser multipart mínimo: campos de texto + um arquivo. Sem dependência externa.
  function parseMultipart(buffer, contentType) {
    const match = /boundary=(.+)$/.exec(contentType || '');
    if (!match) return null;
    const boundary = Buffer.from(`--${match[1].trim()}`);
    const fields = {}; let file = null;
    let start = buffer.indexOf(boundary);
    while (start !== -1) {
      const headerEnd = buffer.indexOf('\r\n\r\n', start);
      if (headerEnd === -1) break;
      const header = buffer.toString('utf8', start, headerEnd);
      const next = buffer.indexOf(boundary, headerEnd + 4);
      if (next === -1) break;
      const data = buffer.subarray(headerEnd + 4, next - 2); // tira o \r\n final
      const name = /name="([^"]+)"/.exec(header)?.[1];
      if (name === 'image' && /filename="[^"]+"/.test(header)) file = Buffer.from(data);
      else if (name) fields[name] = data.toString('utf8');
      start = next;
      if (buffer.toString('utf8', start + boundary.length, start + boundary.length + 2) === '--') break;
    }
    return { fields, file };
  }

  async function readForm(req) {
    const buffer = await readBody(req);
    const type = req.headers['content-type'] || '';
    if (type.startsWith('multipart/form-data')) return parseMultipart(buffer, type) || { fields: {}, file: null };
    return { fields: Object.fromEntries(new URLSearchParams(buffer.toString('utf8'))), file: null };
  }

  function editorForm({ action, csrf, post = {}, error = '' }) {
    return layout(post.id ? 'Editar post' : 'Novo post', `
<h1>${post.id ? 'Editar' : 'Novo'} post</h1>
${error ? `<p class="error">${escapeHtml(error)}</p>` : ''}
<form method="post" action="${action}" enctype="multipart/form-data">
<input type="hidden" name="csrf" value="${csrf}">
<label>Título <input name="title" maxlength="120" required value="${escapeHtml(post.title || '')}"></label>
<label>Texto <textarea name="body" rows="10" maxlength="10000" required>${escapeHtml(post.body || '')}</textarea></label>
<label>Imagem de capa (PNG/JPG/GIF/WebP, máx. 2 MB) <input type="file" name="image" accept="image/png,image/jpeg,image/gif,image/webp"></label>
<button type="submit">Salvar</button></form>`, true);
  }

  async function handle(req, res) {
    const url = new URL(req.url, 'http://localhost');
    const route = url.pathname;
    const session = currentSession(req);
    try {
      if (req.method === 'GET' && route === '/health') return send(res, 200, 'ok', 'text/plain');
      if (req.method === 'GET' && route === '/style.css') {
        return send(res, 200, fs.readFileSync(path.join(__dirname, '..', 'public', 'style.css')), 'text/css');
      }
      if (req.method === 'GET' && route.startsWith('/uploads/')) {
        const filename = route.slice('/uploads/'.length);
        if (!SAFE_FILENAME.test(filename)) return fail(res, 404, 'Não encontrado.');
        const filePath = path.join(uploadsDir, filename);
        if (!fs.existsSync(filePath)) return fail(res, 404, 'Não encontrado.');
        return send(res, 200, fs.readFileSync(filePath), CONTENT_TYPES[filename.split('.').pop()],
          { 'Content-Security-Policy': "default-src 'none'; sandbox" });
      }
      if (req.method === 'GET' && route === '/') {
        const posts = queries.posts.all();
        return send(res, 200, layout('Início',
          `<h1>Posts</h1>${posts.length ? posts.map(postCard).join('') : '<p>Nenhum post ainda.</p>'}`, session));
      }
      const postMatch = /^\/post\/([^/]+)$/.exec(route);
      if (req.method === 'GET' && postMatch) {
        const id = parseId(postMatch[1]);
        const post = id && queries.postById.get(id);
        if (!post) return fail(res, 404, 'Post não encontrado.');
        const img = post.image && SAFE_FILENAME.test(post.image)
          ? `<img class="cover" src="/uploads/${post.image}" alt="">` : '';
        const paragraphs = post.body.split(/\n{2,}/).map((p) => `<p>${escapeHtml(p)}</p>`).join('');
        return send(res, 200, layout(post.title,
          `<article>${img}<h1>${escapeHtml(post.title)}</h1><small>${escapeHtml(post.created_at)}</small>${paragraphs}</article>`, session));
      }
      if (req.method === 'GET' && route === '/login') {
        if (session) { res.writeHead(302, { Location: '/admin' }); return res.end(); }
        return send(res, 200, layout('Entrar', `<h1>Entrar</h1>
<form method="post" action="/login">
<label>Usuário <input name="username" maxlength="40" required autocomplete="username"></label>
<label>Senha <input type="password" name="password" maxlength="200" required autocomplete="current-password"></label>
<button type="submit">Entrar</button></form>`));
      }
      if (req.method === 'POST' && route === '/login') {
        const { fields } = await readForm(req);
        const input = validateLogin(fields);
        const key = `${req.socket.remoteAddress}:${input.username || ''}`;
        if (!loginLimiter.allow(key)) return fail(res, 429, 'Muitas tentativas. Aguarde alguns minutos.');
        const user = input.username && queries.userByName.get(input.username);
        // Mesma resposta para usuário inexistente e senha errada: sem enumeração.
        if (!user || !verifyPassword(input.password || '', user.password_hash)) {
          return fail(res, 401, 'Credenciais inválidas.');
        }
        const token = randomToken();
        queries.insertSession.run(tokenHash(token), user.id, randomToken(), Date.now() + SESSION_MS);
        res.writeHead(302, {
          Location: '/admin',
          'Set-Cookie': `session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_MS / 1000}`,
        });
        return res.end();
      }

      // Daqui para baixo: só admin autenticado. Rota administrativa não responde sem sessão.
      if (route.startsWith('/admin') || route === '/logout') {
        if (!session) { res.writeHead(302, { Location: '/login' }); return res.end(); }
        if (req.method === 'POST' && route === '/logout') {
          queries.deleteSession.run(tokenHash(session.token));
          res.writeHead(302, { Location: '/', 'Set-Cookie': 'session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0' });
          return res.end();
        }
        if (req.method === 'GET' && route === '/admin') {
          const posts = queries.posts.all();
          const rows = posts.map((post) => `<li><a href="/post/${post.id}">${escapeHtml(post.title)}</a>
<a href="/admin/posts/${post.id}/editar">Editar</a>
<form class="inline" method="post" action="/admin/posts/${post.id}/excluir">
<input type="hidden" name="csrf" value="${session.csrf}"><button type="submit">Excluir</button></form></li>`).join('');
          return send(res, 200, layout('Painel', `<h1>Painel</h1><p><a href="/admin/novo">Novo post</a></p>
<ul>${rows || '<li>Nenhum post.</li>'}</ul>
<form method="post" action="/logout"><button type="submit">Sair</button></form>`, session));
        }
        if (req.method === 'GET' && route === '/admin/novo') {
          return send(res, 200, editorForm({ action: '/admin/posts', csrf: session.csrf }));
        }
        const editMatch = /^\/admin\/posts\/([^/]+)\/editar$/.exec(route);
        if (req.method === 'GET' && editMatch) {
          const id = parseId(editMatch[1]);
          const post = id && queries.postById.get(id);
          if (!post || post.author_id !== session.userId) return fail(res, 404, 'Post não encontrado.');
          return send(res, 200, editorForm({ action: `/admin/posts/${id}`, csrf: session.csrf, post }));
        }
        if (req.method === 'POST' && (route === '/admin/posts' || /^\/admin\/posts\/[^/]+(\/excluir)?$/.test(route))) {
          const { fields, file } = await readForm(req);
          if (fields.csrf !== session.csrf) return fail(res, 403, 'Sessão expirada. Recarregue a página.');
          const deleteMatch = /^\/admin\/posts\/([^/]+)\/excluir$/.exec(route);
          if (deleteMatch) {
            const id = parseId(deleteMatch[1]);
            const info = id && queries.deletePost.run(id, session.userId);
            if (!info || info.changes === 0) return fail(res, 404, 'Post não encontrado.');
            res.writeHead(302, { Location: '/admin' }); return res.end();
          }
          const input = validatePost(fields);
          const updateMatch = /^\/admin\/posts\/([^/]+)$/.exec(route);
          if (input.error) {
            return send(res, 400, editorForm({
              action: route, csrf: session.csrf,
              post: { id: updateMatch ? 1 : null, title: fields.title, body: fields.body }, error: input.error,
            }));
          }
          let image = null;
          if (file && file.length > 0) {
            const saved = saveImage(file, uploadsDir);
            if (saved.error) {
              return send(res, 400, editorForm({
                action: route, csrf: session.csrf,
                post: { id: updateMatch ? 1 : null, title: input.title, body: input.body }, error: saved.error,
              }));
            }
            image = saved.filename;
          }
          if (updateMatch) {
            const id = parseId(updateMatch[1]);
            const info = id && queries.updatePost.run(input.title, input.body, image, id, session.userId);
            if (!info || info.changes === 0) return fail(res, 404, 'Post não encontrado.');
          } else {
            queries.insertPost.run(session.userId, input.title, input.body, image);
          }
          res.writeHead(302, { Location: '/admin' }); return res.end();
        }
      }
      return fail(res, 404, 'Não encontrado.');
    } catch (error) {
      console.error(error); // detalhe só no log interno
      if (!res.headersSent) return fail(res, 500, 'Algo deu errado. Tente de novo.');
      return res.end();
    }
  }

  const server = http.createServer(handle);
  server.db = db;
  return server;
}

module.exports = { createApp };
