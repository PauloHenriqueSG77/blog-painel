'use strict';
// Gera a versão pública estática do blog (GitHub Pages).
// Só posts: nenhum login, painel ou senha vai para a página pública.
const fs = require('node:fs');
const path = require('node:path');
const { SEED_POSTS } = require('../src/db');
const { escapeHtml } = require('../src/security');

function slug(title) {
  return title.normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
}
function paragraphs(body) {
  return body.split('\n\n').map((p) => `<p>${escapeHtml(p)}</p>`).join('\n');
}
const posts = [...SEED_POSTS].reverse();
const index = posts.map(([title]) =>
  `<li><a href="#${slug(title)}">${escapeHtml(title)}</a></li>`).join('\n');
const articles = posts.map(([title, body]) => `<article class="card" id="${slug(title)}">
<h2>${escapeHtml(title)}</h2>
${paragraphs(body)}
</article>`).join('\n');
const html = `<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Blog — Paulo Henrique ツ</title>
<meta name="description" content="Blog de Paulo Henrique: projetos de dados e programação, o que fiz, o que errei e o que aprendi.">
<style>
:root{color-scheme:dark;--bg:#100E14;--card:#201C28;--text:#F5F1EA;--muted:#B8B0C4;--orange:#F97316;--red:#DC2626;--line:#3A2E4D}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;line-height:1.65}
.wrap{max-width:820px;margin:0 auto;padding:0 20px}
header{padding:56px 0 24px;text-align:center}
h1{font-size:clamp(2.2rem,6vw,3.4rem);margin:0}h1 span{color:var(--orange)}
.sub{color:var(--muted)}a{color:var(--orange)}
nav{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:18px 28px;margin:24px 0}
nav li{margin:6px 0}.card{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:28px;margin:20px 0}
.card h2{margin-top:0}.card p{color:var(--muted)}
footer{padding:32px 0 48px;text-align:center;color:var(--muted);position:relative}
.oguro{position:absolute;right:20px;bottom:10px;font-size:11px;opacity:.45}
</style>
</head>
<body>
<header><div class="wrap">
<h1>Blog <span>ツ</span></h1>
<p class="sub">Paulo Henrique — projetos, erros e aprendizados, um de cada vez.</p>
<p><a href="../">Portfólio</a> · <a href="https://github.com/PauloHenriqueSG77/blog-painel">Código no GitHub</a></p>
</div></header>
<main><div class="wrap">
<nav><strong>Posts</strong><ul>
${index}
</ul></nav>
${articles}
</div></main>
<footer><div class="wrap">
<p>Página pública estática. O painel de escrita roda só local, sem login exposto.</p>
<span class="oguro">oguro</span>
</div></footer>
</body>
</html>
`;
const out = process.argv[2] || path.join(__dirname, '..', 'dist', 'index.html');
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, html);
console.log(`Blog estático gerado: ${out} (${posts.length} posts)`);
