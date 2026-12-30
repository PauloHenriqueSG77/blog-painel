# Blog com painel — Paulo Henrique ツ

Projeto de portfólio: blog com posts públicos e painel administrativo para
criar, editar e excluir posts, com upload de imagem de capa.

Node.js só com módulos nativos (sem dependência externa) e SQLite
(`node:sqlite`, Node 22+).

## Como rodar

```bash
npm test    # 7 testes
npm start   # http://127.0.0.1:3000
```

Login demo **só para rodar local**: usuário `admin`, senha `trocar-esta-senha`.
Não é senha real e não deve ir para produção: defina `ADMIN_USER` e
`ADMIN_PASSWORD` no ambiente do servidor (veja `.env.example`).

## O que tem

- Posts públicos: lista na página inicial e página de cada post.
- Painel com login: criar, editar e excluir posts, imagem de capa opcional.
- Sessão com cookie `HttpOnly` + `SameSite=Lax`, token guardado só como hash.
- Proteção CSRF em todos os formulários do painel.

## Segurança (critérios fundamentais dos meus projetos)

- **Senha**: hash scrypt com salt, comparação em tempo constante. Nunca texto puro.
- **SQL Injection**: SQLite com consultas parametrizadas em tudo.
- **XSS**: toda saída escapada; CSP com `script-src 'none'`.
- **Upload**: tipo conferido pelos magic bytes (executável renomeado é recusado),
  máx. 2 MB, nome aleatório gerado no servidor, servido como imagem com
  `nosniff` e CSP sandbox — nunca executado.
- **IDOR/BOLA**: editar/excluir exige ser o autor, conferido no próprio
  `UPDATE`/`DELETE ... WHERE id = ? AND author_id = ?`.
- **Enumeração**: login responde o mesmo erro para usuário inexistente e
  senha errada; rota administrativa sem sessão redireciona para o login.
- **Abuso**: rate limit de login (5 tentativas / 10 min), limite de payload.
- **Erro genérico**: usuário vê mensagem curta; detalhe só no log interno.
- **Secrets**: nenhum no frontend nem no repositório; só variável de ambiente.

## Limites honestos

- Um único admin (sem cadastro público, sem recuperação de senha).
- Sem deploy público: roda local. Para publicar, falta HTTPS (cookie `Secure`),
  hospedagem e backup do banco/uploads.
- Conteúdo do post é texto puro com parágrafos, sem Markdown/HTML.

## Estrutura

```
src/app.js       rotas, sessão, CSRF, páginas
src/db.js        SQLite, tabelas e seeds
src/security.js  scrypt, escape HTML, tokens, rate limit
src/validate.js  validação de entrada
src/upload.js    magic bytes, tamanho, nome seguro
test/blog.test.js
```

<sub>oguro</sub>
