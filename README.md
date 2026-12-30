# Blog com painel — Paulo Henrique ツ

Projeto de portfólio: blog com posts públicos e painel administrativo para
criar, editar e excluir posts, com upload de imagem de capa.

**Blog público no ar: https://paulohenriquesg77.github.io/blog/** — versão
estática dos posts, hospedada de graça no GitHub Pages. O painel de escrita
roda só local: nenhuma tela de login nem senha de demonstração fica exposta
na internet.

Node.js só com módulos nativos (sem dependência externa) e SQLite
(`node:sqlite`, Node 22+).

## Como rodar

```bash
npm test    # 7 testes
npm start   # painel local em http://127.0.0.1:3000
npm run build:static -- <destino>/index.html  # gera a página pública estática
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
- Site público é estático (GitHub Pages): post novo exige gerar a página de
  novo com `build:static`. Painel continua local; para expor o painel
  faltariam HTTPS (cookie `Secure`), hospedagem e backup do banco/uploads.
- Conteúdo do post é texto puro com parágrafos, sem Markdown/HTML.

## Estrutura

```
src/app.js       rotas, sessão, CSRF, páginas
src/db.js        SQLite, tabelas e seeds
src/security.js  scrypt, escape HTML, tokens, rate limit
src/validate.js  validação de entrada
src/upload.js    magic bytes, tamanho, nome seguro
test/blog.test.js
scripts/build-static.js  gera a página pública estática dos posts
```

## Parâmetros de segurança e código limpo

Regra permanente dos meus projetos (definida em 30/12/2026): revisar antes de publicar — nenhum segredo no frontend, entradas validadas, consultas parametrizadas, saída escapada contra XSS, permissão conferida em acesso por id (IDOR/BOLA), servidor sem chamar endereço arbitrário (SSRF), senha só com hash forte e salt, limite contra abuso de requisições, rotas administrativas sem exposição/enumeração e erro genérico para o usuário. Código limpo: nomes claros, funções pequenas com uma responsabilidade, erro explícito, testes das regras e refatoração sem mudar comportamento. Abaixo, o que se aplica **neste** projeto — sem afirmar proteção que ele não tem.

- **Aplica:** nenhum segredo no frontend/repositório (produção só por variável de ambiente); senha com hash scrypt + salt e comparação em tempo constante; sessão `HttpOnly`/`SameSite=Lax` com token só como hash; CSRF nos formulários do painel; SQL parametrizado; saída escapada e CSP `script-src 'none'` (XSS); upload conferido por magic bytes, tamanho máximo, nome aleatório e servido sem executar; IDOR conferido com `author_id` no UPDATE/DELETE; login com erro genérico e rate limit; erro curto para usuário, detalhe só no log.
- **Não se aplica / ainda não tem:** pagamento, cadastro público de usuários e SSRF (servidor não busca URL de usuário). Site público estático no GitHub Pages, sem login exposto; painel só local (expor exigiria HTTPS/cookie `Secure`, hospedagem e backup). Login demo do README é só local, não é senha real.
- **Código limpo:** módulos separados (rotas/sessão, banco, segurança, validação, upload) e testes incluindo IDOR, upload falso e rate limit (7/7).

<sub>oguro</sub>
