'use strict';
const { DatabaseSync } = require('node:sqlite');
const { hashPassword } = require('./security');

// SQLite com consultas parametrizadas em tudo: nenhum valor do usuário
// entra concatenado no SQL, então não há SQL Injection.
function openDatabase(dbPath) {
  const db = new DatabaseSync(dbPath);
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS posts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      author_id INTEGER NOT NULL REFERENCES users(id),
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      image TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id),
      csrf_token TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    );
  `);
  return db;
}

function seedAdmin(db, username, password) {
  const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
  if (existing) return existing.id;
  const info = db.prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)')
    .run(username, hashPassword(password));
  return Number(info.lastInsertRowid);
}

const SEED_POSTS = [
    ['Bem-vindo ao meu blog',
      'Este blog faz parte do meu portfólio. Os posts são públicos; escrever, editar e excluir só pelo painel, com login.\n\nEstou em transição para tecnologia, estudando e construindo um projeto de cada vez, terminado e conferido. Aqui conto o que fiz, o que errei e o que aprendi.'],
    ['Operação Olist: atrasos, receita e avaliações',
      'Projeto integrado de análise de dados com Pandas, SQL, Power BI e Excel, conferindo os mesmos números nas quatro ferramentas.\n\nForam 96.470 pedidos entregues, taxa de atraso de 6,77% e avaliação média de 4,29 quando entrega no prazo contra 2,27 quando atrasa. O atraso se concentra no Nordeste. Estudo em formação, sem senioridade: o valor aqui é conferir número em mais de uma ferramenta antes de publicar.'],
    ['Controle de estoque em Java: meu almoxarifado virando código',
      'Trabalho com almoxarifado, então meu primeiro projeto Java foi controle de estoque: cadastro de produtos, entrada e saída sem deixar o estoque ficar negativo, alerta de estoque baixo, menu no terminal e persistência em SQLite.\n\n23 testes automatizados passando. Regra de negócio que eu já conhecia da operação, agora escrita e testada em código.'],
    ['Oguro NetWatch: segurança da minha rede de casa',
      'Scanner encontra aparelhos e portas da minha rede local, monitor guarda o retrato e alerta mudanças, e analisador lê as conexões ativas. Três módulos em um comando só, 11 testes passando.\n\nLimite honesto e documentado: só a minha própria rede. Ferramenta de estudo, não de invasão.'],
    ['Spring Boot: o comentário que corrigiu meu projeto',
      'Publiquei uma API de estoque em Java 21 e Spring Boot 3 e recebi comentários apontando um problema real: duas saídas simultâneas podiam deixar o saldo negativo.\n\nCorrigi com UPDATE atômico no banco, resposta 409 quando não há saldo sem gravar movimento, histórico de movimentos e teste de concorrência com 20 saídas simultâneas. Testes 7/7. Deploy na AWS ainda não feito: preparado, sem gastar nuvem à toa.'],
    ['Chat em tempo real com salas',
      'Conversa sem recarregar a página: salas isoladas, quem está online ao vivo e histórico recente ao entrar. Node.js só com módulos nativos, WebSocket próprio, 8 testes passando.\n\nSegurança no desenho: validação de entrada, XSS escapado e limite contra flood. Sem login ainda: apelido não é identidade, e isso está escrito no README.'],
    ['Meu portfólio no ar',
      'Reuni os projetos em um site: análise Olist, estoque em Java, NetWatch, API Spring Boot e chat em tempo real, cada um com link para o código.\n\nA regra que sigo: um projeto de cada vez, terminado, testado e conferido antes de publicar. Qualidade antes de quantidade.'],
    ['Loja virtual com estoque que nunca fica negativo',
      'Catálogo, carrinho, checkout com pagamento de teste simulado e pedidos. Nenhum cartão real: só tokens de teste aprovado e recusado.\n\nA regra central veio do almoxarifado e do projeto Spring Boot: baixar estoque com UPDATE atômico conferindo saldo na mesma operação. Vinte compras simultâneas disputando cinco unidades resultam em cinco pedidos e estoque zero, nunca negativo. Pedido só abre com token do comprador, contra IDOR. Testes 7/7.'],
    ['Meus critérios: código limpo e segurança',
      'Dois critérios fundamentais em todos os meus projetos.\n\nCódigo limpo: nome que explica, função pequena fazendo uma coisa, erro claro, teste antes de publicar e checklist antes de cada commit.\n\nSegurança: nenhum secret no frontend, entrada sempre validada, consulta parametrizada contra SQL Injection, saída escapada contra XSS, permissão conferida contra IDOR, senha só com hash forte, limite contra abuso de requisições, rota administrativa protegida e mensagem de erro que não vaza dado interno.\n\nProjeto bonito com vazamento não vale nada.\n\nDesde 30/12/2026, o README de cada projeto meu explica esses parâmetros e marca o que não se aplica àquele projeto, sem afirmar proteção que ele não tem. Regra permanente, inclusive nos próximos.'],
    ['Blog no ar: site público, painel local',
      'O blog agora tem endereço público funcionando: paulohenriquesg77.github.io/blog/. Os posts são gerados como página estática e hospedados de graça no GitHub Pages, sem cartão e sem servidor ligado cobrando por hora.\n\nO painel administrativo continua local, com login, SQLite e upload validado. Essa separação é de propósito: o público lê os posts, mas nenhuma tela de login nem senha de demonstração fica exposta na internet.\n\nLimite honesto: publicar post novo exige gerar a página estática de novo. Para o meu momento, é a troca certa: custo zero, superfície de ataque menor e conteúdo no ar.'],
    ['Webhook idempotente: processar uma vez só, mesmo com reenvio',
      'Gateway de pagamento reenvia webhook quando a resposta demora. Se o receptor processa de novo, o mesmo pedido pago baixa estoque duas vezes.\n\nConstruí um receptor que processa cada evento uma única vez: assinatura HMAC com segredo só no ambiente do servidor, timestamp com tolerância de cinco minutos contra replay, e idempotência por event id único no banco, na mesma transação do efeito. Reenvio idêntico responde duplicate sem reprocessar; mesmo id com payload diferente responde 409 e nunca sobrescreve.\n\nDez entregas simultâneas do mesmo evento resultam em um processamento só. Testes 10/10, incluindo assinatura errada, replay antigo e flood. Limite honesto: roda local, sem deploy público; em produção seria atrás de HTTPS.'],
    ['RFM: 97% compra uma vez só — quem vale reativar?',
      'Segmentei os clientes da Olist por recência, frequência e valor (RFM), conferindo os mesmos totais em SQL e Pandas: 96.477 pedidos entregues com pagamento, 93.357 clientes únicos e R$ 15.422.461,77 de receita, com referência em 30/08/2018.\n\nO número que muda a conversa: só 2.801 clientes (3,00%) compraram mais de uma vez. E a maior fatia da receita, 29,24%, está no segmento Em risco valiosos: 14.535 clientes que gastavam bem (ticket médio de R$ 310,26) e estão há 393 dias sem comprar, em média. Reativar quem já provou valor vem antes de caçar cliente novo.\n\nDo outro lado, 18.051 clientes Novos (recência média de 45 dias) seguram 19,12% da receita: se esfriarem, viram o próximo "em risco". Os Campeões são só 989, com o maior ticket, R$ 371,84.\n\nLimites honestos: com 97% de compra única, a frequência quase não separa ninguém; o dataset é de 2016 a 2018, então é estudo de método, não campanha real; e um pedido entregue sem pagamento ficou fora do recorte. Agrupar por customer_unique_id, e não por customer_id, foi o detalhe que fez a recompra aparecer.'],
    ['Cohort: depois da primeira compra, quase ninguém volta',
      'Agrupei os clientes da Olist pelo mês da primeira compra (coorte) e medi quantos compram de novo nos meses seguintes, conferindo a matriz inteira em SQL e Pandas: 96.477 pedidos entregues com pagamento e 93.357 clientes únicos.\n\nO heatmap é quase todo apagado: retenção de 0,48% no mês 1 (421 de 87.213 clientes), 0,26% no mês 3 e nenhum mês depois do primeiro acima de 1%. Só 1,75% volta alguma vez em até seis meses. E não é uma coorte ruim: acontece em todas, de 2017 a 2018, enquanto as coortes novas chegam cada vez maiores.\n\nDetalhe que aprendi: célula que ainda não pôde ser observada no fim da base fica vazia, nunca zero. Zero afirmaria "ninguém voltou" sem ter dado para saber — é o erro clássico de cohort. Outro detalhe: dos 2.801 que recompram, 1.108 fazem a segunda compra no mesmo mês, então a retenção mensal é ainda menor que os 3,00% de recompra do projeto RFM.\n\nRecomendação: atacar a segunda compra nos primeiros 90 dias vale mais que caçar cliente novo. Limites honestos: com 97% de compra única, diferença pequena entre coortes é ruído; e pode ser mix de categoria que não se recompra, não insatisfação. Próximo passo seria cohort por categoria.'],
    ['Portfólio ganhou navbar e projetos por categoria',
      'Meu portfólio cresceu rápido: Olist, Java, Spring Boot, chat, blog, loja, webhook, RFM e cohort. Com tanto projeto, faltava uma forma simples de circular pela página e de entender o que cada projeto prova.\n\nAdicionei uma navbar fixa no topo, no mesmo estilo escuro do site: Paulo H ツ à esquerda e atalhos para Início, Sobre, Projetos, Blog, GitHub, LinkedIn e Instagram. No celular, os links viram um menu com botão próprio. Acessibilidade entrou no desenho: navegação identificada para leitor de tela, botão informando se o menu está aberto ou fechado, foco visível no teclado, fechamento com Esc e âncoras que não escondem o título atrás da barra fixa.\n\nA seção Sobre mim agora reúne habilidades e competências demonstradas nos projetos: conferir o mesmo número em SQL e Pandas, traduzir operação em regra como estoque nunca negativo, segurança desde o desenho, testar e documentar limites. Sem inventar competência: cada item aponta para projeto publicado.\n\nE os projetos foram divididos por categoria. Análise de dados: Olist, RFM e cohort. Backend: estoque em Java, API Spring Boot e webhook idempotente. Fullstack: chat em tempo real, blog com painel e loja virtual. Cibersegurança: Oguro NetWatch, estudo defensivo só na minha própria rede. Cada card também ganhou badges com as skills usadas naquele projeto — SQL e Pandas no RFM, HMAC e idempotência no webhook, WebSocket no chat — com texto legível, não só ícone, para quem usa leitor de tela entender igual.\n\nPortfólio bom não é só projeto bom; é projeto fácil de achar e de entender.\n\nAjuste final no topo: tirei o badge de localização que ficava acima do meu nome no hero. A informação continua no Sobre mim; a primeira tela ficou mais limpa, direto no nome e no que eu faço.\n\nA navbar também ganhou comportamento de rolagem: ela desaparece suavemente quando rolo a página para baixo e reaparece quando rolo para cima. No topo, ela fica visível. Se o menu mobile estiver aberto ou o foco do teclado estiver dentro da navegação, ela não some — efeito visual não pode atrapalhar quem está usando o menu.'],
    ['Chat hospedado: demo no ar, limite declarado',
      'O chat em tempo real ganhou endereço público: paulohenriquesg77.github.io/chat/. Dá para abrir, escolher apelido e sala e conversar — entre abas do mesmo navegador.\n\nPor que assim: hospedar o servidor WebSocket de verdade exige processo ligado em algum serviço, com custo ou conta nova. A página estática no GitHub Pages é grátis, sem cartão e verificável por qualquer pessoa. Com BroadcastChannel, duas abas na mesma sala trocam mensagem, presença e histórico local de verdade, sem simulação.\n\nLimite honesto, escrito na própria página: pessoas em outros aparelhos não se veem na demo. Multiusuário real continua sendo o servidor Node do repositório, com salas isoladas, validação, XSS escapado e limite contra flood, testes 8/8. Demo que finge ser produção engana recrutador; demo com limite declarado mostra critério.'],
    ['Chat: perfis de teste para não testar sozinho no vazio',
      'Quem abre a demo do chat sozinho via uma sala vazia. Agora a página traz 8 perfis fictícios já cadastrados para testar, dois por sala: Ana (teste) e Elisa (teste) em dados, Bruno (teste) e Gabi (teste) em java, Carla (teste) e Felipe (teste) em geral, Diego (teste) e Heitor (teste) em estudos.\n\nClicar em um perfil entra rápido na sala dele, que já abre com mensagens de exemplo e respostas automáticas simuladas, com opção de desligar. Dá para sentir salas, presença e conversa sem precisar de outra pessoa na hora.\n\nLimite honesto, escrito na tela: perfil de teste não é pessoa real, não tem senha nem conta, e a presença dele é simulada, separada da lista de quem está online de verdade nas abas do navegador. Simulação declarada ajuda a testar; simulação escondida engana.'],
    ['Chat: cadastro local e alerta de uso, sem fingir servidor',
      'A demo do chat ganhou mais seções: perfis de teste, criar cadastro, alertas e sala. O cadastro é local, só no navegador de quem usa: nome, sala favorita e bio para entrar rápido depois, sem ir para servidor nenhum. Senha é opcional e só de demonstração, guardada apenas como hash com salt, com aviso na tela para não usar senha real — hash local não é conta de verdade.\n\nOs alertas avisam quando alguém entra ou manda mensagem em outra aba do mesmo navegador, ou quando um perfil de teste responde: aviso visual na página, som curto opcional, contador no título da aba e notificação do navegador, só com permissão.\n\nLimite honesto: sem servidor ligado, não existe alerta de uso em outro aparelho nem com a página fechada. Isso seria push de verdade, com o servidor WebSocket em produção. Prometer alerta total numa página estática seria mentira; entregar o alerta possível, com o limite escrito, é critério.'],
    ['Chat simplificado: menos texto, direto para a conversa',
      'A demo do chat tinha informação demais logo no início. Simplifiquei a tela: agora ela abre limpa, só com apelido, sala e conversa. A navbar ganhou dois botões: Cadastro e Informações importantes, que abrem em modal quando a pessoa quer ver.\n\nTambém reduzi os perfis fictícios: ficam só duas pessoas de teste online na sala geral, Carla (teste) e Felipe (teste), suficientes para testar sem virar vitrine. Cadastro local, alertas e os limites honestos continuam existindo, mas recolhidos nos modais.\n\nLimite que não muda: a demo conversa entre abas do mesmo navegador e perfil de teste não é pessoa real. Interface boa mostra primeiro a tarefa; explicação importante fica acessível, não empilhada na entrada.'],
    ['Chat refeito: conversas, grupos e chatbots que respondem',
      'Refiz a demo do chat inspirado nos mensageiros corporativos: barra lateral com a lista de conversas, busca, avatares com iniciais, presença e a conversa aberta ao lado. No celular, a lista ocupa a tela e tocar numa conversa abre o bate-papo, com botão de voltar.\n\nSão seis conversas individuais — Carla, Felipe, Ana, Bruno, Elisa e Gabi, todos perfis fictícios — e três grupos: Equipe de Dados, Backend Java e Geral da operação. Carla e Felipe ficam online em destaque. Cada mensagem que você manda recebe resposta do chatbot daquela conversa, com contexto simples por palavra-chave: falar de estoque, SQL, Power BI, Java ou segurança muda a resposta. Nos grupos, dois membros respondem em sequência, com indicador de digitando.\n\nLimite honesto, no modal de Informações importantes: os perfis são chatbots fictícios rodando nesta página, o cadastro é só o nome salvo neste navegador e nada sai do aparelho. Multiusuário real continua sendo o servidor WebSocket do repositório. A navbar mantém Cadastro e Informações importantes, como pedi antes — tela limpa, explicação acessível.'],
    ['Chat: WebSocket real preparado, falta só a conta gratuita',
      'O chat ganhou o caminho para sair da demo: o servidor WebSocket está pronto para hospedagem gratuita no Render ou no Railway, e a página do chat já tenta conectar nele de verdade.\n\nO que foi preparado: servidor ouvindo na PORT que a plataforma injeta, CORS e origem do WebSocket liberados só para o meu portfólio (sem curinga), rota /health para a plataforma conferir se está vivo, render.yaml e Dockerfile no repositório, e na página um selo de status — “Tempo real conectado” quando conecta, “Demo local · chatbots” quando não há servidor. A conversa “Sala geral · tempo real” é a das pessoas de verdade; se o servidor não responder, os chatbots continuam funcionando como fallback, sem fingir conexão. Testes 9/9, incluindo origem estranha recusada com 403.\n\nO que falta, honestamente: criar a conta gratuita no Render (sem cartão no plano free), conectar o repositório pelo Blueprint e colar a URL wss no chat. Não criei conta em meu nome nem no de ninguém — conta é decisão do dono. E o limite do grátis fica declarado: o serviço dorme sem uso e a primeira conexão pode demorar cerca de um minuto para acordar.'],
  ];

function seedSamplePosts(db, authorId) {
  const insert = db.prepare('INSERT INTO posts (author_id, title, body) VALUES (?, ?, ?)');
  const exists = db.prepare('SELECT id FROM posts WHERE title = ?');
  for (const [title, body] of SEED_POSTS) if (!exists.get(title)) insert.run(authorId, title, body);
}

module.exports = { openDatabase, seedAdmin, seedSamplePosts, SEED_POSTS };
