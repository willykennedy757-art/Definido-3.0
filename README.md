# MiraFriends + Mira DM — servidor compartilhado 1.3

Backend inicial compartilhado para os aplicativos MiraFriends e Mira DM.

## Requisitos
- Node.js 22.x
- npm

## Rodar localmente
1. Copie `.env.example` para `.env`.
2. Preencha `JWT_SECRET`, `ADMIN_EMAIL` e `ADMIN_PASSWORD` com valores próprios e fortes.
3. Execute `npm install`.
4. Execute `npm start`.
5. A API ficará em `http://localhost:3000` (ou na porta definida em `PORT`).

## Publicar no Render
- Build Command: `npm install`
- Start Command: `npm start`
- Runtime: Node 22
- Configure `CORS_ORIGINS` com os domínios exatos dos clientes, separados por vírgula.
- Configure `ADMIN_EMAIL` e `ADMIN_PASSWORD` como variáveis secretas.
- Mantenha o disco persistente montado em `/var/data`; o banco usa `DATABASE_PATH=/var/data/mirafriends.sqlite`.

## Rotas principais
- `GET /health` — estado básico do serviço
- `POST /api/auth/register` — criar conta
- `POST /api/auth/login` — entrar
- `GET /api/me` — perfil autenticado
- `PATCH /api/me` — atualizar nome/foto/biografia
- `GET /api/posts` e `POST /api/posts` — publicações
- `POST /api/reports` — denunciar conteúdo
- `GET /api/admin/overview` — resumo administrativo
- `GET /api/admin/reports` — fila de denúncias
- `PATCH /api/admin/reports/:id` — atualizar denúncia
- `GET /api/admin/users` — listar usuários
- `PATCH /api/admin/users/:id/suspend` — suspender/reativar usuário
- `GET /api/admin/audit` — histórico administrativo
- WebSocket `/ws?room=...` — sinalização em salas isoladas

## Segurança e limites atuais
- O papel `analyst` é somente leitura.
- Moderadores não podem suspender usuários nem decidir sobre denúncias de nível administrativo.
- Nenhum administrador recebe acesso geral às mensagens privadas. Este servidor não oferece rota de leitura de DMs.
- Denúncias armazenam somente o conteúdo específico enviado pelo denunciante.
- O WebSocket encaminha mensagens somente a clientes da mesma sala.
- Este é um backend-base, não uma plataforma pronta para produção. Ainda faltam verificação de e-mail, recuperação de conta, políticas legais, moderação de mídia real, armazenamento seguro de mídia, testes de carga/segurança e integração completa dos clientes.

Não publique o arquivo `.env` nem compartilhe segredos. Não use senhas de produção em repositórios.
