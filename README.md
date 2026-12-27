# ze.sitespro — Criador de Sites e Apps

Plataforma brasileira para criar sites e aplicativos profissionais para negócios locais, direto do celular ou do computador. No estúdio de chat, você conversa com a **Pixie** (nossa mascote), descreve o seu negócio e ela monta uma prévia cinematográfica em segundos no painel ao lado — e aceita ajustes por texto (cor, nome, estilo, aplicativo), você edita os textos tocando neles e baixa o site pronto em um arquivo HTML.

🌐 **Use agora:** https://zeudrispk-boop.github.io/ze-sites-pro/
💬 **Atendimento no WhatsApp:** https://wa.me/5533997112701

🚀 **Publicação individual:** cada cliente pode publicar seu site com endereço público próprio no formato `/s/nomedonegocio`, servido por um Cloudflare Worker (`worker.js`) com cadastro, login e edição sem perder o link.

## Como usar

1. Abra a plataforma e descreva o site ou aplicativo que você quer (ex.: "pizzaria com cardápio e pedido no WhatsApp").
2. Escolha o tipo (site ou aplicativo) e o estilo visual. Se quiser, anexe uma imagem de referência.
3. Toque em **Criar** e acompanhe a Pixie trabalhando.
4. Edite os textos da prévia tocando neles, ajuste o número de WhatsApp do seu negócio e teste os botões.
5. **Baixe o seu site** em arquivo HTML, compartilhe, ou publique com domínio próprio (veja abaixo).

## Funcionalidades reais

- Criação de sites e aplicativos a partir de descrição, com modelos profissionais por tipo de negócio (pizzaria, hamburgueria, clínica, salão, barbearia, loja, oficina, portfólio e mais).
- Prévia cinematográfica com efeito 3D, textos editáveis e botão de WhatsApp funcional com número editável.
- Salvamento automático no navegador: suas edições voltam ao recarregar a página (neste aparelho).
- Download do site gerado em um único arquivo HTML, pronto para hospedar em qualquer lugar.
- Compartilhamento por link/texto.
- Botão flutuante e botões de contato direto para o WhatsApp de atendimento.
- Interface em português, mobile-first, sem cadastro para testar.

## Domínio próprio

Quer o seu site no ar com o seu próprio domínio (ex.: `www.suaempresa.com.br`)? A publicação com domínio próprio é um serviço pago, com pagamento **somente via Pix** e confirmação pelo WhatsApp:

- Chave Pix: `ggdapentecostal@gmail.com`
- Envie o comprovante e os dados do domínio pelo WhatsApp: https://wa.me/5533997112701
- Valor sob consulta no atendimento. A publicação é feita após a confirmação do pagamento.

## Limitações honestas (versão atual)

- O gerador roda **no seu navegador**, com modelos inteligentes por categoria de negócio. Ainda não há IA em nuvem gerando código livre — é o próximo passo do projeto.
- **Sem backend e sem login nesta versão:** o salvamento automático fica neste navegador/aparelho e não sincroniza entre celular e computador.
- A prévia gerada é uma demonstração editável; ela só vira site público quando você baixa o arquivo e hospeda, ou contrata a publicação com domínio próprio.
- O compartilhamento dentro da plataforma compartilha texto/link de atendimento; ele não publica o site automaticamente.

## Rodando localmente

É um único arquivo HTML autocontido, sem dependências de build:

```bash
# opção 1: abrir direto no navegador
xdg-open index.html

# opção 2: servir localmente
python3 -m http.server 8000
# depois abra http://localhost:8000
```

## Estrutura

```
.
├── index.html      # plataforma completa (HTML + CSS + JS em um arquivo)
├── README.md
├── LICENSE
├── .gitignore
└── .env.example    # referência de configuração futura (sem segredos)
```

## Contato

- WhatsApp: +55 33 99711-2701 — https://wa.me/5533997112701
- Instagram: [@ze.sitespro](https://www.instagram.com/ze.sitespro)

## Licença

MIT — veja [LICENSE](LICENSE).
