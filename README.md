# gemini-web-bridge

Usa o Gemini Web (modo Tarefas) como modelo dentro do OpenCode, com acesso ao computador por um servidor MCP.

```
OpenCode -> bridge (127.0.0.1:8799) -> gemini-task -> Chrome isolado (CDP 127.0.0.1:9223) -> gemini.google.com
Gemini Web -> Tailscale Funnel (HTTPS) -> servidor MCP (127.0.0.1:8798) -> arquivos, shell e Orca
```

## Estado do código

É uma cópia de referência, escrita para Linux, e **não roda como está**:

- `bin/gemini-task` importa módulos (`llm`, `regra_modelos`) e chama um binário de cotas que não fazem parte deste repositório. Remova o roteador de modelos, as cotas e o fallback local.
- Os testes em `tests/` dependem desses módulos; sirvem como descrição do comportamento.
- Caminhos (`/home/usuario`), o endereço `seu-host.exemplo.ts.net`, systemd, `fcntl`, `/tmp` e `DISPLAY` precisam ser trocados.
- A lista de comandos bloqueados do servidor MCP não é um sandbox. Ajuste para a sua máquina antes de expor.

## Arquivos

| Arquivo | Papel |
| --- | --- |
| `scripts/orca_tasks_mcp.py` | Servidor MCP com OAuth 2.1 (PKCE + PIN) |
| `bin/orca-mcp` | Administração do servidor |
| `bin/gemini-task` | Driver do Chrome por CDP |
| `scripts/gemini_web_bridge.py` | API compatível com OpenAI para o OpenCode |

## Portar para Windows

Entregue ao agente, dentro de um clone deste repositório:

```text
Porte este sistema para Windows (Orca + OpenCode), em pasta própria, até funcionar de ponta a ponta.

- Troque fcntl, systemd, DISPLAY/Xvfb, /tmp e /home por lock compatível, Agendador de Tarefas, %LOCALAPPDATA% e PowerShell.
- Descubra o CLI do Orca com `orca --help` (no Linux é orca-ide).
- Remova roteador de modelos, cotas, mcpfs, bots e fallback para outro modelo; falha volta como erro claro.
- Tailscale Funnel só para /orca-mcp e /.well-known. A bridge (:8799) fica só em 127.0.0.1 e nunca entra no Funnel.
- Chrome com --user-data-dir próprio e CDP em 127.0.0.1:9223; o login no Google é manual. Confira os seletores no DOM real.
- Se aparecer captcha, pare e avise; nunca tente resolver.
- OpenCode: provider "gemini-web" com npm "@ai-sdk/openai-compatible", baseURL http://127.0.0.1:8799/v1,
  apiKey "local-loopback", modelos task-carbon, task-hydrogen e task-neon; habilite experimental.todo.
- No Gemini eu adiciono o MCP personalizado "orca" com a URL do Funnel e o PIN. Peça cada passo manual na hora.

Pronto quando: o MCP responde 401 sem token pela URL pública; "@orca liste meus projetos" funciona no Gemini;
um pedido no OpenCode cria um arquivo e o turno seguinte cai na mesma conversa; tudo volta após reiniciar.
```

Automatizar a página do Gemini pode levar o Google a restringir a conta.
