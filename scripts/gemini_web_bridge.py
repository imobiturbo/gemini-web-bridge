#!/usr/bin/env python3
"""Bridge OpenAI-compatible local (127.0.0.1:8799) do Gemini Web Task para o OpenCode (`opencode2`).

`gemini-web/task-{hydrogen,neon,carbon}` viram `bin/gemini-task run --modelo <x>` no perfil Ultra.
  GET  /health, GET /v1/models, POST /v1/chat/completions (JSON ou SSE com stream=true)

Cada sessão do OpenCode (header `x-opencode-session`) fica presa a uma conversa do Gemini
(`conversas.json`): o turno seguinte reabre a mesma conversa e envia só o que o Gemini ainda não viu,
inteiro, sem resumo. Imagem e PDF chegam como data URL (o OpenCode reenvia o histórico todo a cada
turno); só os da mensagem nova sobem, como anexo nativo. Vídeo o OpenCode não repassa: o bridge acha o
arquivo na pasta de anexos do Orca pelo nome. Conversa nova com histórico recebe o `contexto.md`.

Com stream=true as etapas do `gemini-task` (linhas `@@etapa` no stderr) saem como
`delta.reasoning_content` e `: keepalive` segura o socket do OpenCode em tarefas longas.
Se o pedido oferece a tool `todowrite`, ele vira um job: cada resposta espera a próxima mudança
de etapa e devolve um `todowrite` com a lista inteira (id `call_gtb_<job>_<versão>`); o OpenCode
executa e chama de novo com o resultado, que continua o mesmo job até o texto final.
Perguntas em `orca-question` ou `question.json` viram uma chamada `question` (ou Markdown se a
ferramenta não estiver disponível). A resposta da ferramenta abre o próximo turno do usuário.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import inspect
import json
import mimetypes
import os
import re
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar

REPO = Path(__file__).resolve().parent.parent
GEMINI_TASK_BIN = REPO / "bin" / "gemini-task"
CONTA = "auto"
MODELOS = {"task-hydrogen": "hydrogen", "task-neon": "neon", "task-carbon": "carbon"}
MODELO_PADRAO = "task-neon"
TIMEOUT_PADRAO = int(os.environ.get("GEMINI_BRIDGE_TIMEOUT", "1800"))
MAX_TIMEOUT_PADRAO = int(os.environ.get("GEMINI_BRIDGE_MAX_TIMEOUT", "7200"))
MAX_TIMEOUT_CARBON = int(os.environ.get("GEMINI_BRIDGE_MAX_TIMEOUT_CARBON", str(MAX_TIMEOUT_PADRAO)))
FALLBACK_MARGEM_S = int(os.environ.get("GEMINI_BRIDGE_FALLBACK_MARGEM_S", "420"))
KEEPALIVE_PRIMEIRO_S = float(os.environ.get("GEMINI_BRIDGE_KEEPALIVE_FIRST_S", "10.0"))


def _max_timeout_para(modelo_ui: str, timeout: int) -> int:
    """Teto absoluto de espera enquanto a aba segue ativa (vale para Hydrogen, Neon e Carbon)."""
    return max(timeout, MAX_TIMEOUT_CARBON if modelo_ui == "carbon" else MAX_TIMEOUT_PADRAO)
KEEPALIVE_INTERVALO_S = float(os.environ.get("GEMINI_BRIDGE_KEEPALIVE_INTERVAL_S", "10.0"))
PLANO_AGRUPAR_S = float(os.environ.get("GEMINI_BRIDGE_PLANO_AGRUPAR_S", "0.4"))
HOST_PADRAO = "127.0.0.1"
PORTA_PADRAO = 8799

Runner = Callable[..., dict[str, Any]]
ETAPA_PREFIXO = "@@etapa "  # mesmo prefixo de `_etapa` em bin/gemini-task
PREFIXO_CALL = "call_gtb_"
PREFIXO_QUESTION = "call_gtq_"
_RE_CALL = re.compile(r"^call_gtb_([0-9a-f]{12})_\d+$")
ROTULOS = {"hydrogen": "Hydrogen", "neon": "Neon", "carbon": "Carbon"}
JOB_RETENCAO_S = 1800.0
CONVERSAS_PATH = Path(os.environ.get("GEMINI_BRIDGE_CONVERSAS") or Path.home() / ".local/state/gemini-tasks/conversas.json")
CONVERSA_RETENCAO_S = 30 * 86400.0
ANEXOS_DIR = Path("/tmp/gemini-bridge/gemini-anexos")
ORCA_ANEXOS_DIR = Path.home() / ".config/orca/agent-session-attachments"
_RE_CONVERSA = re.compile(r"^https://gemini\.google\.com/app/[0-9a-f]{8,}$")
_RE_SESSAO = re.compile(r"^[A-Za-z0-9_-]{4,128}$")


def _normalizar_etapa(bruto: Any) -> dict[str, Any]:
    """`@@etapa` vira {"codigo", "texto", ...}; texto solto vira código `nota`."""
    if isinstance(bruto, dict):
        return {**bruto, "codigo": str(bruto.get("codigo") or "nota"), "texto": str(bruto.get("texto") or "")}
    texto = str(bruto or "").strip()
    if texto.startswith("{"):
        try:
            return _normalizar_etapa(json.loads(texto))
        except ValueError:
            pass
    return {"codigo": "nota", "texto": texto}


_RE_BLOCO_HARNESS = re.compile(r"<(system-update|system-reminder)>.*?</\1>", re.S | re.I)
RESPOSTAS_DO_BRIDGE = ("[Erro Gemini Web", "A tarefa do Gemini se perdeu")
PREFIXO_FALLBACK = "> ⚠️ Não veio do Gemini"
# O OpenCode recusa vídeo antes do provider e troca o anexo por este aviso no texto do usuário.
_RE_SEM_SUPORTE = re.compile(
    r'ERROR: Cannot read "([^"]+)" \(this model does not support (\w+) input\)\. Inform the user\.')
_TIPO_PT = {"video": "vídeo", "audio": "áudio", "image": "imagem", "pdf": "PDF"}


class Turno:
    """O que vai ao Gemini neste turno: só o que ele ainda não viu; `contexto` serve à conversa nova e ao fallback."""

    def __init__(self, texto: str, anexos: list[str] | None = None, contexto: str = "", diretorio: str = "") -> None:
        self.texto = texto
        self.anexos = list(anexos or [])
        self.contexto = contexto
        self.diretorio = diretorio


def _salvar_anexo(dados: bytes, nome: str) -> str:
    """Grava uma vez por conteúdo em ANEXOS_DIR/<sha16>/<nome> (o Gemini vê o nome original)."""
    nome = re.sub(r"[^\w.+-]+", "_", Path(nome).name).strip("._") or "anexo"
    pasta = ANEXOS_DIR / hashlib.sha256(dados).hexdigest()[:16]
    destino = pasta / nome
    if not destino.is_file():
        pasta.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = pasta / f".{nome}.{os.getpid()}.tmp"
        tmp.write_bytes(dados)
        os.chmod(tmp, 0o600)
        os.replace(tmp, destino)
    return str(destino)


def _data_url(url: str, nome: str = "") -> str | None:
    """data:<mime>[;base64],<dados> vira arquivo local; outro esquema não é anexo."""
    m = re.match(r"^data:([^;,]*)((?:;[^;,]*)*),", url or "")
    if not m:
        return None
    bruto = url[m.end():]
    try:
        dados = base64.b64decode(bruto, validate=False) if ";base64" in m.group(2) else urllib.parse.unquote_to_bytes(bruto)
    except (binascii.Error, ValueError):
        return None
    mime = m.group(1) or "application/octet-stream"
    if not nome:
        ext = mimetypes.guess_extension(mime) or ".bin"
        nome = f"{'imagem' if mime.startswith('image/') else 'anexo'}-{hashlib.sha256(dados).hexdigest()[:8]}{ext}"
    return _salvar_anexo(dados, nome)


def _anexo_do_orca(nome: str) -> str | None:
    """Arquivo que o Orca guardou ao anexar (o mais recente com esse nome)."""
    caminho = Path(nome)
    if caminho.is_absolute():
        return str(caminho) if caminho.is_file() else None
    try:
        candidatos = [c for c in ORCA_ANEXOS_DIR.glob(f"*/{caminho.name}") if c.is_file()]
    except OSError:
        return None
    return str(max(candidatos, key=lambda c: c.stat().st_mtime)) if candidatos else None


def _partes(content: Any, com_anexos: bool) -> tuple[str, list[str]]:
    """Texto e anexos de uma mensagem OpenAI (string ou lista de partes text/image_url/file)."""
    if not isinstance(content, list):
        return str(content or ""), []
    textos: list[str] = []
    anexos: list[str] = []
    for p in content:
        if not isinstance(p, dict):
            continue
        tipo = p.get("type")
        if tipo == "text":
            textos.append(str(p.get("text") or ""))
        elif tipo == "image_url" and com_anexos:
            img = p.get("image_url")
            url = str(img.get("url") if isinstance(img, dict) else img or "")
            salvo = _data_url(url)
            if salvo:
                anexos.append(salvo)
            elif url.startswith(("http://", "https://")):
                textos.append(f"[imagem: {url}]")
        elif tipo == "file" and com_anexos:
            arq = p.get("file") if isinstance(p.get("file"), dict) else {}
            salvo = _data_url(str(arq.get("file_data") or ""), str(arq.get("filename") or ""))
            if salvo:
                anexos.append(salvo)
    return "\n".join(textos), anexos


def _resolver_sem_suporte(texto: str) -> tuple[str, list[str]]:
    """Troca o aviso do OpenCode pelo arquivo que o Orca guardou, para subir como anexo nativo."""
    anexos: list[str] = []

    def trocar(m: re.Match[str]) -> str:
        nome, tipo = m.group(1), _TIPO_PT.get(m.group(2).lower(), m.group(2))
        achado = _anexo_do_orca(nome)
        if achado:
            anexos.append(achado)
            return f"\n[{tipo} anexado: {Path(nome).name}]"
        return f"\n[{tipo} \"{Path(nome).name}\" não chegou ao bridge]"

    return _RE_SEM_SUPORTE.sub(trocar, texto), anexos


def _perguntas(bruto: Any) -> list[dict[str, Any]]:
    """Valida o lote inteiro para não mudar a ordem das respostas nem omitir alternativas."""
    if isinstance(bruto, str):
        try:
            bruto = json.loads(bruto)
        except (ValueError, RecursionError):
            return []
    itens = bruto.get("questions") if isinstance(bruto, dict) else None
    if not isinstance(itens, list):
        return []

    def campo(obj: Any, chave: str) -> str:
        valor = obj.get(chave) if isinstance(obj, dict) else None
        return valor.strip() if isinstance(valor, str) and not re.search(r"[\ud800-\udfff]", valor) else ""

    perguntas = []
    for item in itens:
        titulo, pergunta = campo(item, "header"), campo(item, "question")
        if not titulo or not pergunta:
            return []
        opcoes, varias = item.get("options"), item.get("multiple", False)
        if not isinstance(opcoes, list) or not opcoes or not isinstance(varias, bool):
            return []
        alternativas = []
        for opcao in opcoes:
            rotulo = " ".join(campo(opcao, "label").split())
            descricao = campo(opcao, "description")
            if not 1 <= len(rotulo.split()) <= 5 or not descricao:
                return []
            alternativas.append({"label": rotulo, "description": descricao})
        normalizada = {"header": titulo[:30].rstrip(), "question": pergunta,
                       "options": alternativas, "multiple": varias}
        if normalizada not in perguntas:
            perguntas.append(normalizada)
    return perguntas


def _markdown_perguntas(perguntas: list[dict[str, Any]]) -> str:
    blocos = []
    for p in perguntas:
        varias = " (pode escolher mais de uma opção)" if p["multiple"] else ""
        opcoes = "\n".join(f'- **{o["label"]}** — {o["description"]}' for o in p["options"])
        blocos.append(f'**{p["header"]}**\n\n{p["question"]}{varias}\n\n{opcoes}')
    return "\n\n".join(blocos)


def _resposta_do_gemini(role: str, texto: str) -> bool:
    return role == "question" or (
        role == "assistant" and bool(texto) and not texto.startswith(RESPOSTAS_DO_BRIDGE + (PREFIXO_FALLBACK,)))


def _citar(texto: str) -> str:
    return "\n".join(f"> {linha}" if linha else ">" for linha in texto.splitlines())


LIMITE_INSTRUCOES = 16000
_RE_INICIO_INSTRUCAO = re.compile(
    r"(?m)^(?=\s*(?:Instructions from:|# SOUL\b|# MEMORY\b|# GLOBAL-AGENTS))")
_RE_BOILERPLATE = re.compile(
    r"(?im)^\s*(?:You are (?:opencode|OpenCode)\b|<env>|Here is some useful information about the environment"
    r"|#+ *(?:Tool usage policy|Doing tasks|Tone and style|Task Management|Professional objectivity|Following conventions"
    r"|Code style|Code References|Proactiveness)\b|Working directory:|Platform:|Today's date:|Is directory a git repo:)")
_RE_IDENTIDADE_GENERICA = re.compile(r"(?i)you are (?:opencode|an interactive cli|an expert)|<env>|tool usage policy|todowrite")


def _instrucoes_do_sistema(texto: str) -> list[str]:
    """Extrai de um `system` só as instruções reais; descarta o boilerplate de tools do OpenCode 2."""
    texto = (texto or "").strip()
    if not texto:
        return []
    if not _RE_INICIO_INSTRUCAO.search(texto):
        # Sem marcador: system puro curto/médio é instrução de verdade; só o prompt gigante de tools é descartado.
        if len(texto) <= LIMITE_INSTRUCOES and not _RE_IDENTIDADE_GENERICA.search(texto):
            return [texto]
        return []
    blocos = []
    for parte in _RE_INICIO_INSTRUCAO.split(texto)[1:]:
        m = _RE_BOILERPLATE.search(parte)
        parte = (parte[:m.start()] if m else parte).strip()
        if parte:
            blocos.append(parte[:LIMITE_INSTRUCOES])
    return blocos


def preparar_turno(messages: list[dict[str, Any]]) -> Turno:
    """Separa o que o Gemini já viu (até a última resposta dele) do que é novo neste turno.

    Novo = tudo depois da última resposta real do Gemini; erro do bridge sai, resposta de fallback local vai
    marcada (o Gemini não a escreveu). Nada é cortado. O histórico anterior vira `contexto` em Markdown.
    """
    if not isinstance(messages, list) or not messages:
        raise ValueError("messages vazio ou inválido")
    sistema: list[str] = []
    diretorio = ""
    entradas: list[tuple[str, str, list[str]]] = []
    ids_perguntas: set[str] = set()
    for m in messages:
        if not isinstance(m, dict):
            continue
        role = str(m.get("role") or "")
        if role == "tool":
            cid = str(m.get("tool_call_id") or "")
            if cid.startswith(PREFIXO_CALL) or not (cid.startswith(PREFIXO_QUESTION) or cid in ids_perguntas):
                continue
            ids_perguntas.discard(cid)
            resposta, _ = _partes(m.get("content"), com_anexos=False)
            entradas.append(("user", resposta.strip() or "O usuário dispensou a pergunta.", []))
            continue
        texto, anexos = _partes(m.get("content"), com_anexos=role == "user")
        texto = texto.strip()
        if role == "assistant" and isinstance(m.get("tool_calls"), list) and m["tool_calls"]:
            resumos = []
            for chamada in m["tool_calls"]:
                if not isinstance(chamada, dict):
                    continue
                cid = str(chamada.get("id") or "")
                funcao = chamada.get("function") if isinstance(chamada.get("function"), dict) else {}
                if cid.startswith(PREFIXO_CALL) or (funcao.get("name") != "question" and not cid.startswith(PREFIXO_QUESTION)):
                    continue
                if cid:
                    ids_perguntas.add(cid)
                perguntas = _perguntas(funcao.get("arguments"))
                resumos.extend(p["question"] for p in perguntas)
                if not perguntas:
                    resumos.append("[Pergunta ao usuário]")
            if not resumos:
                continue
            role, texto = "question", "\n\n".join(filter(None, [texto, *resumos]))
        if role == "system":
            # O system do OpenCode 2 mistura boilerplate das tools dele com as instruções reais (Principal/bot).
            m_wd = re.search(r"(?im)^\s*Working directory:\s*(.+)$", texto)
            diretorio = m_wd.group(1).strip() if m_wd else diretorio
            sistema.extend(_instrucoes_do_sistema(texto))
            continue
        if role == "user":
            texto, extras = _resolver_sem_suporte(_RE_BLOCO_HARNESS.sub("", texto).strip())
            texto, anexos = texto.strip(), anexos + extras
        if texto or anexos:
            entradas.append((role, texto, anexos))
    if not any(role == "user" for role, _t, _a in entradas):
        raise ValueError("nenhuma mensagem de usuário encontrada")
    corte = max((i for i, (role, texto, _a) in enumerate(entradas) if _resposta_do_gemini(role, texto)), default=-1)
    novas, vistas = entradas[corte + 1:], entradas[:corte + 1]
    if not any(role == "user" for role, _t, _a in novas):  # terminou numa resposta: repete o último pedido
        ultimo = max(i for i, (role, _t, _a) in enumerate(entradas) if role == "user")
        novas, vistas = [entradas[ultimo]], entradas[:ultimo]

    itens = [(role, texto) for role, texto, _a in novas
             if (role == "user" and texto) or (role == "assistant" and texto.startswith(PREFIXO_FALLBACK))]
    ultima_vez = {texto: i for i, (role, texto) in enumerate(itens) if role == "user"}
    itens = [(role, texto) for i, (role, texto) in enumerate(itens) if role != "user" or ultima_vez[texto] == i]
    atual = max((i for i, (role, _t) in enumerate(itens) if role == "user"), default=-1)
    blocos = [("[mensagem atual]" if i == atual else "[mensagem anterior que ficou sem resposta sua]", texto)
              if role == "user" else ("[o Orca respondeu isto por outro modelo, sem você]", _citar(texto))
              for i, (role, texto) in enumerate(itens)]
    if len(blocos) == 1 and atual == 0:
        texto_turno = blocos[0][1]
    else:
        texto_turno = "\n\n".join(f"{rotulo}\n{texto}" for rotulo, texto in blocos)
    anexos_turno = list(dict.fromkeys(a for role, _t, anexos in novas if role == "user" for a in anexos))
    if not texto_turno:
        texto_turno = "(sem texto; veja os anexos)"

    linhas: list[str] = []
    for s in sistema:
        linhas += ["## Instrução de sistema", s, ""]
    for role, texto, anexos in vistas:
        if role == "assistant" and texto.startswith(RESPOSTAS_DO_BRIDGE):
            continue
        if role == "user":
            linhas.append("## Usuário")
        else:
            linhas.append("## Resposta" if _resposta_do_gemini(role, texto) else "## Resposta de outro modelo (sem o Gemini)")
        linhas += [texto] + ([f"Anexos (arquivos locais): {', '.join(anexos)}"] if anexos else []) + [""]
    contexto = ""
    if linhas:
        contexto = "# Histórico deste chat do Orca (antes da mensagem atual)\n\n" + "\n".join(linhas).rstrip() + "\n"
    return Turno(texto=texto_turno, anexos=anexos_turno, contexto=contexto, diretorio=diretorio)


_CONVERSAS_LOCK = threading.Lock()


def _conversas_ler() -> dict[str, Any]:
    try:
        dados = json.loads(CONVERSAS_PATH.read_text(encoding="utf-8"))
        return dados if isinstance(dados, dict) else {}
    except (OSError, ValueError):
        return {}


def conversa_da_sessao(sessao: str) -> str:
    if not sessao:
        return ""
    with _CONVERSAS_LOCK:
        reg = _conversas_ler().get(sessao)
    url = str(reg.get("url") or "") if isinstance(reg, dict) else ""
    return url if _RE_CONVERSA.match(url) else ""


def gravar_conversa(sessao: str, url: str, modelo: str) -> None:
    """sessão do OpenCode -> conversa do Gemini; descarta o que ficou parado mais de 30 dias."""
    if not sessao or not _RE_CONVERSA.match(url):
        return
    agora = time.time()
    with _CONVERSAS_LOCK:
        dados = {s: r for s, r in _conversas_ler().items()
                 if isinstance(r, dict) and agora - float(r.get("atualizado") or 0) < CONVERSA_RETENCAO_S}
        anterior = dados.get(sessao) or {}
        dados[sessao] = {"url": url, "modelo": modelo, "atualizado": agora,
                         "criado": anterior.get("criado") if anterior.get("url") == url else agora,
                         "turnos": int(anterior.get("turnos") or 0) + 1 if anterior.get("url") == url else 1}
        CONVERSAS_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = CONVERSAS_PATH.with_name(f".{CONVERSAS_PATH.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(dados, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, CONVERSAS_PATH)


_TRAVAS: dict[str, threading.Lock] = {}
_TRAVAS_LOCK = threading.Lock()


def _trava_da_sessao(sessao: str) -> threading.Lock | None:
    """Um turno por vez na mesma conversa do Gemini."""
    if not sessao:
        return None
    with _TRAVAS_LOCK:
        return _TRAVAS.setdefault(sessao, threading.Lock())


def runner_real(
    conta: str, brief_texto: str, timeout: int = TIMEOUT_PADRAO, modelo: str = "neon",
    progresso: Callable[[dict[str, Any]], None] | None = None, conversa: str = "",
    anexos: list[str] | tuple[str, ...] = (), contexto: str = "", diretorio: str = "",
    max_timeout: int | None = None, cancelar: threading.Event | None = None,
) -> dict[str, Any]:
    """Roda `bin/gemini-task run` e devolve o JSON dele; cada `@@etapa` do stderr vai para `progresso`."""
    temporarios: list[str] = []

    def temporario(texto: str) -> str:
        with tempfile.NamedTemporaryFile("w", suffix=".md", prefix="gemini-bridge-", delete=False, encoding="utf-8") as f:
            f.write(texto)
        temporarios.append(f.name)
        return f.name

    def limpar() -> None:
        for caminho in temporarios:
            try:
                os.unlink(caminho)
            except OSError:
                pass

    teto = _max_timeout_para(modelo, timeout) if max_timeout is None else max(timeout, int(max_timeout))
    cmd = [str(GEMINI_TASK_BIN), "run", "--conta", conta, "--brief-file", temporario(brief_texto),
           "--timeout", str(timeout), "--max-timeout", str(teto), "--json", "--modo", "task", "--modelo", modelo]
    if conversa:
        cmd += ["--conversa", conversa]
    for anexo in anexos:
        cmd += ["--anexo", anexo]
    if contexto:
        cmd += ["--contexto-file", temporario(contexto)]
    if diretorio:
        cmd += ["--diretorio", diretorio]
    estourou = threading.Event()
    cancelado = threading.Event()
    concluido = threading.Event()
    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
            cwd=str(REPO), env={**os.environ, "GEMINI_TASK_ETAPAS": "1"},
        )
    except OSError as e:
        limpar()
        return {"status": "ERRO", "erro": f"falha ao iniciar o gemini-task: {e}"}

    stderr_erros: list[str] = []

    def _ler_etapas() -> None:
        for linha in proc.stderr:
            if linha.startswith(ETAPA_PREFIXO):
                if progresso:
                    try:
                        progresso(_normalizar_etapa(linha[len(ETAPA_PREFIXO):].strip()))
                    except Exception as exc:
                        sys.stderr.write(f"[gemini-web-bridge] etapa descartada: {exc}\n")
            elif linha.strip():
                stderr_erros.append(linha.strip())
                if len(stderr_erros) > 5:
                    del stderr_erros[:-5]

    def _matar() -> None:
        estourou.set()
        proc.kill()

    def _vigiar_cancelamento() -> None:
        assert cancelar is not None
        while not concluido.is_set() and proc.poll() is None:
            if cancelar.wait(0.25):
                if proc.poll() is None:
                    cancelado.set()
                    sys.stderr.write("[gemini-web-bridge] cliente desconectou; encerrando gemini-task pendente para evitar aba órfã\n")
                    try:
                        proc.terminate()
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                    except OSError:
                        pass
                return

    leitor = threading.Thread(target=_ler_etapas, daemon=True)
    leitor.start()
    vigia: threading.Thread | None = None
    if cancelar is not None:
        vigia = threading.Thread(target=_vigiar_cancelamento, daemon=True)
        vigia.start()
    margem_envio = 420 if anexos else 180
    relogio = threading.Timer(teto + FALLBACK_MARGEM_S + margem_envio, _matar)
    relogio.daemon = True
    relogio.start()
    try:
        saida = proc.stdout.read().strip()
        proc.wait()
    finally:
        concluido.set()
        relogio.cancel()
        leitor.join(timeout=2)
        if vigia is not None:
            vigia.join(timeout=1)
        proc.stdout.close()
        proc.stderr.close()
        limpar()
    if cancelado.is_set():
        return {"status": "CANCELADO", "erro": "cliente desconectou antes da resposta"}
    if estourou.is_set():
        return {"status": "TIMEOUT", "erro": "gemini-task excedeu o timeout do bridge"}
    try:
        if saida:
            return json.loads(saida.splitlines()[-1])
        detalhe = " | ".join(stderr_erros[-2:]) if stderr_erros else "gemini-task sem saída"
        return {"status": "ERRO", "erro": detalhe}
    except ValueError:
        return {"status": "ERRO", "erro": f"saída inválida do gemini-task (rc={proc.returncode})"}


def _runner_aceita_cancelar(runner: Runner) -> bool:
    try:
        params = inspect.signature(runner).parameters
    except (TypeError, ValueError):
        return False
    return "cancelar" in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())


def _cliente_desconectou(conn: Any) -> bool:
    try:
        r, _, _ = select.select([conn], [], [], 0.0)
        if not r:
            return False
        return conn.recv(1, socket.MSG_PEEK) == b""
    except OSError:
        return True


def _executar(runner: Runner, turno: Turno, modelo_ui: str, sessao: str = "",
              progresso: Callable[[Any], None] | None = None,
              cancelar: threading.Event | None = None) -> dict[str, Any]:
    """Um turno por vez por sessão; reabre a conversa da sessão e guarda a que o gemini-task devolver."""
    trava = _trava_da_sessao(sessao)
    if trava is not None and not trava.acquire(blocking=False):
        if progresso:
            progresso({"codigo": "sessao", "texto": "Esperando a resposta anterior desta conversa terminar."})
        trava.acquire()
    gravadas: set[str] = set()

    def _acompanhar(ev: Any) -> None:
        if isinstance(ev, dict):
            url = str(ev.get("conversa_url") or "")
            if url and url not in gravadas and _RE_CONVERSA.match(url):
                gravar_conversa(sessao, url, modelo_ui)
                gravadas.add(url)
        if progresso:
            progresso(ev)

    try:
        if cancelar is not None and cancelar.is_set():
            return {"status": "CANCELADO", "erro": "cliente desconectou antes da execução"}
        extra = {"cancelar": cancelar} if cancelar is not None and _runner_aceita_cancelar(runner) else {}
        res = runner(conta=CONTA, brief_texto=turno.texto, timeout=TIMEOUT_PADRAO, modelo=modelo_ui, progresso=_acompanhar,
                     conversa=conversa_da_sessao(sessao), anexos=list(turno.anexos), contexto=turno.contexto,
                     diretorio=turno.diretorio, **extra) or {}
        url_final = str(res.get("conversa_url") or "")
        if url_final and url_final not in gravadas:
            gravar_conversa(sessao, url_final, modelo_ui)
        return res
    except Exception as exc:
        return {"status": "ERRO", "erro": str(exc)}
    finally:
        if trava is not None:
            trava.release()


_RE_QUESTION = re.compile(r"^[ \t]*```orca-question[ \t]*\r?\n(.*?)(^[ \t]*```[ \t]*\r?$|\Z)", re.M | re.S | re.I)


def _ler_arquivo_turno(pasta: Path, nome: str, inicio: float) -> str:
    # O runner regrava resultado.md ao concluir. A referência do turno é o brief, não o resultado.
    arquivo = pasta / nome
    try:
        brief = pasta / "brief.md"
        limite = max(inicio - 1, brief.stat().st_mtime) if brief.is_file() else inicio - 1
        if arquivo.is_file() and not arquivo.is_symlink() and arquivo.stat().st_mtime >= limite:
            return arquivo.read_text(encoding="utf-8")
    except (OSError, ValueError):
        pass
    return ""


def _pasta_turno(resultado: dict[str, Any]) -> Path | None:
    if str(resultado.get("fonte") or "").startswith("fallback_local"):
        return None  # o Gemini pode ter deixado uma pergunta antes de o fallback assumir
    caminho = resultado.get("resultado_path")
    pasta = resultado.get("task_dir")
    tid = resultado.get("task_id")
    if pasta and isinstance(pasta, (str, Path)):
        pasta = Path(pasta)
    elif caminho and isinstance(caminho, (str, Path)) and Path(caminho).name == "resultado.md":
        pasta = Path(caminho).parent
    elif isinstance(tid, str) and re.fullmatch(r"gt_[\w-]+", tid):
        pasta = Path("/tmp/gemini-bridge/gemini-tasks") / tid
    else:
        return None
    return pasta if not tid or pasta.name == tid else None


def _separar_perguntas(resultado: dict[str, Any], inicio: float) -> tuple[str, list[dict[str, Any]]]:
    texto = str(resultado.get("texto") or "").strip()
    pasta = _pasta_turno(resultado)
    if not texto and pasta:
        texto = _ler_arquivo_turno(pasta, "resultado.md", inicio).strip()
    if not texto and str(resultado.get("fonte") or "") not in ("dom", "dom_chat"):
        texto = str(resultado.get("resumo") or "").strip()
    perguntas: list[dict[str, Any]] = []

    def extrair(bloco: re.Match[str]) -> str:
        if not bloco.group(2):  # o fence foi truncado
            return ""
        for pergunta in _perguntas(bloco.group(1)):
            if pergunta not in perguntas:
                perguntas.append(pergunta)
        return ""

    prosa = _RE_QUESTION.sub(extrair, texto).strip()
    if not perguntas and pasta:
        perguntas = _perguntas(_ler_arquivo_turno(pasta, "question.json", inicio))
    if not perguntas and not prosa and texto:
        prosa = "O Gemini enviou uma pergunta em formato inválido. Peça para reformular."
    return prosa, perguntas


def _classificar_resultado(resultado: dict[str, Any], conteudo: str, tem_perguntas: bool) -> tuple[int, str, str]:
    """(http_code, texto, error_type): com 200 o texto é a resposta; senão, a mensagem de erro."""
    status = str(resultado.get("status") or "")
    if status == "NEEDS_LOGIN":
        conta = resultado.get("conta") or CONTA
        return (503, "O perfil isolado Ultra do Gemini Web ainda não está logado. "
                f"No terminal, rode `bin/gemini-task login --conta {conta}` uma vez e faça login nessa conta.",
                "service_unavailable")
    if status == "CAPTCHA_BLOCKED":
        return (503, "O Gemini Web pediu uma verificação (CAPTCHA) no perfil isolado Ultra. Rode "
                "`bin/gemini-task login --conta ultra` no terminal, resolva a verificação uma vez e tente de novo.",
                "service_unavailable")
    if status == "CDP_INDISPONIVEL":
        return (503, "O Chrome isolado do Gemini Web (:9223) não está respondendo. Se você abriu "
                "`bin/gemini-task login --conta ultra`, feche aquela janela do Chrome para o serviço religar "
                "automaticamente (ou suba `chrome-gemini-tasks.service`) e tente de novo.",
                "service_unavailable")
    if status == "TIMEOUT":
        return 504, "A tarefa Gemini Web excedeu o tempo limite; tente de novo ou aumente GEMINI_BRIDGE_TIMEOUT.", "server_error"
    if status in ("ANEXO_FALHOU", "NAO_ENVIOU"):
        detalhe = resultado.get("resumo") or resultado.get("erro") or status
        return (502, f"O Gemini não recebeu esta mensagem ({status}: {detalhe}). Nenhum outro modelo respondeu "
                "no lugar dele, porque não veria o anexo; reenvie ou tire o anexo.", "server_error")
    if status != "ok" or not (conteudo or tem_perguntas):
        detalhe = resultado.get("erro") or resultado.get("resumo") or "sem conteúdo retornado"
        return 502, f"tarefa Gemini Web não concluiu ({status or 'ERRO'}): {detalhe}", "server_error"
    if str(resultado.get("fonte") or "").startswith("fallback_local"):
        aviso = _RE_QUESTION.sub("", str(resultado.get("resumo") or "")).strip() or resultado.get("fonte")
        conteudo = f"{PREFIXO_FALLBACK}: {aviso}.\n\n{conteudo}"
    return 200, conteudo, ""


def _fmt_espera(segundos: Any) -> str:
    try:
        seg = int(float(segundos or 0))
    except (TypeError, ValueError):
        seg = 0
    if seg < 90:
        return f"{seg} s"
    minutos, resto = divmod(int(round(seg / 10.0)) * 10, 60)
    return f"{minutos} min {resto} s" if resto else f"{minutos} min"


class _PlanoEtapas:
    """Lista de etapas no formato do `todowrite`: pending, in_progress, completed, cancelled."""

    BASE: ClassVar[dict[str, str]] = {
        "fila": "Entrar na fila do Gemini",
        "leitura": "Gemini começar a trabalhar",
        "trabalho": "Gemini executar a tarefa",
        "resultado": "Gemini gravar o resultado",
        "entrega": "Entregar a resposta",
    }
    AVANCA: ClassVar[dict[str, str]] = {
        "envio": "envio", "reenvio": "envio", "perdida": "envio", "entregue": "leitura", "lido": "trabalho",
        "resultado": "resultado",
    }

    def __init__(self, rotulo: str, continua: bool = False, anexos: int = 0) -> None:
        self.ordem = ["fila", "envio", "leitura", "trabalho", "resultado", "entrega"]
        onde = "na mesma conversa do" if continua else "numa conversa nova do"
        self.texto_envio = f"Enviar a mensagem {onde} Gemini {rotulo}" + (f" com {anexos} anexo(s)" if anexos else "")
        self.itens = {p: [self.BASE.get(p, self.texto_envio), "pending"] for p in self.ordem}
        self.itens["fila"][1] = "in_progress"
        self.espera_fila: Any = None

    def todos(self) -> list[dict[str, str]]:
        return [{"content": self.itens[p][0], "status": self.itens[p][1]} for p in self.ordem]

    def _avancar(self, passo: str) -> None:
        for p in self.ordem:
            if p == passo:
                if self.itens[p][1] == "pending":
                    self.itens[p][1] = "in_progress"
                return
            if self.itens[p][1] in ("pending", "in_progress"):
                self.itens[p][1] = "completed"

    def _cancelar(self, passo: str, sufixo: str = "") -> None:
        if passo in self.itens and self.itens[passo][1] != "completed":
            self.itens[passo] = [self.itens[passo][0] + sufixo, "cancelled"]

    def aplicar(self, ev: dict[str, Any]) -> None:
        codigo = ev.get("codigo")
        if codigo in self.AVANCA:
            self._avancar(self.AVANCA[codigo])
        if codigo == "fila":
            restante = _fmt_espera(ev.get("espera_s"))
            self.espera_fila = self.espera_fila or ev.get("espera_s")
            try:
                abre = time.strftime("%H:%M:%S", time.localtime(float(ev["abre_ts"])))
                self.itens["fila"][0] = f"{self.BASE['fila']} (abre às {abre} · faltam ~{restante})"
            except (KeyError, TypeError, ValueError, OverflowError, OSError):
                self.itens["fila"][0] = f"{self.BASE['fila']} (abre em ~{restante})"
        elif codigo == "chrome":
            self.itens["fila"][0] = "Esperar o Chrome do Gemini liberar (outra tarefa digitando)"
        elif codigo == "sessao":
            self.itens["fila"][0] = "Esperar a resposta anterior desta conversa terminar"
        elif codigo == "perdida":
            self.itens["envio"][0] = (self.texto_envio.replace("na mesma conversa", "numa conversa nova")
                                      + " (a anterior não abriu; vai com o histórico)")
        elif codigo == "envio" and self.espera_fila:
            self.itens["fila"][0] = f"{self.BASE['fila']} (esperou ~{_fmt_espera(self.espera_fila)})"
        elif codigo == "reenvio":
            self.itens["envio"][0] = f"{self.texto_envio} (nova aba: {ev.get('motivo') or 'a anterior falhou'})"
        elif codigo == "watchdog":
            self._cancelar("leitura", f" (sem sinal em {ev.get('segundos') or 120} s)")
            self._cancelar("trabalho")
            self._cancelar("resultado")
        elif codigo == "fallback":
            # Etapas do Gemini que não chegaram a acontecer não podem terminar marcadas como feitas.
            for p in ("fila", "envio", "leitura", "trabalho", "resultado"):
                if self.itens[p][1] == "in_progress":
                    self._cancelar(p, f" (falhou: {ev.get('motivo')})" if ev.get("motivo") else " (falhou)")
                elif self.itens[p][1] == "pending":
                    self._cancelar(p)
            if "fallback" not in self.itens:
                self.ordem.insert(self.ordem.index("entrega"), "fallback")
            self.itens["fallback"] = [f"Responder pelo fallback local ({ev.get('ferramenta')}/{ev.get('modelo')}), sem Gemini", "in_progress"]
        elif codigo == "tardio":
            for p in ("leitura", "trabalho", "resultado"):
                self.itens[p] = [self.BASE[p], "completed"]
            if "fallback" in self.itens:
                self.itens["fallback"] = ["Fallback local descartado: o Gemini concluiu", "cancelled"]

    def concluir(self, ok: bool, falha: str = "") -> None:
        for p in self.ordem:
            estado = self.itens[p][1]
            if ok or p == "entrega":
                if estado in ("pending", "in_progress"):
                    self.itens[p][1] = "completed"
            elif estado == "in_progress":
                self._cancelar(p, f" (falhou: {falha})" if falha else " (falhou)")
            elif estado == "pending":
                self._cancelar(p)


class _Job:
    """Uma tarefa Gemini em andamento; `com_lista` acompanha por várias respostas `todowrite` do mesmo chat."""

    def __init__(self, modelo: str, modelo_ui: str, com_lista: bool, continua: bool = False, anexos: int = 0) -> None:
        self.id = uuid.uuid4().hex[:12]
        self.modelo = modelo
        self.com_lista = com_lista
        self.plano = _PlanoEtapas(ROTULOS.get(modelo_ui, modelo_ui), continua, anexos)
        self.cond = threading.Condition()
        self.versao = 1 if com_lista else 0  # 1 = a lista inicial ainda não foi enviada
        self.enviada = 0
        self.notas: list[str] = []
        self.perguntas: list[dict[str, Any]] = []
        self.resultado: tuple[int, str, str] | None = None
        self.criado = time.time()
        self.concluido_em: float | None = None
        self.terminou = threading.Event()
        self.cancelar = threading.Event()

    def _mexer_no_plano(self, mudar: Callable[[], None]) -> None:
        antes = self.plano.todos()
        mudar()
        if self.com_lista and self.plano.todos() != antes:
            self.versao += 1

    def registrar(self, bruto: Any) -> None:
        ev = _normalizar_etapa(bruto)
        with self.cond:
            self._mexer_no_plano(lambda: self.plano.aplicar(ev))
            if ev["texto"] and "orca-question" not in ev["texto"].lower():
                self.notas.append(ev["texto"])
            self.cond.notify_all()

    def rodar(self, runner: Runner, turno: Turno, modelo_ui: str, sessao: str = "") -> None:
        res = _executar(runner, turno, modelo_ui, sessao, self.registrar,
                        cancelar=None if self.com_lista else self.cancelar)
        prosa, perguntas = _separar_perguntas(res, self.criado) if res.get("status") == "ok" else ("", [])
        code, texto, tipo = _classificar_resultado(res, prosa, bool(perguntas))
        with self.cond:
            self._mexer_no_plano(lambda: self.plano.concluir(code == 200, str(res.get("status") or "ERRO")))
            self.perguntas = perguntas
            self.resultado = (code, texto, tipo)
            self.concluido_em = time.time()
            self.cond.notify_all()
        self.terminou.set()

    def mensagem_final(self, com_question: bool) -> dict[str, Any]:
        """Mesma resposta final em JSON e SSE, conforme as tools oferecidas nesta requisição."""
        assert self.resultado is not None
        code, texto, _tipo = self.resultado
        if code != 200:
            texto = f"[Erro Gemini Web ({code}): {texto}]"
        if self.perguntas and not com_question:
            texto = "\n\n".join(filter(None, [texto, _markdown_perguntas(self.perguntas)]))
        mensagem: dict[str, Any] = {"role": "assistant", "content": texto}
        if self.perguntas and com_question:
            args = json.dumps({"questions": self.perguntas}, ensure_ascii=False)
            mensagem["tool_calls"] = [{"id": f"{PREFIXO_QUESTION}{self.id}", "type": "function",
                                       "function": {"name": "question", "arguments": args}}]
        return mensagem


_JOBS: dict[str, _Job] = {}
_JOBS_LOCK = threading.Lock()


def _guardar_job(job: _Job) -> None:
    agora = time.time()
    with _JOBS_LOCK:
        for jid, j in list(_JOBS.items()):
            vencido = j.concluido_em is not None and agora - j.concluido_em > JOB_RETENCAO_S
            if vencido or agora - j.criado > max(TIMEOUT_PADRAO, MAX_TIMEOUT_CARBON) + 2 * JOB_RETENCAO_S:
                del _JOBS[jid]
        _JOBS[job.id] = job


def _job_da_continuacao(messages: Any) -> str | None:
    """id do job quando a última mensagem é o resultado de um `todowrite` do bridge."""
    if not isinstance(messages, list) or not messages or not isinstance(messages[-1], dict):
        return None
    ultima = messages[-1]
    if ultima.get("role") != "tool":
        return None
    m = _RE_CALL.match(str(ultima.get("tool_call_id") or ""))
    return m.group(1) if m else None


def _oferece_tool(payload: dict[str, Any], nome: str) -> bool:
    tools = payload.get("tools")
    if not isinstance(tools, list):
        return False
    return any(
        isinstance(t, dict) and isinstance(t.get("function"), dict) and t["function"].get("name") == nome
        for t in tools
    )


def _oferece_todowrite(payload: dict[str, Any]) -> bool:
    return _oferece_tool(payload, "todowrite")


def _oferece_question(payload: dict[str, Any]) -> bool:
    return _oferece_tool(payload, "question")


def _uso(texto: str) -> dict[str, int]:
    ctoks = max(1, len(texto) // 4)
    return {"prompt_tokens": 1, "completion_tokens": ctoks, "total_tokens": 1 + ctoks}


def _chunk_sse(modelo: str, criada: int, sid: str, delta: dict[str, Any], fim: str | None = None,
               usage: dict[str, int] | None = None) -> bytes:
    corpo: dict[str, Any] = {
        "id": sid, "object": "chat.completion.chunk", "created": criada, "model": modelo,
        "choices": [{"index": 0, "delta": delta, "finish_reason": fim}],
    }
    if usage is not None:
        corpo["usage"] = usage
    return f"data: {json.dumps(corpo, ensure_ascii=False)}\n\n".encode()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write(f"[gemini-web-bridge] {self.address_string()} - {fmt % args}\n")

    def _json(self, code: int, obj: dict[str, Any]) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _erro_openai(self, code: int, mensagem: str, tipo: str = "server_error") -> None:
        self._json(code, {"error": {"message": mensagem, "type": tipo, "code": code}})

    def _responder_stream(self, job: _Job | None, modelo: str, com_question: bool) -> None:
        """SSE até a próxima mudança do job: `todowrite` com a lista (com_lista) ou o texto final."""
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("Connection", "close")
        self.end_headers()
        criada = int(time.time())
        sid = f"chatcmpl-{uuid.uuid4().hex[:24]}"
        modelo = job.modelo if job else modelo.removeprefix("gemini-web/")

        def escrever(delta: dict[str, Any]) -> None:
            self.wfile.write(_chunk_sse(modelo, criada, sid, delta))

        def fechar(delta: dict[str, Any], fim: str, tamanho_de: str) -> None:
            escrever(delta)
            self.wfile.write(_chunk_sse(modelo, criada, sid, {}, fim, _uso(tamanho_de)))
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()

        try:
            escrever({"role": "assistant", "content": ""})
            if job is None:
                aviso = "A tarefa do Gemini se perdeu (o bridge reiniciou ou ela expirou). Reenvie o pedido."
                fechar({"content": aviso}, "stop", aviso)
                return
            intervalo = max(0.05, KEEPALIVE_INTERVALO_S)
            proximo_keepalive = time.monotonic() + intervalo
            agrupou = False
            while True:
                with job.cond:
                    if not (job.notas or job.versao > job.enviada or job.resultado is not None):
                        job.cond.wait(timeout=min(intervalo, 0.5))
                    notas, job.notas = job.notas, []
                    pendente = job.versao > job.enviada
                    terminou = job.resultado is not None
                for nota in notas:
                    escrever({"reasoning_content": f"- {time.strftime('%H:%M:%S')} {nota}\n"})
                if pendente and not terminou and not agrupou:
                    # Etapas costumam chegar em rajada (envio, entrega, leitura): agrupa numa lista só.
                    agrupou = True
                    self.wfile.flush()
                    time.sleep(PLANO_AGRUPAR_S)
                    continue
                if pendente:
                    with job.cond:
                        versao, todos = job.versao, job.plano.todos()
                        job.enviada = versao
                    args = json.dumps({"todos": todos}, ensure_ascii=False)
                    chamada = {"index": 0, "id": f"{PREFIXO_CALL}{job.id}_{versao}", "type": "function",
                               "function": {"name": "todowrite", "arguments": args}}
                    fechar({"tool_calls": [chamada]}, "tool_calls", args)
                    return
                if terminou:
                    mensagem = job.mensagem_final(com_question)
                    texto = mensagem["content"]
                    if "tool_calls" in mensagem:
                        if texto:
                            escrever({"content": texto})
                        chamada = {"index": 0, **mensagem["tool_calls"][0]}
                        fechar({"tool_calls": [chamada]}, "tool_calls", texto + chamada["function"]["arguments"])
                    else:
                        fechar({"content": texto}, "stop", texto)
                    return
                if notas:
                    self.wfile.flush()
                    proximo_keepalive = time.monotonic() + intervalo
                elif time.monotonic() >= proximo_keepalive:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    proximo_keepalive = time.monotonic() + intervalo
        except (BrokenPipeError, ConnectionResetError):
            if job is not None and not job.com_lista:
                job.cancelar.set()

    def do_GET(self) -> None:
        rota = self.path.split("?")[0]
        if rota == "/health":
            self._json(200, {"ok": True, "service": "gemini-web-bridge", "port": PORTA_PADRAO})
        elif rota == "/v1/models":
            agora = int(time.time())
            self._json(200, {"object": "list", "data": [
                {"id": m, "object": "model", "created": agora, "owned_by": "gemini-web-bridge"} for m in MODELOS
            ]})
        else:
            self._erro_openai(404, f"rota não encontrada: {self.path}", "not_found")

    def do_POST(self) -> None:
        if self.path.split("?")[0] != "/v1/chat/completions":
            self._erro_openai(404, f"rota não encontrada: {self.path}", "not_found")
            return
        try:
            tamanho = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(tamanho).decode("utf-8")) if tamanho > 0 else {}
        except Exception:
            self._erro_openai(400, "JSON inválido no corpo da requisição", "invalid_request_error")
            return
        stream = bool(payload.get("stream"))
        com_lista = stream and _oferece_todowrite(payload)
        com_question = _oferece_question(payload)
        job_id = _job_da_continuacao(payload.get("messages")) if com_lista else None
        if job_id is not None:
            with _JOBS_LOCK:
                job_existente = _JOBS.get(job_id)
            self._responder_stream(job_existente, str(payload.get("model") or MODELO_PADRAO), com_question)
            return
        bruto_mod = str(payload.get("model") or MODELO_PADRAO).strip()
        modelo = bruto_mod.removeprefix("gemini-web/")
        modelo_ui = MODELOS.get(modelo)
        if modelo_ui is None:
            self._erro_openai(400, f"modelo '{bruto_mod}' não suportado; use: {', '.join(MODELOS)}", "invalid_request_error")
            return
        try:
            turno = preparar_turno(payload.get("messages") or [])
        except ValueError as e:
            self._erro_openai(400, str(e), "invalid_request_error")
            return
        runner = self.server.runner  # type: ignore[attr-defined]
        sessao = str(self.headers.get("x-opencode-session") or self.headers.get("x-session-affinity") or "").strip()
        sessao = sessao if _RE_SESSAO.match(sessao) else ""
        trava = _trava_da_sessao(sessao)
        continua = bool(conversa_da_sessao(sessao)) or bool(trava is not None and trava.locked())
        sys.stderr.write(f"[gemini-web-bridge] turno sessao={sessao or '-'} conversa={'mesma' if continua else 'nova'} "
                         f"msgs={len(payload.get('messages') or [])} texto={len(turno.texto)} "
                         f"anexos={[Path(a).name for a in turno.anexos]} contexto={len(turno.contexto)}\n")

        job = _Job(modelo, modelo_ui, com_lista, continua, len(turno.anexos))
        if not stream:
            t = threading.Thread(target=job.rodar, args=(runner, turno, modelo_ui, sessao), daemon=True)
            t.start()
            while not job.terminou.wait(0.25):
                if _cliente_desconectou(self.connection):
                    job.cancelar.set()
                    return
            assert job.resultado is not None
            code, texto, tipo = job.resultado
            if code != 200:
                self._erro_openai(code, texto, tipo)
                return
            mensagem = job.mensagem_final(com_question)
            fim = "tool_calls" if "tool_calls" in mensagem else "stop"
            self._json(200, {
                "id": f"chatcmpl-{uuid.uuid4().hex[:24]}", "object": "chat.completion",
                "created": int(time.time()), "model": modelo,
                "choices": [{"index": 0, "message": mensagem, "finish_reason": fim}],
                "usage": _uso(mensagem["content"] + "".join(
                    c["function"]["arguments"] for c in mensagem.get("tool_calls", []))),
            })
            return

        if com_lista:
            _guardar_job(job)
        threading.Thread(target=job.rodar, args=(runner, turno, modelo_ui, sessao), daemon=True).start()
        # Sem lista, falha rápida (NEEDS_LOGIN, CAPTCHA...) volta como erro HTTP limpo, não como texto.
        if not com_lista and job.terminou.wait(max(0.0, KEEPALIVE_PRIMEIRO_S)) and job.resultado[0] != 200:
            self._erro_openai(*job.resultado)
            return
        self._responder_stream(job, modelo, com_question)


def make_server(host: str = HOST_PADRAO, port: int = PORTA_PADRAO, runner: Runner | None = None) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), _Handler)
    server.runner = runner or runner_real  # type: ignore[attr-defined]
    return server


def main() -> int:
    server = make_server()
    sys.stderr.write(f"[gemini-web-bridge] ouvindo em {HOST_PADRAO}:{PORTA_PADRAO}\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
