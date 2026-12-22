"""Testes de `bin/gemini-task` e `scripts/gemini_web_bridge.py` com driver e runner falsos.

Cobre brief e prompt-ponteiro, espera por `done.json`, watchdog MCP com quarentena e fallback local,
NEEDS_LOGIN/CAPTCHA, runs.jsonl e a superfície HTTP do bridge (health, models, chat com e sem SSE).
Nenhum teste toca a rede nem o Chrome real.
"""
import base64
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import stat
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO = Path(__file__).resolve().parent.parent


def _carregar(nome, caminho):
    loader = importlib.machinery.SourceFileLoader(nome, str(REPO / caminho))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(nome, loader))
    loader.exec_module(mod)
    return mod


gt = _carregar("gemini_task", "bin/gemini-task")
bridge = _carregar("gemini_bridge", "scripts/gemini_web_bridge.py")

CDP = "http://127.0.0.1:9223"
ENVIADO = {"ok": True, "status": "enviado", "targetId": "tid", "etapas": [], "modo_ativado": "task"}
GERANDO = {"ok": True, "limite": False, "captcha": False, "gerando": True, "ultima": ""}
PARADO = {"ok": True, "gerando": False, "permissao_mcp": False, "ultima": ""}


def gravar_done(task_dir, resumo="ok", texto=None):
    if texto is not None:
        (task_dir / "resultado.md").write_text(texto, encoding="utf-8")
    (task_dir / "done.json").write_text(json.dumps({
        "task_id": task_dir.name, "status": "ok", "resumo": resumo,
        "resultado_path": str(task_dir / "resultado.md")}), encoding="utf-8")


def driver(run=ENVIADO, outro=None):
    """Driver falso: `run` responde ao envio (dict ou função do payload); o resto devolve `outro` (ou {ok})."""
    def fake(cdp, *a, **k):
        if a and a[0] == "run":
            return run(json.loads(a[1])) if callable(run) else run
        return outro(a) if callable(outro) else (outro or {"ok": True})
    return fake


class Patches(unittest.TestCase):
    def p(self, alvo, nome, valor):
        patcher = mock.patch.object(alvo, nome, valor)
        patcher.start()
        self.addCleanup(patcher.stop)


class BriefEPrompt(unittest.TestCase):
    def test_brief(self):
        brief = gt.montar_brief("Faça X", bot="principal")
        self.assertIn("Perfil mcpfs preferido: `principal`", brief)
        self.assertIn("Faça X", brief)
        brief = gt.montar_brief("  Faça Y  ")
        self.assertNotIn("Perfil mcpfs", brief)
        self.assertIn("Faça Y", brief)

    def test_mensagem_leva_o_texto_inteiro_e_o_rodape(self):
        tid, texto = "gt_20261209_000000_abc123", "linha 1\n" + "x" * 5000
        msg, ponteiro = gt.montar_mensagem(tid, texto)
        self.assertFalse(ponteiro)
        corpo, rodape = msg.split("\n\n---\n")
        self.assertEqual(corpo, texto.strip())
        for trecho in (f"[Orca · turno {tid}]", f'concluir_tarefa(task_id="{tid}"', f"{tid}/resultado.md"):
            self.assertIn(trecho, rodape)
        self.assertNotIn("brief.md", msg)

    def test_mensagem_conversa_nova_cita_diretorio_e_contexto_e_a_retomada_nao(self):
        dirs = {"contexto": True, "diretorio": "/home/usuario/Principal"}
        nova, _ = gt.montar_mensagem("gt_x123", "oi", bot="design", nova=True, **dirs)
        for trecho in ("Diretório de trabalho no Orca: /home/usuario/Principal.", "gt_x123/contexto.md", "design"):
            self.assertIn(trecho, nova)
        mesma, _ = gt.montar_mensagem("gt_x123", "oi", nova=False, **dirs)
        self.assertNotIn("contexto.md", mesma)
        self.assertNotIn("Diretório de trabalho", mesma)

    def test_mensagem_longa_vai_pelo_brief(self):
        msg, ponteiro = gt.montar_mensagem("gt_x123", "y" * (gt.LIMITE_DIGITAR + 1))
        self.assertTrue(ponteiro)
        self.assertIn("gt_x123/brief.md", msg)
        self.assertLess(len(msg), 2000)


class EsperaDeterministica(Patches):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.task_dir = Path(td.name) / "gt_teste_001"
        self.task_dir.mkdir(parents=True)
        self.p(gt, "_sleep", lambda s: None)

    def esperar(self, drv=None, tid="tid-x", timeout=5.0):
        if drv:
            self.p(gt, "_node_driver", drv)
        return gt._esperar_conclusao(CDP, self.task_dir, tid, timeout)

    def test_done_json_retorna_ok_com_texto(self):
        gravar_done(self.task_dir, "feito", "resposta final")
        fim = gt._esperar_conclusao(CDP, self.task_dir, None, 5)
        self.assertEqual((fim["status"], fim["texto"], fim["fonte"]), ("ok", "resposta final", "concluir_tarefa"))

    def test_timeout_sem_done(self):
        self.assertEqual(gt._esperar_conclusao(CDP, self.task_dir, None, 0.1)["status"], "TIMEOUT")

    def test_fallback_dom_limite_e_captcha(self):
        for campo, status in (("limite", "LIMITE_COTA"), ("captcha", "CAPTCHA_BLOCKED")):
            st = {"ok": True, "limite": False, "captcha": False, "gerando": False, "ultima": "", campo: True}
            self.assertEqual(self.esperar(lambda cdp, *a, st=st, **k: st)["status"], status)

    def test_resultado_sem_done_aguarda_concluir_tarefa_clicando_permitir(self):
        self.task_dir.joinpath("resultado.md").write_text("entrega completa real", encoding="utf-8")
        self.p(gt, "RESULTADO_GRACE_DONE_S", 5.0)
        polls = []

        def fake(cdp, *a, **k):
            polls.append(1)
            if len(polls) == 1:
                return {"ok": True, "gerando": True, "permissao_mcp": True,
                        "permissao_clicada": "clicado:Permitir uma vez", "ultima": ""}
            if len(polls) == 2:
                gravar_done(self.task_dir, "concluido limpo")
            return PARADO

        fim = self.esperar(fake, "tid-grace")
        self.assertEqual((fim["status"], fim["fonte"], fim["resumo"]), ("ok", "concluir_tarefa", "concluido limpo"))
        self.assertGreaterEqual(len(polls), 2)

    def test_resultado_fecha_quando_parado_e_sem_permissao_mcp(self):
        self.task_dir.joinpath("resultado.md").write_text("resultado sem done mas parado", encoding="utf-8")
        fim = self.esperar(lambda cdp, *a, **k: PARADO, "tid-parado")
        self.assertEqual((fim["status"], fim["fonte"], fim["texto"]), ("ok", "resultado_md", "resultado sem done mas parado"))

    def test_driver_prioriza_sempre_permitir_e_espera_o_card_montar(self):
        self.assertIn("sempre permitir|permitir sempre|always allow", gt.DRIVER_NODE)
        self.assertIn("candSempre || candUmaVez", gt.DRIVER_NODE)
        self.task_dir.joinpath("resultado.md").write_text("resultado pronto antes do card montar", encoding="utf-8")
        seq = []

        def fake(cdp, *a, **k):
            seq.append(1)
            if len(seq) == 2:  # o card montou e o driver clicou "Sempre permitir"
                gravar_done(self.task_dir, "sempre permitir clicado")
                return {**PARADO, "permissao_mcp": True, "permissao_clicada": "clicado:Sempre permitir"}
            return PARADO

        fim = self.esperar(fake, "tid-race")
        self.assertEqual((fim["fonte"], fim["resumo"]), ("concluir_tarefa", "sempre permitir clicado"))

    def test_driver_aceita_permitir_simples_em_card_de_confirmacao_e_nao_fecha_no_dom(self):
        self.assertIn("^(permitir|allow)$", gt.DRIVER_NODE)
        self.assertIn("candSempre || candUmaVez || candSimples", gt.DRIVER_NODE)
        self.assertIn("emContextoConfirmacao", gt.DRIVER_NODE)
        card = (
            "Cwd: /working_dir/c_87a8371c95cb91df\n\n"
            "Revise ações e informações que você possa considerar sensíveis. Revisar riscos\n\n"
            "Não permitir\nPermitir\nAguardando sua entrada"
        )
        self.assertTrue(gt._parece_aguardando_permissao(card))
        self.assertTrue(gt._parece_aguardando_permissao(
            "This action has been flagged as potentially unsafe.\nDon't allow\nAllow\nWaiting for your input"
        ))
        self.assertFalse(gt._parece_aguardando_permissao(
            card + "\nO Gemini disse\n\nEngenharia reversa concluída.\n\nConcluído"
        ))
        self.task_dir.joinpath("resultado.md").write_text(card, encoding="utf-8")
        self.assertFalse(gt._resultado_e_real(self.task_dir / "resultado.md"))
        self.task_dir.joinpath("resultado.md").unlink()

        etapas = []
        self.p(gt, "_etapa", lambda codigo, texto, **k: etapas.append((codigo, texto, k)))
        self.p(gt, "MIN_GERACAO_S", 0.0)
        self.p(gt, "ESTAVEL_S", 0.0)
        self.p(gt, "WATCHDOG_BOOT_S", 0.0)
        seq = iter([
            {**PARADO, "ultima": card, "permissao_mcp": True, "permissao_clicada": "clicado:Permitir"},
            {**PARADO, "ultima": card},  # ainda não virou "gerando": NÃO pode encerrar pelo DOM
            {**GERANDO, "ultima": "Baixando vídeos..."},
            {**PARADO, "ultima": "O Gemini disse\n\nVídeos baixados e analisados.\n\nConcluído"},
            {**PARADO, "ultima": "O Gemini disse\n\nVídeos baixados e analisados.\n\nConcluído"},
        ])
        fim = self.esperar(lambda *a, **k: next(seq), "tid-permitir")
        self.assertEqual((fim["status"], fim["fonte"], fim["texto"]),
                         ("ok", "dom", "Vídeos baixados e analisados."))
        self.assertEqual(fim.get("permissoes_clicadas"), 1)
        self.assertTrue(any(c == "permissao" and k.get("acao") == "clicado:Permitir" for c, _, k in etapas))

    def test_nao_fecha_no_dom_vazio_enquanto_monta_card_compartilhar_e_clica_dois_cards(self):
        # Caso real 2026-12-15 (620f80df496e2318 / a49953e0086c6213): pausa em "...Concluído\nO Gemini disse"
        # antes do card "Permitir que o Gemini compartilhe informações" não pode encerrar com texto="".
        pausa_vazia = "Raciocínio concluído\nEncaminhando para o agente\nOrca Tasks Mcp\nConcluído\nO Gemini disse"
        card_compartilhar = (
            pausa_vazia + "\nOrca Tasks Mcp\n\n"
            "Permitir que o Gemini compartilhe informações para concluir sua tarefa?\n\n"
            "Ferramenta: Mcpfs executar\nArgs: {\"instrucao\":\"" + ("x" * 2000) + "\"}\n"
            "Revise ações e informações que você possa considerar sensíveis. Revisar riscos\n\n"
            "Não permitir\nPermitir\nAguardando sua entrada"
        )
        self.assertEqual(gt._limpar_resposta_dom(pausa_vazia), "")
        self.assertTrue(gt._parece_progresso_dom(gt._limpar_resposta_dom(pausa_vazia)))
        self.assertTrue(gt._parece_progresso_dom("Raciocínio concluído"))
        self.assertTrue(gt._parece_aguardando_permissao(card_compartilhar))
        self.assertFalse(gt._parece_aguardando_permissao(
            card_compartilhar + "\nO Gemini disse\n\nEnvio concluído.\n\nConcluído"
        ))

        self.p(gt, "MIN_GERACAO_S", 0.0)
        self.p(gt, "ESTAVEL_S", 0.0)
        self.p(gt, "WATCHDOG_BOOT_S", 0.0)
        self.p(gt, "_etapa", lambda *a, **k: None)
        polls = [
            {**PARADO, "ultima": pausa_vazia},
            {**PARADO, "ultima": pausa_vazia},  # 2º poll idêntico, mas texto_limpo == "": NÃO pode encerrar!
            {**PARADO, "ultima": card_compartilhar, "permissao_mcp": True, "permissao_clicada": "clicado:Permitir"},
            {**PARADO, "ultima": pausa_vazia},  # pausa antes do 2º card: NÃO pode encerrar!
            {**PARADO, "ultima": pausa_vazia},
            {**PARADO, "ultima": card_compartilhar, "permissao_mcp": True, "permissao_clicada": "clicado:Permitir"},
            {**GERANDO, "ultima": "Executando ferramenta..."},
        ]
        idx = 0

        def fake(*a, **k):
            nonlocal idx
            if idx < len(polls):
                res = polls[idx]
                idx += 1
                return res
            gravar_done(self.task_dir, "ok", "Mensagem enviada após 2 confirmações.")
            return PARADO

        fim = self.esperar(fake, "tid-dois-cards")
        self.assertEqual((fim["status"], fim["fonte"], fim["texto"], fim.get("permissoes_clicadas")),
                         ("ok", "concluir_tarefa", "Mensagem enviada após 2 confirmações.", 2))

    def test_piscada_gerando_false_nao_reaproveita_estavel_desde_antigo(self):
        # Enquanto gerando=True, estavel_desde deve ficar zerado; uma piscada única para gerando=False
        # antes do concluir_tarefa não pode disparar fallback DOM imediato.
        self.p(gt, "MIN_GERACAO_S", 0.0)
        self.p(gt, "ESTAVEL_S", 0.05)
        self.p(gt, "ESTAVEL_TASK_DOM_S", 0.05)
        self.p(gt, "WATCHDOG_BOOT_S", 0.0)
        self.p(gt, "_etapa", lambda *a, **k: None)
        texto_meio = "Analisando a fila de clientes..."
        chamadas = 0

        def fake(*a, **k):
            nonlocal chamadas
            chamadas += 1
            if chamadas == 1:
                return {**GERANDO, "ultima": texto_meio}
            if chamadas == 2:
                time.sleep(0.08)  # passou > ESTAVEL_TASK_DOM_S, mas estava gerando=True!
                return {**PARADO, "ultima": texto_meio}  # piscada única para False
            gravar_done(self.task_dir, "ok", "Resposta completa via concluir_tarefa")
            return {**PARADO, "ultima": texto_meio}

        fim = self.esperar(fake, "tid-piscada")
        self.assertEqual((fim["status"], fim["fonte"], fim["texto"]),
                         ("ok", "concluir_tarefa", "Resposta completa via concluir_tarefa"))

    def test_bridge_nao_promove_resumo_interno_de_dom_vazio_a_resposta_200(self):
        res = {"status": "ok", "fonte": "dom", "texto": "", "resumo": "concluido via fallback DOM (sem concluir_tarefa)"}
        prosa, pergs = bridge._separar_perguntas(res, time.time())
        self.assertEqual((prosa, pergs), ("", []))
        code, msg, _ = bridge._classificar_resultado(res, prosa, bool(pergs))
        self.assertEqual(code, 502)
        self.assertIn("fallback DOM", msg)



class ParserEModelo(unittest.TestCase):
    def test_parser_run(self):
        parse = gt.build_parser().parse_args
        a = parse(["run", "--modo", "chat", "--modelo", "neon", "--esforco", "alto", "--prompt", "x"])
        self.assertEqual((a.modo, a.modelo, a.esforco), ("chat", "neon", "alto"))
        for c in ("ultra", "u0", "auto"):
            self.assertEqual(parse(["run", "--conta", c, "--prompt", "x"]).conta, c)
        padrao = parse(["run", "--prompt", "x"])
        self.assertEqual((padrao.modo, padrao.modelo, padrao.esforco), ("task", "", ""))
        self.assertEqual(parse(["login"]).comando, "login")

    def test_modelo_e_esforco_vem_do_roteador_e_explicito_vence(self):
        rota = {"ferramenta": "antigravity", "model": "gemini-4-hydrogen", "effort": "high"}
        with mock.patch.object(gt.llm, "rota", return_value=rota) as r:
            self.assertEqual(gt._modelo_e_esforco("brief", "", ""), ("hydrogen", "alto"))
            self.assertEqual(gt._modelo_e_esforco("brief", "carbon", ""), ("carbon", "alto"))
            self.assertIn("--ferramenta", r.call_args.args)
        # o Antigravity também roda Claude, que o Gemini Web não tem: vale o primeiro Gemini da lista
        com_claude = {**rota, "model": "claude-opus-5-5", "candidatos": [
            {"model": "claude-opus-5-5", "effort": "high"}, {"model": "gemini-4-neon", "effort": "low"}, rota]}
        with mock.patch.object(gt.llm, "rota", return_value=com_claude):
            self.assertEqual(gt._modelo_e_esforco("brief", "", ""), ("neon", "baixo"))
        with mock.patch.object(gt.llm, "rota", side_effect=AssertionError("não consulta")):
            self.assertEqual(gt._modelo_e_esforco("brief", "neon", "baixo"), ("neon", "baixo"))
        with mock.patch.object(gt.llm, "rota", return_value={}):
            self.assertEqual(gt._modelo_e_esforco("brief", "", ""), ("", ""))
        # modo Tarefas não tem nível de esforço: nem consulta o roteador nem pede esforço ao driver
        with mock.patch.object(gt.llm, "rota", side_effect=AssertionError("não consulta")):
            self.assertEqual(gt._modelo_e_esforco("brief", "neon", "", com_esforco=False), ("neon", ""))
        with mock.patch.object(gt.llm, "rota", return_value=rota):
            self.assertEqual(gt._modelo_e_esforco("brief", "", "", com_esforco=False), ("hydrogen", ""))

    def test_norm_esforco_e_limpeza_chat(self):
        for bruto, norm in (("Médio", "medio"), ("high", "alto"), ("low", "baixo")):
            self.assertEqual(gt._norm_esforco(bruto), norm)
        self.assertEqual(gt._limpar_resposta_chat("O Gemini disse\n\nresposta real"), "resposta real")
        self.assertEqual(gt._limpar_resposta_chat("  resposta sem prefixo  "), "resposta sem prefixo")
        # texto real do DOM no modo Tarefas (E2E de 2026-12-11): raciocínio + card do @orca antes da resposta
        dom = ("O número da imagem foi identificado e somado.\nSomando um ao número da imagem anterior para responder\n"
               "Orca Tasks Mcp\nConcluído\nO Gemini disse\n\n7320\n\nConcluído")
        for bruto, limpo in ((dom, "7320"), ("resposta sem cabeçalho\n\nConcluído", "resposta sem cabeçalho"),
                             ("Concluído o relatório:\nlinha 2", "Concluído o relatório:\nlinha 2")):
            self.assertEqual(gt._limpar_resposta_dom(bruto), limpo)

    def test_doctor_pega_lock_do_cdp_antes_do_estado(self):
        locks_vistos = []

        def fake_drv(cdp, *a, **k):
            locks_vistos.append((gt.TASKS_ROOT / "lock-cdp-ultra.lock").is_file())
            return {"ok": True, "logado": True, "login": False, "captcha": False}

        with tempfile.TemporaryDirectory() as td, mock.patch.multiple(
                gt, TASKS_ROOT=Path(td), _cdp_ok=lambda cdp: True, _node_driver=fake_drv,
                _systemctl=lambda *a: SimpleNamespace(stdout="active"),
                _http_get_json=lambda *a, **k: {"ok": True}, _quota=lambda *a: {}):
            res = gt.cmd_doctor()
        self.assertTrue(res["perfil"]["logado"])
        self.assertEqual(locks_vistos, [True])
        bloco_fechar = gt.DRIVER_NODE.split('if (comando === "fechar")', 1)[1].split("function finish", 1)[0]
        self.assertNotIn("\n  b.close();", bloco_fechar)


class RunFailClean(Patches):
    """cmd_run com driver falso: NEEDS_LOGIN, CAPTCHA, reenvio, watchdog e fallback sem Chrome real."""

    SEM_TAREFAS = {"ok": False, "status": "SEM_MODO_TASK", "targetId": "tid-chat",
                   "erro": "modo Tarefas nao ativou: sem-segmented-tarefas",
                   "etapas": ["composer ok", "barra: sem segmento apos 15s", "modo-task: sem-segmented-tarefas"]}

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        for nome, valor in (("TASKS_ROOT", self.root / "tasks"), ("STATE_ROOT", self.root / "state"),
                            ("RUNS_PATH", self.root / "state/runs.jsonl"), ("_cdp_ok", lambda cdp: True)):
            self.p(gt, nome, valor)
        self.p(gt.llm, "rota", lambda *a, **k: {})
        env = mock.patch.dict(os.environ, {"CODEX_CB_ESTADO": str(self.root / "cb.json"),
                                           "GEMINI_TASK_PACER_PATH": str(self.root / "pacer.json")})
        env.start()
        self.addCleanup(env.stop)

    def args(self, **kw):
        base = dict(prompt="pedido", brief_file="", conta="auto", bot=None, out="", timeout=30.0, cdp=CDP,
                    modo="task", modelo="", esforco="", conversa="", anexo=[], contexto_file="", diretorio="",
                    manter_aba=False, sem_fallback_local=False, json=True, dry_run=False)
        return SimpleNamespace(**{**base, **kw})

    def run_(self, **kw):
        return gt.cmd_run(self.args(**kw))

    def ultimo_run(self):
        return json.loads(gt.RUNS_PATH.read_text(encoding="utf-8").strip().splitlines()[-1])

    def meta(self):
        return json.loads(next(gt.TASKS_ROOT.glob("gt_*/meta.json")).read_text(encoding="utf-8"))

    def sem_fallback(self):
        self.p(gt, "_rota_fallback", lambda *a, **k: {"disponivel": False})

    def test_needs_login_e_captcha_fail_clean(self):
        self.p(gt, "_sleep", lambda s: None)  # a 2ª rodada cai no intervalo do pacer
        for conta, status in (("ultra", "NEEDS_LOGIN"), ("u0", "CAPTCHA_BLOCKED")):
            envios, falha = [], {"ok": False, "status": status, "targetId": "tid", "etapas": []}
            self.p(gt, "_node_driver", driver(lambda p, e=envios, f=falha: e.append(p) or f))
            self.assertEqual(self.run_(conta=conta), 1)
            self.assertEqual(len(envios), 1)
            self.assertEqual(self.ultimo_run()["status"], status)
        self.assertEqual(json.loads(gt.RUNS_PATH.read_text(encoding="utf-8").splitlines()[0])["conta"], "ultra")

    def test_captcha_ativa_quarentena_e_impede_rajada_no_chrome(self):
        self.p(gt, "_sleep", lambda s: None)
        envios = []
        falha = {"ok": False, "status": "CAPTCHA_BLOCKED", "targetId": "tid", "etapas": ["captcha"]}
        self.p(gt, "_node_driver", driver(lambda p: envios.append(p) or falha))
        self.assertEqual(self.run_(conta="ultra"), 1)
        self.assertEqual(len(envios), 1)
        self.assertEqual((gt._quarentena() or {}).get("motivo"), "CAPTCHA_BLOCKED")
        # 2ª tentativa (mesmo continuando conversa) aborta antes de abrir aba no Chrome
        self.assertEqual(self.run_(conta="ultra", conversa="https://gemini.google.com/app/1111111111111111"), 1)
        self.assertEqual(len(envios), 1)
        self.assertEqual(self.ultimo_run()["status"], "CAPTCHA_BLOCKED")

    def test_cadencia_navegacao_separa_conversa_aberta_de_chat_novo(self):
        sleeps = []
        self.p(gt, "_sleep", sleeps.append)
        self.p(gt, "NAV_COOLDOWN_NOVA_S", 25.0)
        self.p(gt, "NAV_COOLDOWN_CONT_S", 8.0)
        self.p(gt, "_node_driver", driver({**ENVIADO, "conversa_url": "https://gemini.google.com/app/1111111111111111"}))
        self.p(gt, "_esperar_conclusao", lambda *a, **k: {"status": "ok", "texto": "ok", "fonte": "concluir_tarefa"})
        url = "https://gemini.google.com/app/1111111111111111"
        # Abrir chat novo não atrasa a 1ª mensagem em chat já aberto
        self.assertEqual(self.run_(prompt="chat novo"), 0)
        self.assertEqual(sleeps, [])
        self.assertEqual(self.run_(conversa=url, prompt="turno 1"), 0)
        self.assertEqual(sleeps, [])
        # Rajada de 2 mensagens seguidas em chat já aberto usa o cooldown curto (8s), não o de chat novo (25s)
        self.assertEqual(self.run_(conversa=url, prompt="turno 2"), 0)
        self.assertTrue(sleeps and 5.0 <= sleeps[0] <= 8.1, f"sleeps={sleeps}")

    def test_continuacao_nunca_bloqueia_com_slots_cheios(self):
        self.p(gt, "_sleep", lambda s: None)
        self.p(gt, "_node_driver", driver({**ENVIADO, "conversa_url": "https://gemini.google.com/app/1111111111111111"}))
        self.p(gt, "_esperar_conclusao", lambda *a, **k: {"status": "ok", "texto": "ok", "fonte": "concluir_tarefa"})
        for idx in range(10):
            gt._pacer("reserve", "--task-id", f"gt_lotado_{idx}", "--conta", "ultra", "--pid", str(os.getpid()),
                      "--ttl-s", "900", "--max-active", "10")
        # Mesmo com 10/10 conversas novas ocupadas, conversa já aberta segue sem SLOTS_CHEIOS
        self.assertEqual(self.run_(conversa="https://gemini.google.com/app/1111111111111111", prompt="sigo falando"), 0)
        self.assertEqual(self.ultimo_run()["status"], "ok")

    def test_cdp_indisponivel_emite_json_com_status(self):
        self.p(gt, "_cdp_ok", lambda _cdp: False)
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = self.run_()
        self.assertEqual(rc, 3)
        dados = json.loads(out.getvalue().strip())
        self.assertEqual(dados["status"], "CDP_INDISPONIVEL")
        self.assertIn("login", dados["erro"])
        self.assertEqual(self.ultimo_run()["status"], "CDP_INDISPONIVEL")

    def test_driver_captcha_sem_falso_positivo_em_conversa_aberta(self):
        with tempfile.TemporaryDirectory() as td:
            drv = Path(td) / "driver.mjs"
            drv.write_text(gt.DRIVER_NODE, encoding="utf-8")
            chk = subprocess.run([str(gt.NODE_BIN), "--check", str(drv)], capture_output=True, text=True, check=False)
            self.assertEqual(chk.returncode, 0, chk.stderr)
            m = re.search(r"const FN_TEM_CAPTCHA = `([^`]+)`;", gt.DRIVER_NODE)
            self.assertIsNotNone(m, "FN_TEM_CAPTCHA ausente no DRIVER_NODE")
            probe = Path(td) / "probe.mjs"
            probe.write_text(
                f"const fnSrc = `{m.group(1)}`;\n"
                "const run = (env, composer, respostas) => {\n"
                "  globalThis.location = { href: env.href || 'https://gemini.google.com/app/3333333333333333' };\n"
                "  globalThis.document = {\n"
                "    body: { innerText: env.text || '' },\n"
                "    querySelectorAll: (sel) => (env.els || []).filter((e) => sel.split(',').some((s) => e.matches.includes(s.trim()))),\n"
                "  };\n"
                "  return eval(fnSrc)(composer, respostas);\n"
                "};\n"
                "const visEl = (matches, { src = '', inChat = false, badge = false, w = 300, h = 200 } = {}) => ({\n"
                "  matches,\n"
                "  getAttribute: (k) => (k === 'src' ? src : ''),\n"
                "  getBoundingClientRect: () => ({ width: w, height: h }),\n"
                "  closest: (s) => (s.includes('grecaptcha-badge') ? badge : inChat),\n"
                "});\n"
                "const res = {\n"
                "  conversaComRecaptchaNoTexto: run({ text: 'button class=\"infusion-recaptcha\" id=\"recaptcha_123\"' }, true, true),\n"
                "  conversaSoComRespostas: run({ text: 'o captcha falhou aqui' }, false, true),\n"
                "  badgeInvisivel: run({ text: 'carregando', els: [visEl(['iframe[src*=\"recaptcha\"]'], { src: 'https://www.google.com/recaptcha/api2/anchor?size=invisible', badge: true })] }, false, false),\n"
                "  urlSorry: run({ href: 'https://www.google.com/sorry/index?continue=https://gemini.google.com/app' }, true, true),\n"
                "  bframeVisivel: run({ els: [visEl(['iframe[src*=\"recaptcha/api2/bframe\"]'], { src: 'https://www.google.com/recaptcha/api2/bframe' })] }, true, true),\n"
                "  telaBloqueioTexto: run({ text: 'Confirme: I\\'m not a robot para continuar' }, false, false),\n"
                "};\n"
                "console.log(JSON.stringify(res));\n",
                encoding="utf-8",
            )
            r = subprocess.run([str(gt.NODE_BIN), str(probe)], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, r.stderr)
            res = json.loads(r.stdout.strip())
            self.assertFalse(res["conversaComRecaptchaNoTexto"])
            self.assertFalse(res["conversaSoComRespostas"])
            self.assertFalse(res["badgeInvisivel"])
            self.assertTrue(res["urlSorry"])
            self.assertTrue(res["bframeVisivel"])
            self.assertTrue(res["telaBloqueioTexto"])

    def respostas(self, *seq):
        envios = []
        self.p(gt, "_node_driver", driver(lambda p: envios.append(p) or seq[min(len(envios), len(seq)) - 1]))
        return envios

    def test_sem_modo_task_tenta_aba_nova_em_vez_de_enviar_no_chat(self):
        envios = self.respostas(self.SEM_TAREFAS, {**ENVIADO, "targetId": "tid-task", "modelo_ativado": "neon"})
        etapas = []
        self.p(gt, "_sleep", lambda s: None)
        self.p(gt, "_etapa", lambda codigo, texto, **kw: etapas.append(codigo))
        self.p(gt, "_esperar_conclusao", lambda *a, **kw: {"status": "ok", "texto": "feito", "fonte": "concluir_tarefa"})
        self.assertEqual(self.run_(conta="ultra", modelo="neon"), 0)
        self.assertEqual(len(envios), 2)
        self.assertIn("reenvio", etapas)
        self.assertEqual(self.meta()["modo_ativado"], "task")
        self.assertEqual([r["motivo"] for r in self.meta()["reenvios"]], ["SEM_MODO_TASK"])

    def test_sem_modo_task_duas_vezes_vira_falha_e_nao_finge_modo(self):
        envios = self.respostas(self.SEM_TAREFAS)
        self.p(gt, "_sleep", lambda s: None)
        self.sem_fallback()
        self.assertEqual(self.run_(conta="ultra", modelo="neon"), 1)
        self.assertEqual(len(envios), 2)
        self.assertEqual(self.ultimo_run()["status"], "SEM_MODO_TASK")
        self.assertIsNone(self.meta()["modo_ativado"])

    def test_driver_node_compila_espera_barra_e_recusa_task_no_chat(self):
        drv = self.root / "driver.mjs"
        drv.write_text(gt.DRIVER_NODE, encoding="utf-8")
        chk = subprocess.run([str(gt.NODE_BIN), "--check", str(drv)], capture_output=True, text=True)
        self.assertEqual(chk.returncode, 0, chk.stderr)
        self.assertIn('out.status = "SEM_MODO_TASK"', gt.DRIVER_NODE)
        self.assertIn("const msSegmento = await esperar(temSegmento, 15000)", gt.DRIVER_NODE)

    def test_limite_cota_abre_quarentena_e_nao_reenvia(self):
        envios = self.respostas(ENVIADO)
        self.p(gt, "_esperar_conclusao", lambda *a, **k: {"status": "LIMITE_COTA", "texto": "", "fonte": "dom"})
        self.sem_fallback()
        self.assertEqual(self.run_(timeout=10.0), 1)
        self.assertEqual(len(envios), 1)
        self.assertEqual(gt._quarentena()["motivo"], "LIMITE_COTA")

    def test_run_modo_chat_prompt_direto_sem_orca(self):
        envios = []
        self.p(gt, "_node_driver", driver(
            lambda p: envios.append(p) or {**ENVIADO, "modo_ativado": "chat", "modelo_ativado": "neon",
                                           "esforco_ativado": "alto"},
            lambda a: {**GERANDO, "gerando": False, "ultima": "O Gemini disse\n\nresposta chat limpa"}))
        self.p(gt, "MIN_GERACAO_S", 0)
        self.p(gt, "ESTAVEL_S", 0.1)
        rc = self.run_(conta="ultra", modo="chat", modelo="neon", esforco="alto", prompt="Escreva a abertura X",
                       timeout=10.0)
        self.assertEqual(rc, 0)
        payload = envios[0]
        self.assertEqual((payload["modo"], payload["modelo"], payload["esforco"]), ("chat", "neon", "alto"))
        self.assertNotIn("@orca", payload["prompt"])
        self.assertNotIn("ler_arquivo", payload["prompt"])
        self.assertIn("Escreva a abertura X", payload["prompt"])
        reg = self.ultimo_run()
        self.assertEqual((reg["modo"], reg["modelo_ativado"], reg["esforco_ativado"]), ("chat", "neon", "alto"))
        resultado = next(gt.TASKS_ROOT.glob("gt_*/resultado.md")).read_text(encoding="utf-8")
        self.assertNotIn("O Gemini disse", resultado)
        self.assertIn("resposta chat limpa", resultado)

    def test_dry_run_nao_chama_driver(self):
        self.p(gt, "_node_driver", mock.Mock(side_effect=AssertionError("driver em dry-run")))
        self.assertEqual(self.run_(dry_run=True, prompt="ola"), 0)
        # --modelo é aceito em --modo task
        self.assertEqual(self.run_(conta="ultra", prompt="teste", modelo="neon", dry_run=True), 0)
        dirs = sorted(d for d in gt.TASKS_ROOT.iterdir() if d.is_dir())
        self.assertEqual(len(dirs), 2)
        self.assertTrue((dirs[0] / "brief.md").is_file() and (dirs[0] / "meta.json").is_file())
        self.assertEqual(stat.S_IMODE(dirs[0].stat().st_mode), 0o700)

    def test_fila_avisa_o_restante_a_cada_30s(self):
        avisos, dormidas = [], []
        self.p(gt, "_sleep", dormidas.append)
        self.p(gt, "_etapa", lambda codigo, texto, **kw: avisos.append((codigo, kw)))
        gt._esperar_fila(92.7, {"ativos": 3, "max_ativos": 10})
        self.assertEqual([kw["espera_s"] for _c, kw in avisos], [93, 63, 33])  # 2,7 s finais sem aviso
        self.assertEqual({c for c, _kw in avisos}, {"fila"})
        self.assertEqual(len({kw["abre_ts"] for _c, kw in avisos}), 1)
        self.assertAlmostEqual(sum(dormidas), 92.7)

    def test_pacer_stagger_e_limite_10_slots(self):
        sleeps = []
        self.p(gt, "_sleep", sleeps.append)
        self.p(gt, "_node_driver", driver())

        def fake_esperar(cdp, task_dir, tid, timeout, **_kw):
            (task_dir / "resultado.md").write_text("ok pacer", encoding="utf-8")
            return {"status": "ok", "resumo": "ok", "texto": "ok pacer", "fonte": "concluir_tarefa"}

        self.p(gt, "_esperar_conclusao", fake_esperar)

        def reservar(tid):
            gt._pacer("reserve", "--task-id", tid, "--conta", "ultra", "--pid", str(os.getpid()), "--ttl-s", "900",
                      "--max-active", "10")

        reservar("gt_anterior")  # abertura recente: espera de 120 a 240 s, em passos de até 30 s
        self.assertEqual(self.run_(conta="ultra", prompt="fazer x"), 0)
        self.assertTrue(sleeps and 100.0 <= sum(sleeps) <= 240.0 and max(sleeps) <= 30.0, f"sleeps={sleeps}")
        for idx in range(10):
            reservar(f"gt_full_{idx}")
        self.assertEqual(self.run_(conta="ultra", prompt="11a task"), 1)  # SLOTS_CHEIOS

    def test_pacer_incremento_progressivo_acima_de_4_sessoes(self):
        incrementos = []
        for idx in range(1, 11):
            r = gt._pacer("reserve", "--task-id", f"gt_prog_{idx}", "--conta", "ultra",
                          "--pid", str(os.getpid()), "--ttl-s", "900", "--max-active", "10")
            self.assertTrue(r.get("ok"), f"slot {idx} deveria reservar: {r}")
            incrementos.append(float(r.get("incremento_s") or 0.0))
        # Sessões 1..4 = 0s de incremento; sessões 5..10 = +60s, +120s, +180s, +240s, +300s, +360s
        self.assertEqual(incrementos, [0.0, 0.0, 0.0, 0.0, 60.0, 120.0, 180.0, 240.0, 300.0, 360.0])
        r11 = gt._pacer("reserve", "--task-id", "gt_prog_11", "--conta", "ultra",
                        "--pid", str(os.getpid()), "--ttl-s", "900", "--max-active", "10")
        self.assertFalse(r11.get("ok"))
        self.assertEqual(r11.get("motivo"), "slots_cheios")

    def watchdog(self, audit_linhas, sleep_s):
        audit = self.root / "audit.jsonl"
        audit.write_text("".join(json.dumps(x) + "\n" for x in audit_linhas), encoding="utf-8")
        self.p(gt, "WATCHDOG_BOOT_S", 0.02)
        self.p(gt, "MCP_AUDIT_PATH", audit)
        self.p(gt, "_sleep", lambda s, dormir=time.sleep: dormir(min(s, sleep_s)))
        return audit

    def test_watchdog_sem_mcp_abre_cooldown_e_faz_fallback_local(self):
        self.watchdog([], 0.02)
        self.p(gt, "_node_driver", driver(outro={**GERANDO, "gerando": False}))  # Gemini parado, sem @orca
        self.p(gt, "_rota_fallback", lambda brief: {"disponivel": True, "ferramenta": "claude",
                                                    "model": "claude-sonnet-5-5", "effort": "medium", "conta": None})
        chamados = []
        self.p(gt.llm, "rodar", lambda fb, brief, timeout, cwd=None: chamados.append(fb["ferramenta"]) or {
            "ok": True, "texto": "resolvido pelo fallback claude", "ferramenta": "claude", "model": "m"})
        self.assertEqual(self.run_(conta="ultra", prompt="tarefa travada sem mcp", timeout=2.0), 0)
        self.assertEqual(chamados, ["claude"])
        q = gt._quarentena()
        self.assertEqual(q["motivo"], "WATCHDOG_SEM_MCP")
        self.assertLessEqual(q["restante_min"], 15)
        reg = self.ultimo_run()
        self.assertTrue(reg.get("fallback_executado"))
        self.assertEqual(reg.get("fallback_motivo"), "WATCHDOG_SEM_MCP")

    def test_batimento_filtra_por_task_e_fallback_agy_usa_conta_por_env(self):
        audit = self.root / "audit-strict.jsonl"
        agora = int(time.time())
        audit.write_text(json.dumps({"ts": agora, "event": "tool_call", "tool": "ler_arquivo",
                                     "task_id": "gt_outra"}) + "\n", encoding="utf-8")
        self.assertFalse(gt._mcp_teve_batimento(audit, agora - 5, task_id="gt_minha"))
        with audit.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": agora, "event": "file_write",
                                 "path": "/tmp/gemini-bridge/gemini-tasks/gt_minha/resultado.md"}) + "\n")
        self.assertTrue(gt._mcp_teve_batimento(audit, agora - 5, task_id="gt_minha"))

        visto = {}

        def fake_run(cmd, **kw):
            visto.update(cmd=cmd, env=kw.get("env") or {})
            return mock.Mock(returncode=0, stdout="ok agy", stderr="")

        with mock.patch.object(gt.llm.subprocess, "run", side_effect=fake_run), \
                mock.patch.object(gt.llm, "_bin", lambda nome: nome):
            res = gt.llm.rodar({"ferramenta": "antigravity", "model": "gemini-4-hydrogen", "effort": "medium",
                                "conta": {"id": "acc-123"}}, "prompt teste", 60.0)
        self.assertTrue(res["ok"])
        self.assertEqual(visto["cmd"][-2:], ["-p", "prompt teste"])
        self.assertIn("--model", visto["cmd"][:-2])
        self.assertEqual(visto["env"].get("AGY_ACCOUNT_ID"), "acc-123")

    def test_watchdog_nao_aborta_quando_ha_batimento_no_audit(self):
        self.watchdog([{"ts": int(time.time()) + 1, "event": "tool_call", "tool": "ler_arquivo",
                        "task_id": "gt_ok_mcp"}], 0.015)
        task_dir = self.root / "gt_ok_mcp"
        task_dir.mkdir()
        polls = []

        def fake(cdp, *a, **k):
            polls.append(1)
            if len(polls) >= 3:
                gravar_done(task_dir, texto="ok com mcp")
            return GERANDO

        self.p(gt, "_node_driver", fake)
        fim = gt._esperar_conclusao(CDP, task_dir, "tid-ok", 2.0)
        self.assertEqual((fim["status"], fim["texto"]), ("ok", "ok com mcp"))

    def test_batimento_lido_durante_o_envio_nao_dispara_watchdog(self):
        # O Gemini lê o brief.md antes de o driver devolver o controle: o batimento fica antes do início da espera.
        task_dir = self.root / "gt_corrida"
        task_dir.mkdir()
        agora = time.time()
        self.watchdog([{"ts": int(agora) - 10, "event": "tool_call", "tool": "ler_arquivo",
                        "path": str(task_dir / "brief.md")}], 0.01)
        self.p(gt, "_node_driver", lambda cdp, *a, **k: GERANDO)
        self.assertEqual(gt._esperar_conclusao(CDP, task_dir, "tid-c", 0.3)["status"], "WATCHDOG_SEM_MCP")
        com_corte = gt._esperar_conclusao(CDP, task_dir, "tid-c", 0.3, batimento_desde=agora - 11)
        self.assertEqual(com_corte["status"], "TIMEOUT")

    def test_cmd_run_conta_batimento_desde_antes_do_envio(self):
        marcas = {}
        self.p(gt, "_node_driver", driver(lambda p: marcas.setdefault("envio", time.time()) and ENVIADO))

        def fake_esperar(cdp, task_dir, tid, timeout, batimento_desde=None, **_kw):
            marcas["desde"] = batimento_desde
            (task_dir / "resultado.md").write_text("ok", encoding="utf-8")
            return {"status": "ok", "resumo": "ok", "texto": "ok", "fonte": "concluir_tarefa"}

        self.p(gt, "_esperar_conclusao", fake_esperar)
        self.assertEqual(self.run_(conta="ultra", prompt="x"), 0)
        self.assertLessEqual(marcas["desde"], marcas["envio"])

    def gemini_tardio(self, quando):
        """Watchdog dispara, mas o Gemini grava done.json `antes` ou `durante` o fallback."""
        visto, chamadas = {}, []

        def fake_esperar(cdp, task_dir, tid, timeout, **_kw):
            visto["task_dir"] = task_dir
            if quando == "antes":
                gravar_done(task_dir, texto="resposta real do Gemini")
            return {"status": "WATCHDOG_SEM_MCP", "texto": "", "fonte": "watchdog_mcp", "erro": "WATCHDOG_SEM_MCP"}

        def fake_fb(fb, brief, timeout, cwd=None):
            chamadas.append(fb["ferramenta"])
            if quando == "durante":
                gravar_done(visto["task_dir"], texto="resposta real do Gemini")
            return {"ok": True, "texto": "texto do fallback", "ferramenta": "opencode2", "model": "m"}

        self.p(gt, "_node_driver", driver())
        self.p(gt, "_esperar_conclusao", fake_esperar)
        self.p(gt, "_rota_fallback", lambda brief: {"disponivel": True, "ferramenta": "opencode2", "model": "m"})
        self.p(gt.llm, "rodar", fake_fb)
        with mock.patch("sys.stdout") as out:
            rc = self.run_(conta="ultra", prompt="x")
        res = json.loads(out.write.call_args_list[0].args[0])
        self.assertEqual(rc, 0)
        self.assertEqual((res["texto"], res["fonte"]), ("resposta real do Gemini", "concluir_tarefa_tardio"))
        return res, chamadas

    def test_gemini_concluiu_antes_do_fallback_vence_sem_rodar_fallback(self):
        res, chamadas = self.gemini_tardio("antes")
        self.assertEqual(chamadas, [])
        self.assertNotIn("erro", res)

    def test_gemini_concluiu_durante_o_fallback_nao_e_sobrescrito(self):
        res, chamadas = self.gemini_tardio("durante")
        self.assertEqual(chamadas, ["opencode2"])
        resultado = Path(res["resultado_path"]).parent / "resultado.md"
        self.assertEqual(resultado.read_text(encoding="utf-8"), "resposta real do Gemini")

    # ----- conversa contínua e anexos nativos -----
    URL = "https://gemini.google.com/app/1111111111111111"

    def rodar_run(self, *seq, **kw):
        envios = self.respostas(*seq)
        etapas, pacer, pacer_real = [], [], gt._pacer
        self.p(gt, "_sleep", lambda s: None)
        self.p(gt, "_pacer", lambda acao, *a: pacer.append(acao) or pacer_real(acao, *a))
        self.p(gt, "_etapa", lambda codigo, texto, **e: etapas.append(codigo))
        self.sem_fallback()
        self.p(gt, "_esperar_conclusao", lambda *a, **e: {"status": "ok", "texto": "feito", "fonte": "concluir_tarefa",
                                                          "conversa_url": e.get("_url")})
        with mock.patch("sys.stdout") as out:
            rc = self.run_(conta="ultra", modelo="hydrogen", **kw)
        return rc, json.loads(out.write.call_args_list[0].args[0]), envios, etapas, pacer

    def contexto(self, texto):
        ctx = self.root / "ctx.md"
        ctx.write_text(texto, encoding="utf-8")
        return {"conversa": self.URL, "contexto_file": str(ctx), "diretorio": "/home/usuario/Principal"}

    def test_continuacao_reabre_a_conversa_sem_fila_e_sem_reenviar_contexto(self):
        ctx = self.contexto("# Histórico\n## Usuário\nantes")
        rc, res, envios, _e, pacer = self.rodar_run(
            {**ENVIADO, "targetId": "t1", "conversa_url": self.URL, "respostas_antes": 4}, prompt="segunda mensagem", **ctx)
        self.assertEqual((rc, len(envios)), (0, 1))
        self.assertEqual((envios[0]["url"], envios[0]["continuar"]), (self.URL, True))
        self.assertTrue(envios[0]["prompt"].startswith("segunda mensagem\n\n---\n"))
        self.assertNotIn("contexto.md", envios[0]["prompt"])
        self.assertEqual(envios[0]["esforco"], "")  # modo Tarefas não tem esforço
        self.assertNotIn("reserve", pacer)  # retomar não espera nem empurra o espaçamento das conversas novas
        self.assertEqual(res["conversa_url"], self.URL)
        task_dir = Path(res["resultado_path"]).parent
        self.assertEqual((task_dir / "contexto.md").read_text(encoding="utf-8"), "# Histórico\n## Usuário\nantes")
        self.assertTrue(self.ultimo_run()["continuou"])

    def test_conversa_perdida_abre_nova_com_o_historico(self):
        nova = "https://gemini.google.com/app/aaaabbbbccccdddd"
        rc, res, envios, etapas, pacer = self.rodar_run(
            {"ok": False, "status": "CONVERSA_PERDIDA", "targetId": "t1", "erro": "abriu /app sem as respostas anteriores"},
            {**ENVIADO, "targetId": "t2", "conversa_url": nova}, prompt="oi de novo", **self.contexto("histórico"))
        self.assertEqual(rc, 0)
        self.assertEqual([r["continuar"] for r in envios], [True, False])
        self.assertEqual(envios[1]["url"], "https://gemini.google.com/app")
        self.assertIn("contexto.md", envios[1]["prompt"])
        self.assertIn("Diretório de trabalho no Orca: /home/usuario/Principal.", envios[1]["prompt"])
        self.assertIn("perdida", etapas)
        self.assertIn("reserve", pacer)  # conversa nova volta a respeitar o pacer
        self.assertEqual(res["conversa_url"], nova)

    def arquivo(self, nome, conteudo):
        arq = self.root / nome
        arq.write_bytes(conteudo)
        return str(arq)

    def test_anexos_vao_ao_driver_separados_em_midia_e_documento(self):
        img, pdf = self.arquivo("foto.png", b"\x89PNG"), self.arquivo("doc.pdf", b"%PDF-1.4")
        rc, _res, envios, _e, _p = self.rodar_run({**ENVIADO, "targetId": "t1", "conversa_url": self.URL,
                                                   "anexos_enviados": 2}, prompt="veja", anexo=[img, pdf])
        self.assertEqual(rc, 0)
        self.assertEqual(envios[0]["anexos"], [{"path": img, "midia": True}, {"path": pdf, "midia": False}])

    def test_anexo_que_nao_sobe_ou_envio_recusado_falham_sem_fallback_de_texto(self):
        for nome, conteudo, status, erro in (("foto.png", b"\x89PNG", "ANEXO_FALHOU", "anexos nao subiram"),
                                             ("clip.mp4", b"\x00\x00\x00\x18ftyp", "NAO_ENVIOU", "o Gemini não aceitou o envio")):
            chamadas = []
            self.p(gt.llm, "rodar", lambda *a, c=chamadas, **k: c.append(1) or {"ok": True, "texto": "x"})
            rc, res, _envios, _e, _p = self.rodar_run({"ok": False, "status": status, "targetId": "t1", "erro": erro},
                                                      prompt="veja", anexo=[self.arquivo(nome, conteudo)])
            self.assertEqual((rc, res["status"], chamadas), (1, status, []))
            self.assertIsNone(gt._quarentena())

    def test_envio_recusado_sem_anexo_cai_no_fallback(self):
        rotas = []
        self.p(gt, "_quota", lambda *a, **k: {})
        self.p(gt, "_rota_fallback", lambda brief: rotas.append(brief) or {"disponivel": False})
        gt._fallback(self.args(anexo=None), {"status": "NAO_ENVIOU", "resumo": "o Gemini não aceitou o envio"},
                     self.root, "pedido só de texto", time.time())
        self.assertEqual(len(rotas), 1)

    def test_driver_confirma_envio_aceita_aviso_de_video_retoma_conversa_e_sobe_anexo(self):
        for trecho in ('out.status = "NAO_ENVIOU"', "document.querySelectorAll('user-query').length >",
                       "cria[cç][aã]o de v[ií]deos", '"aviso de vídeo do Gemini: "', 'out.status = "CONVERSA_PERDIDA"',
                       '"DOM.setFileInputFiles"', "uploader-file-preview", ".gem-attachment-loading-container",
                       "out.conversa_url = m[0]", "out.respostas_antes"):
            self.assertIn(trecho, gt.DRIVER_NODE)

    def test_anexo_inexistente_e_conversa_invalida_param_antes_de_abrir_aba(self):
        self.p(gt, "_node_driver", lambda *a, **k: self.fail("não deveria abrir aba"))
        with mock.patch("sys.stderr"):
            self.assertEqual(self.run_(anexo=[str(self.root / "nao-existe.png")]), 2)
            self.assertEqual(self.run_(conversa="https://exemplo.com/app/123"), 2)

    def test_espera_ignora_a_resposta_do_turno_anterior_e_acha_a_url(self):
        task_dir = self.root / "gt_cont"
        task_dir.mkdir()
        anterior = {"ok": True, "gerando": False, "ultima": "resposta do turno anterior", "respostas": 4, "url": self.URL}
        polls = iter([anterior, {**anterior, "gerando": True}]
                     + [{**anterior, "ultima": "resposta nova", "respostas": 6}] * 50)
        self.p(gt, "_node_driver", lambda *a, **k: next(polls))
        for nome, valor in (("_sleep", lambda s: None), ("MIN_GERACAO_S", 0), ("ESTAVEL_S", 0), ("WATCHDOG_BOOT_S", 0),
                            ("_etapa", lambda *a, **k: None)):
            self.p(gt, nome, valor)
        fim = gt._esperar_conclusao("cdp", task_dir, "tid", 5.0, respostas_antes=4, batimento_dom=True)
        self.assertEqual((fim["status"], fim["texto"], fim["fonte"], fim["conversa_url"]),
                         ("ok", "resposta nova", "dom", self.URL))

    def test_mensagem_direta_gerando_conta_como_sinal_de_vida(self):
        task_dir = self.root / "gt_vivo"
        task_dir.mkdir()
        self.watchdog([], 0.01)
        self.p(gt, "_sleep", lambda s: time.sleep(0.01))
        self.p(gt, "_node_driver", lambda *a, **k: {"ok": True, "gerando": True, "ultima": "", "respostas": 2})
        etapas = []
        self.p(gt, "_etapa", lambda codigo, texto, **k: etapas.append(codigo))
        fim = gt._esperar_conclusao("cdp", task_dir, "tid", 0.2, respostas_antes=2, batimento_dom=True)
        estrito = gt._esperar_conclusao("cdp", task_dir, "tid", 0.2, respostas_antes=2)
        self.assertEqual(fim["status"], "TIMEOUT")
        self.assertIn("lido", etapas)
        self.assertEqual(estrito["status"], "WATCHDOG_SEM_MCP")

    def test_logs_sem_arquivo(self):
        self.p(gt, "RUNS_PATH", self.root / "nada.jsonl")
        self.assertEqual(gt.cmd_logs(5), 0)


def deltas_sse(corpo):
    return [json.loads(l[6:])["choices"][0]["delta"] for l in corpo.splitlines() if l.startswith("data: {")]


TOOL_QUESTION = {"type": "function", "function": {"name": "question", "parameters": {}}}
PERGUNTA = {"header": "Cores", "question": "Quais cores devo usar?", "multiple": True,
            "options": [{"label": "Azul claro", "description": "Para o fundo"},
                        {"label": "Verde", "description": "Para os botões"}]}
ARGS_QUESTION = json.dumps({"questions": [PERGUNTA]}, ensure_ascii=False)
BLOCO_QUESTION = f"```orca-question\n{ARGS_QUESTION}\n```"


class Perguntas(unittest.TestCase):
    def test_so_detecta_function_name_question(self):
        self.assertTrue(bridge._oferece_question({"tools": [None, TOOL_QUESTION]}))
        for tools in (None, True, [], [{"name": "question"}], [{"function": "question"}],
                      [{"function": {"name": "todowrite"}}]):
            self.assertFalse(bridge._oferece_question({"tools": tools}))

    def test_normaliza_sem_cortar_a_pergunta_e_recusa_lote_invalido(self):
        longa = "Qual alternativa " + "detalhe " * 90 + "você prefere?"
        item = {**PERGUNTA, "header": " " + "a" * 40, "question": longa, "extra": 1,
                "options": [{"label": "  Uma   opção  ", "description": " Opção A "}]}
        del item["multiple"]
        self.assertEqual(bridge._perguntas({"questions": [item, PERGUNTA]}), [
            {"header": "a" * 30, "question": longa, "multiple": False,
             "options": [{"label": "Uma opção", "description": "Opção A"}]}, PERGUNTA])
        for campo in ({"header": " "}, {"question": 1}, {"multiple": "false"}, {"options": None},
                      {"options": []}, {"options": [{"label": "um dois três quatro cinco seis", "description": "A"}]},
                      {"options": [{"label": "", "description": "A"}]}, {"options": [{"label": "A"}]}):
            with self.subTest(campo=campo):
                self.assertEqual(bridge._perguntas({"questions": [PERGUNTA, {**PERGUNTA, **campo}]}), [])

    def test_arquivo_do_turno_ausente_antigo_invalido_ou_de_outra_tarefa(self):
        with tempfile.TemporaryDirectory() as td:
            pasta = Path(td)
            res = {"task_dir": td, "task_id": pasta.name, "texto": "Prosa"}
            inicio = time.time()
            (pasta / "brief.md").touch()
            arq = pasta / "question.json"
            self.assertEqual(bridge._separar_perguntas(res, inicio), ("Prosa", []))
            arq.write_text(ARGS_QUESTION, encoding="utf-8")
            os.utime(arq, (inicio - 100, inicio - 100))
            self.assertEqual(bridge._separar_perguntas(res, inicio), ("Prosa", []))
            for ruim in (b"\xff", b"{", b'{"questions":[null]}'):
                arq.write_bytes(ruim)
                self.assertEqual(bridge._separar_perguntas(res, inicio), ("Prosa", []))
            arq.write_text(ARGS_QUESTION, encoding="utf-8")
            self.assertEqual(bridge._separar_perguntas(res, inicio), ("Prosa", [PERGUNTA]))
            self.assertEqual(bridge._separar_perguntas(res, inicio + 60), ("Prosa", []))
            fallback = {**res, "fonte": "fallback_local:opencode2"}
            self.assertEqual(bridge._separar_perguntas(fallback, inicio), ("Prosa", []))
            res["task_id"] = "gt_outro"
            self.assertEqual(bridge._separar_perguntas(res, inicio), ("Prosa", []))

    def test_fence_tem_prioridade_e_bloco_truncado_nao_dispara(self):
        with tempfile.TemporaryDirectory() as td:
            inicio = time.time()
            arq = Path(td) / "question.json"
            arq.write_text(ARGS_QUESTION.replace("Cores", "Outra"), encoding="utf-8")
            res = {"task_dir": td, "texto": BLOCO_QUESTION}
            self.assertEqual(bridge._separar_perguntas(res, inicio), ("", [PERGUNTA]))
            res["texto"] = "Prosa\n```orca-question\ninválido\n```"
            self.assertEqual(bridge._separar_perguntas(res, inicio), ("Prosa", [{**PERGUNTA, "header": "Outra"}]))
            prosa, perguntas = bridge._separar_perguntas({"texto": BLOCO_QUESTION[:-3]}, inicio)
            self.assertEqual(perguntas, [])
            self.assertIn("inválido", prosa)


class BridgeHTTP(Patches):
    TOOLS_OPENCODE = [{"type": "function", "function": {"name": "todowrite", "parameters": {}}},
                      {"type": "function", "function": {"name": "read", "parameters": {}}}]

    def setUp(self):
        self.resultado = {"status": "ok", "texto": "resposta do gemini", "resumo": "ok"}
        self.chamadas = []

        def runner(conta=None, brief_texto="", timeout=0, modelo="", progresso=None, **kw):
            self.ultima_conta, self.ultimo_brief, self.ultimo_modelo = conta, brief_texto, modelo
            self.chamadas.append(kw)
            return self.resultado

        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.p(bridge, "CONVERSAS_PATH", Path(td.name) / "conversas.json")
        self.p(bridge, "ANEXOS_DIR", Path(td.name) / "anexos")

        self.server = bridge.make_server("127.0.0.1", 0, runner)
        self.porta = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def _get(self, path):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.porta}{path}", timeout=10) as r:
            return r.status, json.loads(r.read().decode("utf-8"))

    def post(self, texto="oi", model="task-neon", stream=False, mensagens=None, sessao=None, **extra):
        payload = {"model": model, "stream": stream, **extra,
                   "messages": mensagens or [{"role": "user", "content": texto}]}
        if model is None:
            del payload["model"]
        req = urllib.request.Request(f"http://127.0.0.1:{self.porta}/v1/chat/completions",
                                     data=json.dumps(payload).encode("utf-8"),
                                     headers={"Content-Type": "application/json",
                                              **({"x-opencode-session": sessao} if sessao else {})}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.status, r.read().decode("utf-8"), r.headers.get_content_type()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8"), e.headers.get_content_type()

    def keepalive_curto(self, runner, agrupar=None):
        self.p(bridge, "KEEPALIVE_PRIMEIRO_S", 0.03)
        self.p(bridge, "KEEPALIVE_INTERVALO_S", 0.05 if agrupar else 0.03)
        if agrupar:
            self.p(bridge, "PLANO_AGRUPAR_S", agrupar)
        self.p(self.server, "runner", runner)

    def test_health_e_models(self):
        st, corpo = self._get("/health")
        self.assertEqual((st, corpo["ok"], corpo["service"]), (200, True, "gemini-web-bridge"))
        st, corpo = self._get("/v1/models")
        self.assertEqual([m["id"] for m in corpo["data"]], ["task-hydrogen", "task-neon", "task-carbon"])
        self.assertEqual(bridge.MODELOS, {"task-hydrogen": "hydrogen", "task-neon": "neon", "task-carbon": "carbon"})

    def test_troca_entre_os_3_modelos_e_padrao_neon(self):
        for mod_req, modelo_ui in (("gemini-web/task-hydrogen", "hydrogen"), ("task-neon", "neon"),
                                   ("gemini-web/task-carbon", "carbon"), ("task-hydrogen", "hydrogen")):
            st, corpo, _ = self.post(f"teste {mod_req}", model=mod_req)
            self.assertEqual(st, 200, mod_req)
            self.assertEqual(json.loads(corpo)["model"], mod_req.removeprefix("gemini-web/"))
            self.assertEqual((self.ultima_conta, self.ultimo_modelo), ("auto", modelo_ui))
        self.assertEqual(self.post(model=None)[0], 200)
        self.assertEqual(self.ultimo_modelo, "neon")

    def test_chat_stream_false(self):
        st, corpo, _ = self.post("Olá, tudo bem?")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(corpo)["choices"][0]["message"]["content"], "resposta do gemini")
        self.assertEqual((self.ultima_conta, self.ultimo_modelo), ("auto", "neon"))
        self.assertIn("Olá, tudo bem?", self.ultimo_brief)

    def test_question_json_arquivo_do_turno_e_resposta_na_mesma_sessao(self):
        pasta = bridge.CONVERSAS_PATH.parent
        (pasta / "brief.md").touch()
        (pasta / "question.json").write_text(ARGS_QUESTION, encoding="utf-8")
        resultado = pasta / "resultado.md"
        resultado.write_text("Escolha a paleta.", encoding="utf-8")
        self.resultado = {"status": "ok", "resultado_path": str(resultado), "conversa_url": self.URL}
        st, corpo, _ = self.post("Desenhe", tools=[TOOL_QUESTION], sessao="sessao_cores")
        self.assertEqual(st, 200)
        escolha = json.loads(corpo)["choices"][0]
        self.assertEqual(escolha["finish_reason"], "tool_calls")
        msg = escolha["message"]
        self.assertEqual(msg["content"], "Escolha a paleta.")
        chamada, = msg["tool_calls"]
        self.assertRegex(chamada["id"], "^call_gtq_[0-9a-f]{12}$")
        self.assertNotIn("index", chamada)
        self.assertEqual((chamada["type"], chamada["function"]["name"]), ("function", "question"))
        self.assertEqual(json.loads(chamada["function"]["arguments"]), {"questions": [PERGUNTA]})
        self.resultado = {"status": "ok", "texto": "Pronto"}
        msgs = [{"role": "user", "content": "Desenhe"}, msg,
                {"role": "tool", "tool_call_id": chamada["id"], "content": "Azul claro"}]
        self.assertEqual(self.post(mensagens=msgs, sessao="sessao_cores", tools=[TOOL_QUESTION])[0], 200)
        self.assertEqual((self.ultimo_brief, self.chamadas[-1]["conversa"]), ("Azul claro", self.URL))
        self.assertIn(PERGUNTA["question"], self.chamadas[-1]["contexto"])

    def test_question_sse_prosa_antes_da_chamada_sem_duplicar_bloco_ou_arquivo(self):
        pasta = bridge.CONVERSAS_PATH.parent
        (pasta / "question.json").write_text(ARGS_QUESTION, encoding="utf-8")
        texto = f"Antes.\n{BLOCO_QUESTION}\nDepois.\n{BLOCO_QUESTION}"

        def runner(progresso, **kw):
            progresso(texto)
            return {"status": "ok", "texto": texto, "task_dir": str(pasta)}

        self.keepalive_curto(runner)
        st, corpo, _ = self.post(stream=True, tools=[TOOL_QUESTION])
        self.assertEqual(st, 200)
        self.assertNotIn("orca-question", corpo)
        self.assertEqual(corpo.count("data: [DONE]"), 1)
        partes = [json.loads(l[6:])["choices"][0] for l in corpo.splitlines() if l.startswith("data: {")]
        self.assertEqual(partes[-1]["finish_reason"], "tool_calls")
        self.assertEqual([p["delta"].get("content") for p in partes], ["", "Antes.\n\nDepois.", None, None])
        chamada, = partes[-2]["delta"]["tool_calls"]
        self.assertEqual((chamada["index"], chamada["type"], chamada["function"]["name"]), (0, "function", "question"))
        self.assertEqual(json.loads(chamada["function"]["arguments"]), {"questions": [PERGUNTA]})
        self.assertEqual(corpo.count(PERGUNTA["question"]), 1)

    def test_question_depois_do_todowrite_sem_rodar_outro_job(self):
        self.resultado["texto"] = BLOCO_QUESTION
        msgs = [{"role": "user", "content": "Escolher"}]
        self.p(bridge, "PLANO_AGRUPAR_S", 0.01)
        for _ in range(6):
            st, corpo, _ = self.post(stream=True, mensagens=msgs,
                                     tools=[*self.TOOLS_OPENCODE, TOOL_QUESTION])
            self.assertEqual(st, 200)
            self.assertNotIn("orca-question", corpo)
            deltas = deltas_sse(corpo)
            self.assertFalse(any(d.get("content") for d in deltas))
            chamada, = [c for d in deltas for c in d.get("tool_calls", [])]
            if chamada["function"]["name"] == "question":
                self.assertGreater(len(msgs), 1)
                self.assertEqual(chamada["id"], "call_gtq_" + msgs[-1]["tool_call_id"].split("_")[2])
                self.assertEqual(len(self.chamadas), 1)
                return
            self.assertEqual(chamada["function"]["name"], "todowrite")
            msgs += [{"role": "assistant", "tool_calls": [chamada], "content": None},
                     {"role": "tool", "tool_call_id": chamada["id"], "content": "Todos updated"}]
        self.fail("pergunta não entregue depois do todowrite")

    def test_sem_question_markdown_e_bloco_invalido_sem_vazamento(self):
        self.resultado["texto"] = "Início\n" + BLOCO_QUESTION
        for stream in (False, True):
            st, corpo, _ = self.post(stream=stream)
            self.assertEqual(st, 200)
            for trecho in ("Início", PERGUNTA["question"], "Azul claro", "Para os botões", "mais de uma"):
                self.assertEqual(corpo.count(trecho), 1)
            for trecho in ("orca-question", "tool_calls", '"questions"'):
                self.assertNotIn(trecho, corpo)
        for bloco in ('```orca-question\n{quebrado}\n```', '```orca-question\n{"questions": []}'):
            self.resultado["texto"] = "Texto útil\n" + bloco
            st, corpo, _ = self.post(stream=True, tools=[TOOL_QUESTION])
            self.assertEqual(st, 200)
            self.assertEqual("".join(d.get("content", "") for d in deltas_sse(corpo)), "Texto útil")
            self.assertNotIn("tool_calls", corpo)

    def test_chat_stream_true_sse_e_keepalive(self):
        st, corpo, ctype = self.post("Explique X", stream=True)
        self.assertEqual((st, ctype, self.ultima_conta), (200, "text/event-stream", "auto"))
        self.assertIn("data: [DONE]", corpo)
        self.assertIn("resposta do gemini", corpo)

        def lento(**kw):
            time.sleep(0.12)
            return {"status": "ok", "texto": "resposta longa com keepalive", "resumo": "ok"}

        self.keepalive_curto(lento)
        st, corpo, ctype = self.post("Tarefa longa", model="gemini-web/task-neon", stream=True)
        self.assertEqual((st, ctype), (200, "text/event-stream"))
        for trecho in (": keepalive", "resposta longa com keepalive", "data: [DONE]"):
            self.assertIn(trecho, corpo)

    def test_stream_longo_envia_etapas_como_reasoning(self):
        def com_etapas(progresso=None, **kw):
            progresso("Na fila: abrindo em 90s.")
            time.sleep(0.1)
            progresso("Gemini leu o brief pelo @orca e está trabalhando.")
            return {"status": "ok", "texto": "resposta final", "resumo": "ok"}

        self.keepalive_curto(com_etapas)
        st, corpo, _ = self.post("Tarefa longa", stream=True)
        self.assertEqual(st, 200)
        deltas = deltas_sse(corpo)
        raciocinio = "".join(d.get("reasoning_content", "") for d in deltas)
        self.assertIn("Na fila: abrindo em 90s.", raciocinio)
        self.assertIn("Gemini leu o brief", raciocinio)
        self.assertEqual("".join(d.get("content", "") for d in deltas), "resposta final")
        self.assertLess(corpo.index("Na fila"), corpo.index("resposta final"))

    def test_resposta_de_fallback_local_avisa_que_nao_veio_do_gemini(self):
        self.resultado = {"status": "ok", "texto": "texto do fallback", "fonte": "fallback_local:opencode2",
                          "resumo": "fallback local (opencode2/meta-muse/muse-ember-1.1) após WATCHDOG_SEM_MCP"}
        st, corpo, _ = self.post()
        conteudo = json.loads(corpo)["choices"][0]["message"]["content"]
        self.assertTrue(conteudo.startswith("> ⚠️ Não veio do Gemini: fallback local (opencode2/"), conteudo)
        self.assertTrue(conteudo.endswith("texto do fallback"))

    def test_runner_real_repassa_etapas_do_stderr(self):
        with tempfile.TemporaryDirectory() as td:
            falso = Path(td) / "gemini-task"
            falso.write_text(
                "#!/usr/bin/env python3\nimport json, os, sys\n"
                "assert os.environ.get('GEMINI_TASK_ETAPAS') == '1'\n"
                "sys.stderr.write('[gemini-task] ruido\\n')\n"
                "sys.stderr.write('@@etapa Na fila: abrindo em 10s.\\n')\n"
                "sys.stderr.write('@@etapa Pedido entregue ao Gemini Neon.\\n')\n"
                "print(json.dumps({'status': 'ok', 'texto': 'feito'}))\n", encoding="utf-8")
            falso.chmod(0o755)
            etapas = []
            with mock.patch.object(bridge, "GEMINI_TASK_BIN", falso):
                res = bridge.runner_real("auto", "brief", timeout=30, modelo="neon", progresso=etapas.append)
        self.assertEqual(res, {"status": "ok", "texto": "feito"})
        self.assertEqual([e["texto"] for e in etapas], ["Na fila: abrindo em 10s.", "Pedido entregue ao Gemini Neon."])
        self.assertEqual({e["codigo"] for e in etapas}, {"nota"})

    def conversar_com_lista(self, runner, max_voltas=30):
        """Faz o papel do OpenCode: executa cada `todowrite` e chama o bridge de novo."""
        self.keepalive_curto(runner, agrupar=0.01)
        msgs = [{"role": "user", "content": "Monte a proposta"}]
        listas, ids, raciocinio = [], [], ""
        for _ in range(max_voltas):
            st, corpo, ctype = self.post(model="gemini-web/task-neon", stream=True, mensagens=msgs,
                                         tools=self.TOOLS_OPENCODE)
            self.assertEqual((st, ctype), (200, "text/event-stream"))
            self.assertIn("data: [DONE]", corpo)
            deltas = deltas_sse(corpo)
            raciocinio += "".join(d.get("reasoning_content", "") for d in deltas)
            chamadas = [c for d in deltas for c in d.get("tool_calls", [])]
            if not chamadas:
                return listas, ids, "".join(d.get("content", "") for d in deltas), raciocinio, msgs
            c = chamadas[0]
            self.assertEqual(c["function"]["name"], "todowrite")
            listas.append(json.loads(c["function"]["arguments"])["todos"])
            ids.append(c["id"])
            msgs = msgs + [{"role": "assistant", "content": None, "tool_calls": [c]},
                           {"role": "tool", "tool_call_id": c["id"], "content": "Todos updated: x"}]
        self.fail("o bridge não entregou o texto final")

    def test_lista_de_etapas_avanca_ate_a_resposta(self):
        abre = time.time() + 114

        def runner(progresso=None, **kw):
            for ev in ({"codigo": "fila", "texto": "Na fila: abrindo em 114s.", "espera_s": 114, "abre_ts": abre},
                       {"codigo": "fila", "texto": "Na fila: abrindo em 84s.", "espera_s": 84, "abre_ts": abre},
                       {"codigo": "envio", "texto": "Enviando ao Gemini Neon."},
                       {"codigo": "entregue", "texto": "Pedido entregue."},
                       {"codigo": "lido", "texto": "Gemini leu o brief."},
                       {"codigo": "resultado", "texto": "Gemini gravou o resultado."}):
                progresso(ev)
                time.sleep(0.12)
            return {"status": "ok", "texto": "proposta pronta", "resumo": "ok"}

        listas, ids, conteudo, raciocinio, msgs = self.conversar_com_lista(runner)
        self.assertEqual(conteudo, "proposta pronta")
        self.assertGreaterEqual(len(listas), 3)
        abre_txt = time.strftime("%H:%M:%S", time.localtime(abre))
        filas = [lst[0]["content"] for lst in listas if lst[0]["status"] == "in_progress"]
        self.assertIn(f"Entrar na fila do Gemini (abre às {abre_txt} · faltam ~1 min 50 s)", filas)
        self.assertIn(f"Entrar na fila do Gemini (abre às {abre_txt} · faltam ~84 s)", filas)
        self.assertEqual([i["content"] for i in listas[-1]], [
            "Entrar na fila do Gemini (esperou ~1 min 50 s)", "Enviar a mensagem numa conversa nova do Gemini Neon",
            "Gemini começar a trabalhar", "Gemini executar a tarefa", "Gemini gravar o resultado",
            "Entregar a resposta"])
        self.assertEqual({i["status"] for i in listas[-1]}, {"completed"})
        self.assertEqual(listas[0][0]["status"], "in_progress")
        # cada lista difere da anterior (o OpenCode trata repetição idêntica como loop) e nenhum passo regride
        self.assertTrue(all(a != b for a, b in zip(listas, listas[1:])))
        ordem = ["pending", "in_progress", "completed"]
        for antes, depois in zip(listas, listas[1:]):
            for a, b in zip(antes, depois):
                self.assertLessEqual(ordem.index(a["status"]), ordem.index(b["status"]))
        self.assertEqual(len({i.split("_")[2] for i in ids}), 1)  # sempre o mesmo job
        self.assertIn("Gemini leu o brief.", raciocinio)
        # próximo turno: vai só a mensagem nova; o histórico (sem as chamadas `todowrite`) fica no contexto
        turno = bridge.preparar_turno(msgs + [{"role": "assistant", "content": conteudo},
                                              {"role": "user", "content": "ajuste o preço"}])
        self.assertEqual(turno.texto, "ajuste o preço")
        self.assertNotIn("Todos updated", turno.contexto)
        self.assertIn("proposta pronta", turno.contexto)

    def test_lista_mostra_fallback_e_aviso(self):
        def runner(progresso=None, **kw):
            for ev in ({"codigo": "envio", "texto": "Enviando."}, {"codigo": "entregue", "texto": "Entregue."},
                       {"codigo": "watchdog", "texto": "Watchdog.", "segundos": 120},
                       {"codigo": "fallback", "texto": "Fallback.", "ferramenta": "opencode2", "modelo": "muse"}):
                progresso(ev)
            return {"status": "ok", "texto": "texto do fallback", "fonte": "fallback_local:opencode2",
                    "resumo": "fallback local (opencode2/muse) após WATCHDOG_SEM_MCP"}

        listas, _ids, conteudo, _r, _m = self.conversar_com_lista(runner)
        final = {i["content"]: i["status"] for i in listas[-1]}
        self.assertEqual(final["Gemini começar a trabalhar (sem sinal em 120 s)"], "cancelled")
        self.assertEqual(final["Gemini executar a tarefa"], "cancelled")
        self.assertEqual(final["Responder pelo fallback local (opencode2/muse), sem Gemini"], "completed")
        self.assertEqual(final["Entregar a resposta"], "completed")
        self.assertTrue(conteudo.startswith("> ⚠️ Não veio do Gemini"), conteudo)

    def test_lista_mostra_falha_e_erro_no_texto(self):
        self.resultado = {"status": "NEEDS_LOGIN"}
        listas, _ids, conteudo, _r, _m = self.conversar_com_lista(self.server.runner)
        self.assertEqual(listas[-1][0], {"content": "Entrar na fila do Gemini (falhou: NEEDS_LOGIN)",
                                         "status": "cancelled"})
        self.assertEqual(listas[-1][-1]["status"], "completed")
        self.assertIn("bin/gemini-task login", conteudo)

    def test_continuacao_de_job_desconhecido_e_sem_todowrite(self):
        st, corpo, _ = self.post(stream=True, tools=self.TOOLS_OPENCODE, mensagens=[
            {"role": "user", "content": "x"},
            {"role": "tool", "tool_call_id": "call_gtb_0123456789ab_3", "content": "Todos updated"}])
        self.assertEqual(st, 200)
        self.assertIn("se perdeu", corpo)
        st, corpo, _ = self.post(stream=True, tools=[{"type": "function", "function": {"name": "read"}}])
        self.assertEqual(st, 200)
        self.assertNotIn("tool_calls", corpo)
        self.assertIn("resposta do gemini", corpo)

    def estados(self, *eventos):
        plano = bridge._PlanoEtapas("Neon")
        for ev in eventos:
            plano.aplicar(ev)
        plano.concluir(True)
        return [(i["content"], i["status"]) for i in plano.todos()]

    def test_plano_gemini_tardio_descarta_fallback(self):
        estados = dict(self.estados({"codigo": "envio"}, {"codigo": "entregue"}, {"codigo": "watchdog", "segundos": 120},
                                    {"codigo": "fallback", "ferramenta": "codex", "modelo": "gpt"}, {"codigo": "tardio"}))
        self.assertEqual(estados["Gemini começar a trabalhar"], "completed")
        self.assertEqual(estados["Fallback local descartado: o Gemini concluiu"], "cancelled")
        self.assertEqual(estados["Entregar a resposta"], "completed")

    def test_plano_fallback_sem_envio_nao_marca_etapas_do_gemini_como_feitas(self):
        estados = self.estados({"codigo": "envio"}, {"codigo": "reenvio", "motivo": "modo Tarefas não abriu"},
                               {"codigo": "fallback", "ferramenta": "codex", "modelo": "gpt", "motivo": "SEM_MODO_TASK"})
        self.assertEqual(estados[0], ("Entrar na fila do Gemini", "completed"))
        self.assertEqual(estados[1], ("Enviar a mensagem numa conversa nova do Gemini Neon (nova aba: modo Tarefas "
                                      "não abriu) (falhou: SEM_MODO_TASK)", "cancelled"))
        for passo in ("Gemini começar a trabalhar", "Gemini executar a tarefa", "Gemini gravar o resultado"):
            self.assertIn((passo, "cancelled"), estados)
        self.assertIn(("Responder pelo fallback local (codex/gpt), sem Gemini", "completed"), estados)
        self.assertEqual(estados[-1], ("Entregar a resposta", "completed"))

    def test_modelos_removidos_e_invalidos_dao_400(self):
        for removido in ("task-pro", "gemini-web/task-pro", "task-auto", "task-ultra", "chat-neon-alto"):
            st, corpo, _ = self.post(f"teste {removido}", model=removido)
            self.assertEqual(st, 400, removido)
            msg = json.loads(corpo)["error"]["message"]
            for novo in ("task-hydrogen", "task-neon", "task-carbon"):
                self.assertIn(novo, msg)
            self.assertFalse(msg.endswith("task-pro"), msg)
        self.assertEqual(self.post(model="gpt-qualquer")[0], 400)

    def test_falhas_viram_503_humano(self):
        for status, stream, trecho in (("NEEDS_LOGIN", False, "bin/gemini-task login"),
                                       ("CAPTCHA_BLOCKED", True, "CAPTCHA"),
                                       ("CDP_INDISPONIVEL", False, "bin/gemini-task login")):
            self.resultado = {"status": status}
            st, corpo, _ = self.post(stream=stream)
            self.assertEqual(st, 503)
            self.assertIn(trecho, json.loads(corpo)["error"]["message"])


    # ----- uma sessão do OpenCode = uma conversa do Gemini -----
    URL = "https://gemini.google.com/app/1111111111111111"

    def test_mesma_sessao_continua_a_mesma_conversa_e_manda_so_o_novo(self):
        msgs = [{"role": "user", "content": "primeira pergunta"}]
        conversa = lambda sessao: self.post(model="task-hydrogen", mensagens=msgs, sessao=sessao)[0]  # noqa: E731
        self.resultado = {"status": "ok", "texto": "primeira resposta", "conversa_url": self.URL}
        self.assertEqual(conversa("ses_abc123"), 200)
        self.assertEqual((self.chamadas[-1]["conversa"], self.ultimo_brief), ("", "primeira pergunta"))

        msgs += [{"role": "assistant", "content": "primeira resposta"}, {"role": "user", "content": "segunda pergunta"}]
        self.resultado = {"status": "ok", "texto": "segunda resposta", "conversa_url": self.URL}
        self.assertEqual(conversa("ses_abc123"), 200)
        self.assertEqual((self.chamadas[-1]["conversa"], self.ultimo_brief), (self.URL, "segunda pergunta"))
        self.assertIn("primeira resposta", self.chamadas[-1]["contexto"])  # só usado se a conversa se perder

        conversa("ses_outra")
        self.assertEqual(self.chamadas[-1]["conversa"], "")  # outra sessão, outra conversa
        reg = json.loads(bridge.CONVERSAS_PATH.read_text(encoding="utf-8"))
        self.assertEqual((reg["ses_abc123"]["url"], reg["ses_abc123"]["turnos"]), (self.URL, 2))

    def test_sem_header_de_sessao_nao_grava_conversa(self):
        self.resultado = {"status": "ok", "texto": "r", "conversa_url": self.URL}
        self.post()
        self.assertFalse(bridge.CONVERSAS_PATH.exists())

    def test_lista_diz_se_continua_na_mesma_conversa(self):
        bridge.gravar_conversa("ses_lista1", self.URL, "neon")

        def runner(progresso=None, **kw):
            progresso({"codigo": "envio", "texto": "Enviando."})
            return {"status": "ok", "texto": "ok", "conversa_url": self.URL}

        self.p(bridge, "KEEPALIVE_INTERVALO_S", 0.05)
        self.p(bridge, "PLANO_AGRUPAR_S", 0.01)
        self.p(self.server, "runner", runner)
        st, corpo, _ = self.post(stream=True, tools=self.TOOLS_OPENCODE, sessao="ses_lista1")
        self.assertEqual(st, 200)
        self.assertIn("Enviar a mensagem na mesma conversa do Gemini Neon", corpo)

    def test_turnos_da_mesma_sessao_nao_rodam_juntos(self):
        ativos, pico, lock = [0], [0], threading.Lock()

        def runner(**kw):
            with lock:
                ativos[0] += 1
                pico[0] = max(pico[0], ativos[0])
            time.sleep(0.1)
            with lock:
                ativos[0] -= 1
            return {"status": "ok", "texto": "r"}

        avisos, turno = [], bridge.Turno(texto="x")
        fios = [threading.Thread(target=bridge._executar, args=(runner, turno, "neon", "ses_trava", avisos.append))
                for _ in range(3)]
        for f in fios:
            f.start()
        for f in fios:
            f.join()
        self.assertEqual(pico[0], 1)
        self.assertTrue(any(a.get("codigo") == "sessao" for a in avisos))

    def test_runner_real_preserva_stderr_quando_stdout_vazio(self):
        with tempfile.TemporaryDirectory() as td:
            falso = Path(td) / "gemini-task"
            falso.write_text("#!/usr/bin/env python3\nimport sys\n"
                             "sys.stderr.write('erro: CDP nao responde em http://127.0.0.1:9223\\n')\n"
                             "sys.exit(3)\n", encoding="utf-8")
            falso.chmod(0o755)
            with mock.patch.object(bridge, "GEMINI_TASK_BIN", falso):
                res = bridge.runner_real("ultra", "oi", timeout=30, modelo="neon")
        self.assertEqual(res["status"], "ERRO")
        self.assertIn("CDP nao responde", res["erro"])

    def test_runner_real_passa_conversa_anexos_e_contexto(self):
        with tempfile.TemporaryDirectory() as td:
            falso = Path(td) / "gemini-task"
            falso.write_text("#!/usr/bin/env python3\nimport json, sys\na = sys.argv\n"
                             "ctx = open(a[a.index('--contexto-file') + 1], encoding='utf-8').read()\n"
                             "print(json.dumps({'status': 'ok', 'argv': a[1:], 'ctx': ctx}))\n", encoding="utf-8")
            falso.chmod(0o755)
            with mock.patch.object(bridge, "GEMINI_TASK_BIN", falso):
                res = bridge.runner_real("auto", "msg", timeout=30, modelo="carbon", conversa=self.URL,
                                         anexos=["/tmp/a.png", "/tmp/b.pdf"], contexto="# hist", diretorio="/home/x")
        argv = res["argv"]
        self.assertEqual(argv[argv.index("--conversa") + 1], self.URL)
        self.assertEqual([argv[i + 1] for i, v in enumerate(argv) if v == "--anexo"], ["/tmp/a.png", "/tmp/b.pdf"])
        self.assertEqual(argv[argv.index("--diretorio") + 1], "/home/x")
        self.assertEqual(res["ctx"], "# hist")

    def test_cliente_desconecta_nao_stream_cancela_runner(self):
        import socket
        entrou = threading.Event()
        cancelado = threading.Event()

        def runner_lento(**kw):
            entrou.set()
            ev = kw.get("cancelar")
            if ev and ev.wait(3.0):
                cancelado.set()
                return {"status": "CANCELADO", "erro": "cliente desconectou"}
            return {"status": "ok", "texto": "tarde demais"}

        self.p(self.server, "runner", runner_lento)
        corpo = json.dumps({"model": "task-neon", "stream": False,
                            "messages": [{"role": "user", "content": "oi"}]}).encode("utf-8")
        sock = socket.create_connection(("127.0.0.1", self.porta), timeout=3.0)
        sock.sendall(
            f"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{self.porta}\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(corpo)}\r\n\r\n".encode("utf-8") + corpo
        )
        self.assertTrue(entrou.wait(2.0), "runner não iniciou")
        sock.close()
        self.assertTrue(cancelado.wait(2.0), "runner não recebeu cancelar após desconexão do cliente")


PNG_1PX = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFBQIAX8jx0gAAAABJRU5ErkJggg=="
PDF_MINI = "data:application/pdf;base64," + base64.b64encode(b"%PDF-1.4 mini").decode()


class PrepararTurno(Patches):
    GIGANTE = ("You are OpenCode...\n" * 120) + "\nWorking directory: /home/usuario/Principal\n"

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.p(bridge, "ANEXOS_DIR", self.root / "anexos")
        self.p(bridge, "ORCA_ANEXOS_DIR", self.root / "orca")

    def test_primeiro_turno_vai_inteiro_sem_resumo(self):
        longo = "pedido " + "detalhe " * 3000
        turno = bridge.preparar_turno([{"role": "system", "content": self.GIGANTE}, {"role": "user", "content": longo}])
        self.assertEqual(turno.texto, longo.strip())  # nada de corte em 600 caracteres
        self.assertEqual((turno.diretorio, turno.contexto, turno.anexos), ("/home/usuario/Principal", "", []))

    def test_question_sem_content_corta_pedido_anterior_e_guarda_resposta_ou_dispensa(self):
        for resposta in ("User has answered your questions: Azul claro.", "The user dismissed this question.", ""):
            mensagens = [
                {"role": "user", "content": [{"type": "text", "text": "pedido inicial"},
                                             {"type": "image_url", "image_url": {"url": PNG_1PX}}]},
                {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "outra", "function": {"name": "read"}},
                    {"id": "id_externo", "function": {"name": "question", "arguments": ARGS_QUESTION}}]},
                {"role": "tool", "tool_call_id": "outra", "content": "ignorar"},
                {"role": "tool", "tool_call_id": "id_externo", "content": [{"type": "text", "text": resposta}]},
            ]
            turno = bridge.preparar_turno(mensagens)
            esperado = resposta or "O usuário dispensou a pergunta."
            self.assertEqual((turno.texto, turno.anexos), (esperado, []))
            self.assertIn("pedido inicial", turno.contexto)
            self.assertIn("## Resposta\n" + PERGUNTA["question"], turno.contexto)
            self.assertNotIn("ignorar", turno.contexto)
            proximo = bridge.preparar_turno(mensagens + [{"role": "assistant", "content": "Fim"},
                                                        {"role": "user", "content": "Novo"}])
            self.assertEqual(proximo.texto, "Novo")
            self.assertIn("## Usuário\n" + esperado, proximo.contexto)

    def test_prefixo_question_sem_chamada_e_demais_tools_ignoradas(self):
        turno = bridge.preparar_turno([
            {"role": "tool", "tool_call_id": "call_gtq_ref", "content": "Verde"},
            {"role": "tool", "tool_call_id": "call_gtb_0123456789ab_1", "content": "Todos updated"},
            {"role": "tool", "tool_call_id": "outra", "name": "question", "content": "ignorar"}])
        self.assertEqual((turno.texto, turno.anexos, turno.contexto), ("Verde", [], ""))
        with self.assertRaises(ValueError):
            bridge.preparar_turno([{"role": "tool", "tool_call_id": "call_gtb_0123456789ab_1",
                                    "content": "Todos updated"}])

    def test_segundo_turno_so_a_mensagem_e_o_anexo_novos(self):
        msgs = [
            {"role": "system", "content": self.GIGANTE},
            {"role": "user", "content": [{"type": "text", "text": "olha a foto"},
                                         {"type": "image_url", "image_url": {"url": PNG_1PX}}]},
            {"role": "assistant", "content": None, "tool_calls": [{"id": "call_gtb_0123456789ab_1"}]},
            {"role": "tool", "tool_call_id": "call_gtb_0123456789ab_1", "content": "Todos updated"},
            {"role": "assistant", "content": "é um pixel vermelho"},
            {"role": "user", "content": [{"type": "text", "text": "e este PDF?"},
                                         {"type": "file", "file": {"filename": "proposta.pdf", "file_data": PDF_MINI}}]},
        ]
        turno = bridge.preparar_turno(msgs)
        self.assertEqual(turno.texto, "e este PDF?")
        self.assertEqual([Path(a).name for a in turno.anexos], ["proposta.pdf"])  # a foto antiga não sobe de novo
        self.assertEqual(Path(turno.anexos[0]).read_bytes(), b"%PDF-1.4 mini")
        self.assertIn("olha a foto", turno.contexto)
        self.assertIn("é um pixel vermelho", turno.contexto)
        self.assertRegex(turno.contexto, r"Anexos \(arquivos locais\): .*imagem-[0-9a-f]{8}\.png")
        self.assertNotIn("Todos updated", turno.contexto)
        self.assertEqual(bridge.preparar_turno(msgs).anexos, turno.anexos)  # mesmo conteúdo, mesmo arquivo

    def test_erro_e_reenvio_iguais_viram_uma_mensagem(self):
        turno = bridge.preparar_turno([
            {"role": "user", "content": "pedido 1"}, {"role": "assistant", "content": "resposta 1"},
            {"role": "user", "content": "<system-reminder>lembrete</system-reminder>\nmonte a proposta"},
            {"role": "assistant", "content": "[Erro Gemini Web (504): excedeu o tempo limite]"},
            {"role": "user", "content": "monte a proposta"}])
        self.assertEqual(turno.texto, "monte a proposta")
        self.assertNotIn("Erro Gemini Web", turno.contexto)
        self.assertNotIn("lembrete", turno.texto)

    def test_mensagem_sem_resposta_e_fallback_vao_marcados(self):
        turno = bridge.preparar_turno([
            {"role": "user", "content": "pedido A"},
            {"role": "assistant", "content": "> ⚠️ Não veio do Gemini: fallback local (codex/gpt).\n\nresposta B"},
            {"role": "user", "content": "pedido C"}])
        self.assertEqual(turno.texto, "[mensagem anterior que ficou sem resposta sua]\npedido A\n\n"
                                      "[o Orca respondeu isto por outro modelo, sem você]\n"
                                      "> > ⚠️ Não veio do Gemini: fallback local (codex/gpt).\n>\n> resposta B\n\n"
                                      "[mensagem atual]\npedido C")

    def test_video_recusado_pelo_opencode_sobe_da_pasta_do_orca(self):
        pasta = self.root / "orca" / "uuid-1"
        pasta.mkdir(parents=True)
        (pasta / "demo.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42")
        aviso = 'ERROR: Cannot read "demo.mp4" (this model does not support video input). Inform the user.'
        turno = bridge.preparar_turno([{"role": "user", "content": "veja o video" + aviso + " e o outro"
                                        + aviso.replace("demo.mp4", "sumiu.mov")}])
        self.assertEqual(turno.anexos, [str(pasta / "demo.mp4")])
        self.assertIn("[vídeo anexado: demo.mp4]", turno.texto)
        self.assertIn('[vídeo "sumiu.mov" não chegou ao bridge]', turno.texto)
        self.assertNotIn("ERROR: Cannot read", turno.texto)

    def test_system_curto_vai_para_o_contexto(self):
        turno = bridge.preparar_turno([{"role": "system", "content": "seja breve"}, {"role": "user", "content": "oi"}])
        self.assertEqual(turno.texto, "oi")
        self.assertIn("seja breve", turno.contexto)

    def test_sem_user_levanta(self):
        with self.assertRaises(ValueError):
            bridge.preparar_turno([{"role": "assistant", "content": "só isso"}])


class ResilienciaCarbon(Patches):
    URL = "https://gemini.google.com/app/2222222222222222"

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.p(bridge, "CONVERSAS_PATH", self.root / "conversas.json")
        self.p(gt, "WATCHDOG_BOOT_S", 0)
        self.p(gt, "MCP_AUDIT_PATH", self.root / "audit.jsonl")

    def test_grava_conversa_na_etapa_entregue_mesmo_se_der_timeout_depois(self):
        def runner(progresso=None, **kw):
            progresso({"codigo": "entregue", "texto": "Entregue.", "conversa_url": self.URL})
            return {"status": "TIMEOUT", "erro": "gemini-task excedeu o timeout do bridge"}

        res = bridge._executar(runner, bridge.Turno("tarefa longa"), "carbon", sessao="ses_carbon1")
        self.assertEqual(res["status"], "TIMEOUT")
        self.assertEqual(bridge.conversa_da_sessao("ses_carbon1"), self.URL)
        reg = json.loads(bridge.CONVERSAS_PATH.read_text(encoding="utf-8"))
        self.assertEqual((reg["ses_carbon1"]["modelo"], reg["ses_carbon1"]["turnos"]), ("carbon", 1))

    def test_grava_conversa_na_etapa_e_no_retorno_nao_duplica_turnos(self):
        def runner(progresso=None, **kw):
            progresso({"codigo": "entregue", "texto": "Entregue.", "conversa_url": self.URL})
            return {"status": "ok", "texto": "pronto", "conversa_url": self.URL}

        bridge._executar(runner, bridge.Turno("oi"), "carbon", sessao="ses_carbon2")
        reg = json.loads(bridge.CONVERSAS_PATH.read_text(encoding="utf-8"))
        self.assertEqual(reg["ses_carbon2"]["turnos"], 1)

    def test_espera_ativa_estende_alem_do_timeout_de_inatividade_ate_concluir(self):
        task_dir = self.root / "gt_ativo"
        task_dir.mkdir()
        inicio = time.time()
        polls = [0]

        def fake_poll(*a, **k):
            polls[0] += 1
            if time.time() - inicio >= 0.25:
                gravar_done(task_dir, "ok", "terminou depois do timeout de inatividade")
            return {"ok": True, "gerando": True, "ultima": "", "url": self.URL}

        self.p(gt, "_node_driver", fake_poll)
        self.p(gt, "_sleep", lambda s: time.sleep(0.03))
        fim = gt._esperar_conclusao(CDP, task_dir, "tid-ativo", 0.1, max_timeout=1.0)
        self.assertEqual((fim["status"], fim["texto"]), ("ok", "terminou depois do timeout de inatividade"))
        self.assertGreaterEqual(polls[0], 3)

    def test_timeout_no_teto_com_aba_gerando_nao_dispara_fallback_nem_quarentena(self):
        task_dir = self.root / "gt_teto"
        task_dir.mkdir()
        self.p(gt, "_node_driver", lambda *a, **k: {"ok": True, "gerando": True, "ultima": "", "url": self.URL})
        self.p(gt, "_sleep", lambda s: time.sleep(0.03))
        fim = gt._esperar_conclusao(CDP, task_dir, "tid-teto", 0.08, max_timeout=0.18)
        self.assertEqual(fim["status"], "TIMEOUT")
        self.assertTrue(fim.get("aba_gerando"))

        chamadas = []
        self.p(gt, "_quota", lambda *a: chamadas.append(("quota", a)) or {})
        self.p(gt.llm, "rodar", lambda *a, **k: chamadas.append(("llm", a)) or {"ok": True, "texto": "nao"})
        args = gt.argparse.Namespace(modo="task", timeout=0.08, sem_fallback_local=False, anexo=[])
        gt._fallback(args, fim, task_dir, "brief", time.time())
        self.assertEqual(chamadas, [])

    def test_teto_carbon_e_timer_do_bridge_cobrem_fallback(self):
        import io
        self.assertEqual(bridge.TIMEOUT_PADRAO, 1800)
        for mod in ("hydrogen", "neon", "carbon"):
            self.assertEqual(gt._teto_espera(1800, mod), 7200)
            self.assertEqual(bridge._max_timeout_para(mod, 1800), 7200)

        capturado = {}

        class FakeProc:
            returncode = 0

            def __init__(self, cmd, **kw):
                capturado["cmd"] = cmd
                self.stdout = io.StringIO(json.dumps({"status": "ok", "texto": "ok"}))
                self.stderr = io.StringIO("")

            def wait(self):
                return 0

            def kill(self):
                pass

        class FakeTimer:
            def __init__(self, interval, fn):
                capturado["timer"] = interval
                self.daemon = False

            def start(self):
                pass

            def cancel(self):
                pass

        self.p(bridge.subprocess, "Popen", FakeProc)
        self.p(bridge.threading, "Timer", FakeTimer)
        res = bridge.runner_real("auto", "oi", timeout=1800, modelo="carbon")
        self.assertEqual(res["status"], "ok")
        self.assertIn("--max-timeout", capturado["cmd"])
        self.assertEqual(capturado["cmd"][capturado["cmd"].index("--max-timeout") + 1], "7200")
        self.assertEqual(capturado["timer"], 7200 + bridge.FALLBACK_MARGEM_S + 180)

    def test_subagentes_e_plano_ativo_estendem_alem_do_timeout_e_esperam_consolidacao(self):
        task_dir = self.root / "gt_subagentes"
        task_dir.mkdir()
        self.p(gt, "MIN_GERACAO_S", 0.0)
        self.p(gt, "ESTAVEL_S", 0.0)
        inicio = time.time()

        def fake_poll(*a, **k):
            decorrido = time.time() - inicio
            if decorrido < 0.22:
                return {
                    "ok": True, "gerando": False, "subagentes_ativos": True, "subagentes_despacho": True,
                    "plano_ativo": True, "plano_texto": "Executando subagentes",
                    "respostas": 2, "ultima": "O Gemini disse\nOs 4 subagentes paralelos estão auditando...", "url": self.URL,
                }
            return {
                "ok": True, "gerando": False, "subagentes_ativos": False, "subagentes_despacho": False,
                "plano_ativo": False, "plano_texto": "Concluído",
                "respostas": 3, "ultima": "O Gemini disse\nAuditoria consolidada dos 4 subagentes.", "url": self.URL,
            }

        self.p(gt, "_node_driver", fake_poll)
        self.p(gt, "_sleep", lambda s: time.sleep(0.03))
        fim = gt._esperar_conclusao(CDP, task_dir, "tid-sub", 0.1, respostas_antes=1, max_timeout=1.5)
        self.assertEqual(fim["status"], "ok")
        self.assertEqual(fim["fonte"], "dom")
        self.assertEqual(fim["texto"], "Auditoria consolidada dos 4 subagentes.")

    def test_timeout_no_teto_com_subagentes_ativos_marca_aba_gerando(self):
        task_dir = self.root / "gt_sub_teto"
        task_dir.mkdir()
        self.p(gt, "_node_driver", lambda *a, **k: {
            "ok": True, "gerando": False, "subagentes_ativos": True, "subagentes_despacho": True,
            "plano_ativo": True, "plano_texto": "Em andamento", "respostas": 2, "ultima": "", "url": self.URL,
        })
        self.p(gt, "_sleep", lambda s: time.sleep(0.03))
        fim = gt._esperar_conclusao(CDP, task_dir, "tid-sub-teto", 0.08, respostas_antes=1, max_timeout=0.18)
        self.assertEqual(fim["status"], "TIMEOUT")
        self.assertTrue(fim.get("aba_gerando"))

    def test_fallback_bloqueia_loop_recursivo_para_gemini_web(self):
        task_dir = self.root / "gt_recursivo"
        task_dir.mkdir()
        self.p(gt, "_quota", lambda *a: {})
        self.p(gt, "_rota_fallback", lambda brief: {"disponivel": True, "ferramenta": "opencode2", "model": "gemini-web/task-carbon"})
        rotas_alternativas = []
        self.p(gt.llm, "rota", lambda brief, *flags: rotas_alternativas.append(flags) or {"disponivel": True, "ferramenta": "antigravity", "model": "gemini-4-neon"})
        rodados = []
        self.p(gt.llm, "rodar", lambda rota, *a, **k: rodados.append(rota) or {"ok": True, "texto": "resposta antigravity"})
        res = {"status": "TIMEOUT", "fonte": "loop", "texto": ""}
        args = gt.argparse.Namespace(modo="task", timeout=60.0, sem_fallback_local=False, anexo=[])
        gt._fallback(args, res, task_dir, "brief", time.time())
        self.assertEqual(len(rotas_alternativas), 1)
        self.assertIn("antigravity", rotas_alternativas[0])
        self.assertEqual(len(rodados), 1)
        self.assertEqual(rodados[0]["model"], "gemini-4-neon")
        self.assertEqual(res["status"], "ok")


if __name__ == "__main__":
    unittest.main(verbosity=2)
