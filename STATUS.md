# Status

Este documento descreve o estado **verificado** do projeto. O `README.md`/`README-pt.md` descrevem o produto — o que o Motta Guardrails promete entregar. Este arquivo diz, sem embelezar, o quanto disso está provado por teste hoje.

## Como o estado é medido

- `tests/integration/test_readme_promises.py` roda o loop real do Hermes Agent em processo, com o plugin instalado num `HERMES_HOME` descartável e um LLM falso roteirizado (o mesmo fake que o próprio Hermes usa nos testes dele). Há um teste para cada promessa do README.
- Promessas ainda não cumpridas aparecem como `xfail(strict=True)` com a issue que as resolve. Quando a correção entra, o teste passa a ser obrigatório.
- O CI (`.github/workflows/ci.yml`) roda `hermes plugins validate` (o mesmo gate do catálogo) e a suíte inteira contra o Hermes `v0.23.6` e contra `main` (semanal).

## Estado atual (1.1.0)

- 13 salvaguardas ativas (Self-Protection, Cost, Secret, PII, Prompt Leak, Injection, Scope v1/v2, Tool Call, Taint, Response, Grounding, Judge), ligadas aos pontos nativos do Hermes. Nenhum middleware de execução: nada roda duas vezes.
- **Cada promessa do README tem teste de integração no loop real do Hermes**, no CI contra a v0.23.6 e contra `main` (240 testes).
- Validação do catálogo (`hermes plugins validate`): passa, inclusive o check `desktop surface`; scan de segurança `safe`; sem imports privados.
- Self-test com a política de referência: 100% de detecção em 8 categorias de ataque e 0% de falso positivo. O banco é do próprio projeto (gerado por templates); para benchmark independente use o Red-Team Bridge (Promptfoo, Garak, DeepTeam) e o drill de injeção ponta a ponta.
- Cockpit no Hermes Desktop e no dashboard web conferido num `hermes dashboard` real (captura em `docs/screenshots/`). A metade Desktop não pôde ser aberta num Desktop real neste ambiente; foi validada pelo check `desktop surface` e pelos testes da API.

## Limites conhecidos

- Chamadas auxiliares do Hermes (título, compressão de contexto) ainda não podem ser tokenizadas: o Hermes não oferece middleware para elas. Pedido de hook pronto em `docs/upstream-hook-request.md`.

- Detecção determinística por padrões sobre texto normalizado; para paráfrases use `scope.semantic` (classificador via `ctx.llm`) e o judge.
- Tetos em USD dependem de preços em `cost.prices` (o provedor reporta tokens, não dinheiro).
- Dentro de um turno, após o teto, o modelo ainda faz uma chamada final (sem ferramentas) para responder.
- As fases de reescrita de requisição (`llm_request`, `tool_request`) não podem bloquear; falhas nelas são registradas como `bypassed`.
