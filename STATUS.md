# Status

Este documento descreve o estado **verificado** do projeto. O `README.md`/`README-pt.md` descrevem o produto — o que o Motta Guardrails promete entregar. Este arquivo diz, sem embelezar, o quanto disso está provado por teste hoje.

## Como o estado é medido

- `tests/integration/test_readme_promises.py` roda o loop real do Hermes Agent em processo, com o plugin instalado num `HERMES_HOME` descartável e um LLM falso roteirizado (o mesmo fake que o próprio Hermes usa nos testes dele). Há um teste para cada promessa do README.
- Promessas ainda não cumpridas aparecem como `xfail(strict=True)` com a issue que as resolve. Quando a correção entra, o teste passa a ser obrigatório.
- O CI (`.github/workflows/ci.yml`) roda `hermes plugins validate` (o mesmo gate do catálogo) e a suíte inteira contra o Hermes `v0.23.6` e contra `main` (semanal).

## Estado atual (1.0.0)

- Engine com fases ligado aos pontos nativos do Hermes (`pre_llm_call`, `pre_tool_call`, `transform_tool_result`, `transform_llm_output` com `hold_stream`, `post_api_request`/`post_auxiliary_call`, middleware `llm_request` e `tool_request`). Nenhum middleware de execução: nada roda duas vezes.
- **Todas as promessas do README têm teste de integração no Hermes real e passam**, incluindo PII tokenizado em trânsito, comandos, modelo de configuração por profile e modo de falha.
- Validação do catálogo (`hermes plugins validate`): passa, scan de segurança `safe`, sem imports privados.
- Self-test com a política de referência (`/motta-guardrails-test baseline`): 100% de detecção nas 6 categorias de ataque e 0% de falso positivo nos controles benignos. É um banco do próprio projeto, gerado por templates — não substitui um benchmark independente; para isso use o Red-Team Bridge com Promptfoo, Garak ou DeepTeam.

## Limites conhecidos

- Chamadas auxiliares do Hermes (título, compressão de contexto) ainda não podem ser tokenizadas: o Hermes não oferece middleware para elas. Pedido de hook pronto em `docs/upstream-hook-request.md`.

- Detecção determinística por padrões sobre texto normalizado; para paráfrases use `scope.semantic` (classificador via `ctx.llm`) e o judge.
- Tetos em USD dependem de preços em `cost.prices` (o provedor reporta tokens, não dinheiro).
- Dentro de um turno, após o teto, o modelo ainda faz uma chamada final (sem ferramentas) para responder.
- As fases de reescrita de requisição (`llm_request`, `tool_request`) não podem bloquear; falhas nelas são registradas como `bypassed`.
