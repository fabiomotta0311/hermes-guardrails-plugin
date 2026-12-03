# Status

Este documento descreve o estado **verificado** do projeto. O `README.md`/`README-pt.md` descrevem o produto — o que o Motta Guardrails promete entregar. Este arquivo diz, sem embelezar, o quanto disso está provado por teste hoje.

## Como o estado é medido

- `tests/integration/test_readme_promises.py` roda o loop real do Hermes Agent em processo, com o plugin instalado num `HERMES_HOME` descartável e um LLM falso roteirizado (o mesmo fake que o próprio Hermes usa nos testes dele). Há um teste para cada promessa do README.
- Promessas ainda não cumpridas aparecem como `xfail(strict=True)` com a issue que as resolve. Quando a correção entra, o teste passa a ser obrigatório.
- O CI (`.github/workflows/ci.yml`) roda `hermes plugins validate` (o mesmo gate do catálogo) e a suíte inteira contra o Hermes `v0.23.6` e contra `main` (semanal).

## Estado atual

- 14 módulos existem e seus autotestes isolados passam (`tests/unit`).
- Dentro do Hermes real, **16 das 21 promessas testadas ainda falham** — ver issues #20, #21, #22 e #24 para a reestruturação em andamento.
