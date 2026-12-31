# Status

Este documento descreve o estado **verificado** do projeto. Os READMEs descrevem as funcionalidades; este arquivo distingue testes, evidências e limites.

## Como o estado é medido

- `tests/integration/test_readme_promises.py` roda o loop real do Hermes Agent em processo, com o plugin instalado num `HERMES_HOME` descartável e um LLM falso roteirizado (o mesmo fake que o próprio Hermes usa nos testes dele). Os testes exercitam cenários representativos; não demonstram ausência de vulnerabilidades nem comportamento com todos os modelos.
- Promessas ainda não cumpridas aparecem como `xfail(strict=True)` com a issue que as resolve. Quando a correção entra, o teste passa a ser obrigatório.
- O CI (`.github/workflows/ci.yml`) roda `hermes plugins validate` (o mesmo gate do catálogo) e a suíte contra Hermes `v0.23.6`, `v1.1.2` e `main` (semanal; falhas de `main` não bloqueiam).

## Estado atual (1.2.0)

- 13 salvaguardas ativas (Self-Protection, Cost, Secret, PII, Prompt Leak, Injection, Scope v1/v2, Tool Call, Taint, Response, Grounding, Judge), ligadas aos pontos nativos do Hermes. Não registra middleware de execução, para evitar duplicar a chamada pelo plugin.
- A suíte contém testes de integração e unitários. As contagens e resultados válidos são os da execução de CI para o SHA exato; a contagem histórica não representa a versão atual.
- A validação usa o gate do catálogo (`hermes plugins validate`) e o `doctor` nativo em `v1.1.2`. Consulte a execução para o commit escolhido; validação técnica não equivale a auditoria independente ou homologação pelo catálogo.
- Resultado histórico do self-test com a política de referência: 100% de detecção em 8 categorias de ataque e 0% de falso positivo. O banco é do próprio projeto (gerado por templates); para benchmark independente use o Red-Team Bridge (Promptfoo, Garak, DeepTeam) e o drill de injeção ponta a ponta.
- Cockpit no Hermes Desktop e no dashboard web conferido num `hermes dashboard` real (captura em `docs/screenshots/`). A metade Desktop não pôde ser aberta num Desktop real neste ambiente; foi validada pelo check `desktop surface` e pelos testes da API.

## Limites conhecidos

- Chamadas auxiliares do Hermes (título, compressão de contexto) ainda não podem ser tokenizadas: o Hermes não oferece middleware para elas. Pedido de hook pronto em `docs/upstream-hook-request.md`.

- Detecção determinística por padrões sobre texto normalizado; para paráfrases use `scope.semantic` (classificador via `ctx.llm`) e o judge.
- Tetos em USD dependem de preços em `cost.prices` (o provedor reporta tokens, não dinheiro).
- Dentro de um turno, após o teto, o modelo ainda faz uma chamada final (sem ferramentas) para responder.
- As fases de reescrita de requisição (`llm_request`, `tool_request`) não podem bloquear; falhas nelas são registradas como `bypassed`.

- O envelope de resultados não confiáveis é opcional (`injection.envelope: true`); não é sanitização HTML/CSS nem garantia contra injeção. Webhooks exigem flags explícitas e segredos do perfil; migre os campos de URL antigos conforme a [referência de política](docs/policy-reference.md).
- O CI executa em Linux; não demonstra locking multiprocesso de auditoria no Windows. O Desktop real não foi homologado.

- O plugin não é um sandbox, certificação de compliance ou garantia de ausência de vazamentos. A disponibilidade e força dos controles dependem do host, do modo de política, dos hooks e do canal. Consulte [verificação de release](docs/release-verification.md).
