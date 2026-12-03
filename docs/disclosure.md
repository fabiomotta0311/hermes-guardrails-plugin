# Technical Disclosure

This describes the source at this repository revision. It is not a security certification. The prototype has not been validated against representative production traffic or every Hermes execution mode.

## Data visible to the plugin

The entry point registers four hooks (`pre_llm_call`, `post_llm_call`, `pre_tool_call`, `post_tool_call`) and four middleware handlers (`llm_request`, `llm_execution`, `tool_request`, `tool_execution`). Hermes passes each handler the payload for its lifecycle point. Depending on that point, this may include user text, model responses, tool names/arguments/results, session or project identifiers, model names and retrieved context. There is no dispatcher-level field redaction. Individual modules consume different subsets.

## Local reads and writes

The policy loader reads YAML files under `$HERMES_HOME/guardrails/`, or `~/.hermes/guardrails/` when `HERMES_HOME` is unset. Modules may write audit JSONL, an SQLite cost counter, self-test history, OpenTelemetry fallback JSONL and generated HTML reports. Paths are not fully consistent: several modules honor `HERMES_HOME`, while others use the user's home directory directly. The files rely on normal host filesystem permissions; this plugin does not encrypt them or enforce retention.

**Audit data can contain raw or derived user/model content. Do not assume logs are prompt-free or safe to share.** Source examples include:

- `scope_intent_guard.py`: up to 500 characters of a matched user message (`message_excerpt`).
- `grounding_check.py`: unsupported response sentences (`unsupported_sentences`).
- `response_guard.py`: original response preview (up to 200 characters) and replacement text.
- `llm_judge.py`: response preview (up to 200 characters) and judge reason.
- `redteam_bridge.py`: full prompt when its limited probe returns a block.

Other records include policy outcomes, rule names, scores, tool/policy metadata and cost state. The compliance exporter reads audit files and produces a local HTML report; that report can include data present in the source logs.

The code also reads environment variables including `HERMES_HOME` and project/plugin flags. The injection guard inspects local plugin manifests/registries on disk as a best-effort integration hint. It does not obtain secrets through a Hermes credential route or read a dedicated API key for an external service.

## Network

No outbound HTTP client or network request path was identified in the plugin source at this revision. The observability bridge may add events to an already active in-process OpenTelemetry span when the optional API is installed; otherwise it writes a local JSONL file. It does not configure a telemetry exporter. The judge and embedding hooks are not live external services: current implementations use local heuristics/placeholders. This is based on source inspection, not packet-level runtime tracing of every host environment.

## Limitations and safety

- Pattern matching and word-overlap scores are heuristics; they can miss attacks and produce false positives.
- The default adversarial self-test target is a stub. Its output is not a live efficacy measurement.
- The judge is a local stub/heuristic, not an independent LLM evaluation.
- The embedding-named scope implementation uses Jaccard token overlap, not vector embeddings.
- Tool-call policy checks run at plugin middleware boundaries; this repository does not prove that denied operations are prevented at the actual side-effect executor in every Hermes failure mode.
- Response checks run per LLM call; they cannot undo text already streamed and are not a guaranteed check of the final user-visible turn.
- Cost figures are approximate. Session totals are process-local and daily totals use local SQLite; this is not a billing or multi-process accounting guarantee.
- Integration detection and retrieval-context kwargs are marked best-effort/unverified in module source.

## Verification scope

The repository tests cover plugin module discovery/registration and basic policy-loading/channel-override behavior. Hermes validation/doctor commands check loading and capability declarations. None of these checks establish security efficacy, complete privacy redaction, or production readiness.

---

# Disclosure Técnico

Este documento descreve o código-fonte desta revisão. Não é certificação de segurança. O protótipo não foi validado com tráfego representativo de produção nem em todos os modos de execução do Hermes.

## Dados visíveis ao plugin

O ponto de entrada registra quatro hooks (`pre_llm_call`, `post_llm_call`, `pre_tool_call`, `post_tool_call`) e quatro middleware (`llm_request`, `llm_execution`, `tool_request`, `tool_execution`). O Hermes entrega a cada handler o payload daquele ponto do ciclo de vida. Conforme o ponto, isso pode incluir texto do usuário, respostas do modelo, nomes/argumentos/resultados de tools, identificadores de sessão/projeto, nome do modelo e contexto recuperado. O dispatcher não redige campos; cada módulo consome subconjuntos diferentes.

## Leituras e gravações locais

O loader lê políticas YAML sob `$HERMES_HOME/guardrails/` ou `~/.hermes/guardrails/` quando `HERMES_HOME` não está definido. Módulos podem gravar JSONL de auditoria, contador SQLite de custo, histórico de autoteste, fallback JSONL do OpenTelemetry e relatórios HTML. Os caminhos não são totalmente consistentes: alguns módulos respeitam `HERMES_HOME`, outros usam diretamente a pasta home do usuário. Os arquivos dependem das permissões normais do sistema; o plugin não os criptografa nem aplica retenção.

**Os logs de auditoria podem conter conteúdo bruto ou derivado do usuário/modelo. Não presuma que estão livres de prompts nem que podem ser compartilhados com segurança.** Exemplos identificados no código:

- `scope_intent_guard.py`: até 500 caracteres de mensagem que corresponde a tópico proibido (`message_excerpt`).
- `grounding_check.py`: sentenças da resposta classificadas como sem suporte (`unsupported_sentences`).
- `response_guard.py`: trecho da resposta original (até 200 caracteres) e texto substituto.
- `llm_judge.py`: trecho da resposta (até 200 caracteres) e justificativa do juiz.
- `redteam_bridge.py`: prompt completo quando sua verificação limitada acusa bloqueio.

Outros registros contêm decisões de política, nomes de regra, scores, metadados de tools/política e estado de custo. O exportador lê os logs e gera relatório HTML local, que pode incluir dados já presentes nos logs.

O código também lê variáveis de ambiente como `HERMES_HOME` e flags de projeto/plugin. O injection guard inspeciona manifests/registros locais de plugins como indicação best-effort de integração. Não obtém segredos por rota de credenciais do Hermes nem lê uma chave dedicada para serviço externo.

## Rede

Não foi identificado cliente HTTP nem caminho de requisição de rede de saída no código-fonte nesta revisão. A ponte de observabilidade pode adicionar eventos a um span OpenTelemetry já ativo no processo, se a API opcional estiver instalada; caso contrário, grava JSONL local. Não configura exporter. O juiz e as funções de embedding não são serviços externos ativos: as implementações atuais usam heurísticas/placeholders locais. Esta afirmação vem da inspeção de código, não de rastreamento de pacotes em todo ambiente hospedeiro.

## Limitações e segurança

- Correspondência de padrões e sobreposição de palavras são heurísticas, sujeitas a falsos positivos e negativos.
- O alvo padrão do autoteste adversarial é stub; a saída não mede eficácia real.
- O juiz é stub/heurística local, não uma avaliação independente por LLM.
- O módulo chamado embedding usa sobreposição Jaccard de tokens, não embeddings vetoriais.
- As verificações de tool ocorrem na fronteira do middleware; o repositório não prova que uma operação negada é impedida no executor do efeito colateral em todos os modos de falha do Hermes.
- A verificação de resposta ocorre por chamada LLM; não desfaz texto já transmitido em streaming e não garante inspeção da resposta final visível ao usuário.
- Custos são aproximados. Totais de sessão são locais ao processo; totais diários usam SQLite local. Não é garantia de faturamento ou contabilidade multiprocesso.
- Detecção de integrações e kwargs de contexto recuperado são marcados no código como best-effort/não verificados.

## Escopo de validação

Os testes do repositório cobrem descoberta/registro de módulos e comportamentos básicos de leitura de política/override por canal. Os comandos de validação/doctor do Hermes verificam carregamento e declarações de capacidades. Nenhuma dessas verificações prova eficácia de segurança, redaction completa de privacidade ou prontidão para produção.
