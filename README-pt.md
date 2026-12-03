[🇧🇷 Português] | [🇺🇸 English](README.md)

# Motta Guardrails

Plugin Python experimental para Hermes Agent, usado para explorar verificações de política nos hooks e middleware do Hermes. O repositório atual é um **protótipo**, não uma fronteira de segurança para produção nem um produto completo de guardrails. A detecção é heurística, há integrações incompletas e módulos placeholder. Não dependa dele para proteger dados sensíveis, garantir compliance ou assegurar chamadas de ferramentas.

## Estado atual

O plugin carrega e registra 4 hooks e 4 middleware. Lê políticas YAML por projeto em `$HERMES_HOME/guardrails/` (ou `~/.hermes/guardrails/` quando `HERMES_HOME` não está definido); alguns módulos também gravam arquivos de auditoria/estado nesse local. O [disclosure técnico](docs/disclosure.md) descreve dados tratados e limitações.

Este checkout **não registra** os comandos `/setup-motta-guardrails` ou `/motta-guardrails-test`. O alvo padrão do autoteste é um stub e não mede a eficácia real dos guardrails. O LLM-as-Judge e a verificação de escopo baseada em embeddings usam heurísticas/placeholders locais, sem integração ativa com um juiz ou serviço de embeddings.

## Módulos neste protótipo

| Módulo | Comportamento atual / limitação |
|---|---|
| Scope & Intent | Verificações de política/palavras-chave; heurístico, não classificação semântica. |
| PII Guard | Fallback por regex; detecção incompleta e detecção de integrações é best-effort. |
| Injection Guard | Varredura heurística de saída de ferramentas; não é defesa geral contra prompt injection. |
| Prompt Leak Guard | Correspondência de padrões; não garante proteção contra extração do prompt. |
| Tool Call Guard | Verificações na camada de middleware; não foi provado como barreira rígida no executor do efeito colateral. |
| Response Guard | Verifica cada chamada LLM; pode não corresponder à resposta final visível ao usuário e não consegue recolher texto já transmitido em streaming. |
| Cost Circuit Breaker | Contabilização aproximada; total por sessão em memória e total diário em SQLite local. Não garante cobrança correta entre processos. |
| Grounding Check | Heurística de sobreposição de palavras; kwargs de contexto esperados não foram confirmados em contrato Hermes estável. Registra texto de sentenças sem suporte. |
| LLM-as-Judge | Heurística local stub; não há juiz LLM ativo. |
| Adversarial Self-Test | Corpus e executor de ataques; o alvo padrão é stub, portanto os resultados não demonstram taxa real de detecção. |
| Red-Team Bridge | Função Python simples; testa poucos checks e não é comando Hermes nem serviço HTTP. |
| Compliance Report Exporter | Relatório HTML local a partir dos logs; precisão e privacidade dependem desses logs. |
| Observability Bridge | Emite em span OpenTelemetry ativo quando disponível, senão grava JSONL local; este plugin não configura backend de telemetria. |
| Channel Policy | Helper de override raso de política; não é integração independente de canal. |

## Validação

Em um checkout com Python e PyYAML instalados:

```bash
python -m unittest discover -s tests -v
hermes plugins validate . --json
hermes plugins doctor . --ci
```

Os comandos Hermes exigem uma instalação do Hermes. Passar neles verifica carregamento e capacidades declaradas; **não** prova eficácia, segurança completa ou prontidão para produção. Consulte [STATUS.md](STATUS.md) e [disclosure técnico](docs/disclosure.md).

## Catálogo e instalação

Este repositório ainda não foi aprovado nem listado no Plugin Catalog do Hermes. A admissão é feita por pull request revisado por uma pessoa em `NousResearch/hermes-agent`, fixando o SHA exato do commit. Até a aprovação, não apresente o projeto como plugin aprovado pelo catálogo. Consulte o [guia oficial de submissão](https://hermes-agent.nousresearch.com/docs/developer-guide/plugins/catalog-submission).

## Licença

MIT
