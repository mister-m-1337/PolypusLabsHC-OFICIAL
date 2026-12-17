# Polypus Labs — Connection Intelligence

## Coleta real — v0.2.1

A versão com servidor, painel autenticado, sessões consentidas, IP real observado e consulta opcional de ASN/provedor/geolocalização está em **[pfi-lab](pfi-lab/README.md)**. Execute `python3 pfi-lab/app.py` e acesse http://127.0.0.1:8765. Não foi publicada na Internet; instruções e limites de implantação estão no README da versão real.

## POC offline preservada — v0.1

Abra [connection_intelligence.html](connection_intelligence.html) após baixar o arquivo. Funciona diretamente no navegador, inclusive offline, sem instalação ou dependências de execução. O link do GitHub mostra o código; baixe o HTML para executar.

Marque o consentimento, selecione um cenário e clique em **Iniciar análise**. **Exportar JSON** salva `connection_evidence.json` localmente. Revogar o consentimento limpa o relatório em memória e bloqueia a exportação; não apaga arquivos já baixados. Alterar o cenário exige nova análise.

| Funcionalidade | Implementação |
|---|---|
| Identificação básica e informações declaradas pelo navegador (user agent) | Real; autodeclaradas, sem garantia de autenticidade |
| Resolução da tela, idioma, fuso horário e timestamp UTC | Real |
| IP, ASN, provedor e geolocalização por IP | Simulados e identificados no JSON |
| Exportação JSON | Real, local |
| Consentimento explícito | Obrigatório antes da leitura |
| Transmissão externa | Desabilitada; CSP bloqueia conexões |

Nenhum cookie, armazenamento persistente, biblioteca externa ou API de rede é usado pela aplicação. O JSON exportado contém metadados reais do navegador: revise antes de compartilhar. A CSP limita conexões do documento, sem controlar extensões ou outros programas do dispositivo.

## Limitações

IPs reservados para documentação, ASN de documentação e geolocalização fictícia sem coordenadas. Cenários e confiança de atribuição meramente ilustrativos. Não detecta VPN, CGNAT ou crawlers reais; não identifica nem rastreia dispositivos de terceiros. O user agent e demais declarações podem ser manipulados. Não há servidor ou dashboard centralizado nesta versão.

## Roadmap

As fases seguintes são propostas, não funcionalidades entregues nem autorização para coletar dados externos.

| Fase | Desenvolvimento |
|---|---|
| 01 | Análise local de metadados do navegador — POC implementada |
| 02 | Testes HTTP com dispositivos autorizados |
| 03 | Avaliação de precisão de geolocalização |
| 04 | Comparação entre VPN, CGNAT e conexões convencionais |
| 05 | Identificação de crawlers e falsos positivos |
| 06 | Correlação de evidências com denúncias de fraude |
| 07 | Dashboard centralizado de inteligência |
| 08 | Geração de relatórios forenses |

## QA e Red Team

Executar com Node.js, Playwright instalado e Google Chrome disponível:

```sh
node tests/poc.cjs
```

Se Playwright estiver instalado fora do projeto, configure `NODE_PATH`. Não é necessário instalar nada para usar a POC.

Validação local de 17/12/2026: Chrome headless real via Playwright, arquivo `file://`, execução offline. PASS para quatro cenários, metadados comparados ao navegador, timestamp UTC, exportação JSON idêntica ao relatório, consentimento e revogação, mudança de cenário, reload e larguras 320/390/768/1440. Zero requisições HTTP e erros JavaScript durante a suíte.

Red Team local PASS: tentativa de disparar coleta/exportação sem consentimento, cenário `__proto__`, user agent contendo HTML com handler XSS (exibido como texto) e tentativa de `fetch` bloqueada pela CSP com rede habilitada. Armazenamentos local/session permaneceram vazios. Entradas hostis foram injetadas apenas na página de teste. Nenhum alvo externo foi testado; a tentativa de fetch foi bloqueada antes de gerar requisição.

Limites da validação: sem homologação Safari/Firefox, dispositivos físicos, auditoria forense ou teste de acessibilidade com leitor de tela. Testes de largura não substituem revisão visual humana.
