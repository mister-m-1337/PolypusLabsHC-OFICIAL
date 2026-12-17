# Connection Intelligence v0.2.1 — coleta real consentida

Baseado no ZIP `polypus-connection-intelligence-v0.2.zip` fornecido pelo usuário. O ZIP original era um simulador local; esta versão substitui seus cenários por dados reais e adiciona autenticação e controles de acesso. Python 3.10+, sem dependências externas de execução.

## Executar localmente

```sh
cd Connection-Intelligence/pfi-lab
python3 app.py
```

Abra **http://127.0.0.1:8765**. No primeiro início, o token do operador é criado em `data/admin.token` com permissão 0600. Abra esse arquivo localmente e cole o token no painel; não compartilhe nem inclua em evidências. O token fica apenas na memória da aba, sem cookies/localStorage. Recarregar exige novo login. SQLite e token ficam ignorados pelo Git.

Crie uma sessão, abra o link gerado, leia o aviso e autorize a coleta. Os links locais funcionam somente no mesmo computador. Em execução local direta o IP real observado será `127.0.0.1`, sem tentativa de substituí-lo por um suposto IP público.

Para habilitar a consulta opcional de ASN/provedor/geolocalização:

```sh
CI_ENABLE_IP_LOOKUP=1 python3 app.py
```

Mesmo habilitada pelo operador, a consulta exige consentimento separado do participante. Apenas o IP público observado é enviado via HTTPS a `ipwho.is`; metadados do navegador não são enviados ao provedor. IP privado/loopback não é consultado. Timeout, erro, limite ou resposta inválida resultam em `unavailable`, preservando o IP observado. Não há retry automático nem troca silenciosa de provedor. Referências: [documentação](https://ipwhois.io/documentation), [privacidade](https://ipwhois.io/privacy). Disponibilidade, limites, termos e precisão dependem desse serviço; não é um SLA desta aplicação.

## O que é real

- IP de origem da conexão TCP; opcionalmente IP de uma cadeia X-Forwarded-For de proxies explicitamente confiáveis.
- Timestamp UTC do servidor e registro da versão do aviso/consentimento.
- User agent, idioma, fuso horário e resolução enviados pelo navegador, identificados como **autodeclarados, não verificados**.
- ASN, provedor e localização aproximada obtidos do serviço externo, somente quando habilitado, autorizado e disponível.
- Sessões com token aleatório de 128 bits, validade de 1–60 minutos e conclusão única.
- Evidências reais no SQLite e exportação JSON pelo operador ou participante.

Não há classificação real de VPN, CGNAT, crawler ou atribuição de identidade. IP não identifica pessoa/dispositivo e geolocalização por IP não é GPS nem endereço exato. Não há leitura de localização precisa do dispositivo.

## Outros dispositivos e publicação

Não foi publicado em servidor público nesta entrega. Para atender dispositivos externos, é necessário definir domínio e infraestrutura. Configuração suportada para implantação controlada atrás de proxy HTTPS:

```sh
CI_BIND=127.0.0.1 CI_PORT=8765 \
CI_ORIGIN=https://intelligence.seu-dominio.example \
CI_TRUSTED_PROXIES=127.0.0.1/32 \
python3 app.py
```

`CI_ORIGIN` deve corresponder exatamente à origem pública. O proxy deve encaminhar o Host público e **substituir**, não preservar cegamente, X-Forwarded-For com o IP do cliente observado por ele. Se houver CDN, configure a cadeia e as redes reais de confiança antes de habilitar. Headers de clientes diretos não confiáveis são ignorados. Não use redes amplas em `CI_TRUSTED_PROXIES`. Não exponha a porta Python diretamente à Internet.

O servidor da biblioteca padrão é adequado para avaliação controlada, não foi homologado para exposição pública ou alta carga. A borda de produção precisa de TLS, limitação de taxa/conexões, limites de corpo/timeout, supervisão e política de logs sem links/tokens/dados privados. Não há rate limiting distribuído, SSO, múltiplos operadores/tenants ou criptografia do banco em repouso nesta versão. Esses requisitos e a política de retenção do operador precisam ser definidos antes de produção aberta.

Variáveis adicionais: `CI_DB` (caminho do banco novo), `CI_ADMIN_TOKEN` (segredo de pelo menos 32 caracteres fornecido pelo ambiente), `CI_PORT`, `CI_BIND`. Não reutilize `lab.sqlite3` do simulador: o esquema real é separado, não há migração/importação de evidências sintéticas.

## Privacidade e acesso

O acesso HTTP por si só revela o IP à infraestrutura. A aplicação não cria evidências nem grava metadados em visitas/GET; só após POST consentido. Logs de acesso do handler estão desativados. Logs do proxy/CDN e backups são responsabilidade da implantação.

O painel exige bearer token. O link do participante é uma **credencial de acesso àquela sessão**, inclusive consulta da evidência e revogação: compartilhe apenas com a pessoa autorizada. Quem receber o link poderá exercer esses acessos; não há confirmação independente de identidade. Não coloque links em analytics, tickets públicos ou logs.

Revogação remove a evidência da tabela ativa e impede nova coleta. Não desfaz consulta externa, downloads, backups ou garante apagamento forense de páginas do SQLite/disco. Sessões são excluídas após 24h da criação **no próximo acesso ao banco**; sem acesso, o arquivo permanece. Para exclusão integral local, pare o serviço e trate banco/backups segundo sua política de descarte; não exclua arquivos operacionais sem verificar seu conteúdo.

## Verificação

```sh
python3 -m unittest -v
# A partir da pasta Connection-Intelligence, com Playwright e Chrome instalados:
node tests/real.cjs
```

Testes usam banco temporário, token fictício e servidor loopback. Detalhes e limitações em [QA-REAL.md](QA-REAL.md).
