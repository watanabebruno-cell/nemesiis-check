# nemesiis-check

Verificador rápido, leve e **somente leitura** da falha **NemesIIS (CVE-2026-142748)** em servidores Windows com IIS / ASP.NET.

Para cada servidor, o script informa em português simples:

- se a falha existe naquele servidor;
- qual patch (KB) aplicar;
- o link direto de busca no **Catálogo do Microsoft Update**;
- se **não existe correção** (ex.: Windows Server 2012 / 2012 R2), avisa e sugere atualizar o sistema ou remover/desativar o IIS.

> **Aviso:** ferramenta de apoio ao técnico. Os KBs e versões vêm de fontes secundárias (veja [Fontes](#fontes)). Confirme no aviso oficial da Microsoft antes de usar o resultado como evidência formal. Um resultado "Protegido" não prova que o servidor não foi invadido antes do patch.

---

## Índice

1. [O que é a NemesIIS](#o-que-é-a-nemesiis)
2. [Como o script decide](#como-o-script-decide)
3. [Requisitos](#requisitos)
4. [Como usar](#como-usar)
5. [Entendendo o resultado](#entendendo-o-resultado)
6. [Tabela de patches](#tabela-de-patches)
7. [Problemas comuns](#problemas-comuns)
8. [Limitações](#limitações)
9. [Fontes](#fontes)

---

## O que é a NemesIIS

- **CVE-2026-142748**, nome público *NemesIIS*. Execução remota de código **sem autenticação** no ASP.NET do .NET Framework, com CVSS 9.8.
- Um único pedido HTTP pode bastar. Um servidor IIS com ASP.NET e a página padrão intacta já é explorável; o servidor não precisa hospedar aplicação própria.
- Afeta também produtos que rodam sobre esse código (Exchange, RD Web Access, portais de acesso remoto).
- A Microsoft publicou a correção em **08/12/2026**. A falha está sendo explorada em massa e consta no catálogo KEV da CISA.
- **Windows Server 2012 e 2012 R2 são afetados e não têm atualização.**
- ASP.NET Core (.NET 5 ou superior) **não** é afetado.
- Só instalar o patch não basta: **é preciso reiniciar** o servidor.

## Como o script decide

O script **só lê** informações; não altera nada nos servidores.

1. Lê o sistema operacional (número de *build*) e a versão do .NET Framework 4.x (registro).
2. Lê a versão do arquivo `System.Web.dll` (32 e 64 bits) e compara com a primeira versão que já contém a correção.
3. Verifica se o IIS está instalado, se o serviço `W3SVC` roda e se o ASP.NET está habilitado.
4. Procura sinais de aplicações que usam ASP.NET e são alvos frequentes: Exchange, RD Web Access, SharePoint.
5. Verifica reinício pendente e se o KB esperado foi instalado depois do último boot.

A decisão usa a **versão do arquivo**, não só a lista de KBs. Um KB pode ser substituído por uma atualização cumulativa mais nova e sumir da lista de hotfixes.

## Requisitos

- Máquina que executa: Windows com PowerShell 3.0 ou superior (Windows 10/11 ou Server 2012 R2 em diante).
- Executar como **Administrador**.
- Para verificar servidores remotos: WinRM habilitado neles (`Enable-PSRemoting -Force`) e uma conta administradora.
- Modo `-AD`: módulo ActiveDirectory (RSAT).

## Como usar

Mantenha `Verificar-NemesIIS.bat` e `Verificar-NemesIIS.ps1` **na mesma pasta**.

### Esta máquina

Dê dois cliques em `Verificar-NemesIIS.bat`. Ele pede permissão de Administrador e chama o PowerShell com `-ExecutionPolicy Bypass`, então não precisa mexer na política do Windows.

### Vários servidores (da sua máquina, via WinRM)

```bat
Verificar-NemesIIS.bat -Servidores SRV-AD01,SRV-APP01
Verificar-NemesIIS.bat -ListaServidores servidores.txt
Verificar-NemesIIS.bat -AD
```

- `servidores.txt`: um servidor por linha. Linhas com `#` são ignoradas. Use `servidores.exemplo.txt` como modelo (o `servidores.txt` real fica fora do Git).
- `-AD`: pesquisa no Active Directory todos os Windows Server ativos.
- `-Credencial (Get-Credential)`: usa outra conta nas conexões remotas.
- `-Saida C:\Relatorios`: pasta onde salvar o relatório (padrão: a pasta do script).

Nesse modo o código vai por WinRM como bloco de comandos, então **não precisa copiar o script nem alterar a política de execução em cada servidor**.

### Direto no PowerShell

```powershell
powershell -ExecutionPolicy Bypass -File .\Verificar-NemesIIS.ps1 -Servidores SRV1,SRV2
```

Ou, só para a sessão atual:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
Unblock-File .\Verificar-NemesIIS.ps1
.\Verificar-NemesIIS.ps1
```

> Não altere a política de execução da máquina inteira (`-Scope LocalMachine`).

### Saída

Na tela, um bloco por servidor com cores e, no fim, um resumo. Também gera na pasta de saída:

- `NemesIIS-AAAAMMDD-HHMM.txt` — o mesmo texto da tela;
- `NemesIIS-AAAAMMDD-HHMM.csv` — uma linha por servidor, para planilha.

Os relatórios contêm nomes de servidores e estão no `.gitignore`.

## Entendendo o resultado

| Situação | Cor | Significado | O que fazer |
|---|---|---|---|
| **Protegido** | Verde | .NET na versão corrigida e sem reinício pendente | Nada |
| **Não afetado (sem IIS)** | Verde | Sem IIS, não há porta de entrada por esse caminho | Nada urgente; manter atualizações em dia |
| **Falta reiniciar** | Amarelo | Patch instalado, mas o servidor ainda usa a versão antiga na memória (continua vulnerável) | Reiniciar e rodar de novo |
| **Risco baixo** | Amarelo | IIS sem ASP.NET habilitado e sem Exchange/RD Web/SharePoint, mas .NET desatualizado | Aplicar o KB na próxima janela; se o IIS não é usado, remover |
| **Vulnerável** | Vermelho | IIS + ASP.NET com .NET sem a correção | Instalar o KB indicado, reiniciar, rodar de novo |
| **Vulnerável, sem correção** | Vermelho | Sistema sem patch (ex.: Server 2012/2012 R2) com IIS | Ver abaixo |
| **Não verificado** | Amarelo | Sem acesso remoto ou não foi possível ler a versão do .NET | Rodar localmente no servidor |

### Sem correção disponível

Em ordem de preferência:

1. **Atualizar o sistema**: migrar o site/aplicação para Windows Server 2019, 2022 ou 2025.
2. **Remover o serviço**, se o IIS não for necessário:
   ```powershell
   Stop-Service W3SVC -Force
   Set-Service W3SVC -StartupType Disabled
   ```
   ou remover a função *Web Server (IIS)*.
3. **Enquanto não resolve**: tirar o servidor da internet (sem NAT/DMZ/redirecionamento das portas 80/443), restringir o acesso por firewall e colocar um WAF na frente. Isso reduz o risco, não elimina.

### Se o servidor ficou exposto sem patch

Quem esteve exposto à internet sem patch depois de 08/12/2026 pode já ter sido invadido. Além do patch, avalie:

- girar as `machineKey` do ASP.NET e reiniciar o IIS;
- procurar arquivos suspeitos em `C:\Windows\Temp` e processos filhos do `w3wp.exe`;
- revisar logs do IIS no período.

## Tabela de patches

Chave: build do Windows e família do .NET Framework.

| Sistema | .NET Framework | KB |
|---|---|---|
| Windows Server 2025 / Windows 11 24H2 e 25H2 | 4.8.1 | KB5137282 |
| Windows 11 23H2 | 4.8.1 | KB5137286 |
| Windows Server 2022 | 4.8.1 | KB5137284 |
| Windows Server 2022 | 4.8 | KB5137287 |
| Windows 10 21H2 / 22H2 | 4.8.1 | KB5137285 |
| Windows 10 21H2 / 22H2 | 4.8 | KB5137288 |
| Windows Server 2019 / Windows 10 1809 | 4.8 | KB5137289 |
| Windows Server 2019 / Windows 10 1809 | 4.6.2 a 4.7.2 | KB5137290 |
| Windows Server 2016 / Windows 10 1607 | 4.8 | KB5137295 |
| Windows Server 2016 / Windows 10 1607 | 4.6.2 a 4.7.2 | KB5134786 |
| Windows Server 2012 / 2012 R2 | qualquer | **sem atualização** |

Versão mínima do `System.Web.dll` (pasta `v4.0.30319`) que já contém a correção:

| Família | Versão mínima |
|---|---|
| .NET 4.8.1 | 4.8.9366.0 |
| .NET 4.8 | 4.8.4813.0 |
| .NET 4.6.2 a 4.7.2 | 4.7.4152.0 |

Para builds de Windows fora da tabela (ex.: Windows 11 26H1/26H2), o script avalia pela versão do arquivo e mostra um link de busca genérico no catálogo. Para atualizar a tabela, edite `$TabelaKB` e `$VersaoCorrigida` no início do `.ps1`.

Link de download: `https://www.catalog.update.microsoft.com/Search.aspx?q=KBxxxxxxx`

## Problemas comuns

**"File ... is not digitally signed / cannot be loaded"**
Política de execução do PowerShell bloqueando arquivo baixado. Use o `.bat`, ou `powershell -ExecutionPolicy Bypass -File .\Verificar-NemesIIS.ps1`.

**"Não consegui acessar o servidor" (resultado "Não verificado")**
WinRM desligado, firewall, nome incorreto ou sem permissão. Habilite com `Enable-PSRemoting -Force` no servidor, ou rode o `.bat` localmente nele.

**Acentos estranhos na tela**
Mantenha o `.ps1` em **UTF-8 com BOM** ao editar (o Bloco de Notas e o VS Code permitem escolher a codificação ao salvar).

**Resultado diferente do esperado**
Compare a versão do arquivo manualmente:
```powershell
(Get-Item C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll).VersionInfo.FileVersion
```

## Limitações

- Cobre **somente o CVE-2026-142748**. Falhas relacionadas, corrigidas por atualizações separadas, **não** são verificadas:
  - CVE-2026-145705 (IIS2Bleed, `http.sys`): corrigida pela atualização cumulativa do Windows de dezembro/2026.
  - CVE-2026-105519 (IIS + autenticação Forms): atualização fora de ciclo da Microsoft.
- Não testa a falha por rede (não envia requisições maliciosas ao servidor). A checagem é local, por versão de arquivo.
- A detecção de ASP.NET lê o registro do IIS (`HKLM\SOFTWARE\Microsoft\InetStp\Components`). Se errar, o resultado pode sair como "Risco baixo" em um servidor realmente exposto; servidores com Exchange, RD Web ou SharePoint nunca são rebaixados.
- Aplicações .NET 3.5 (ASP.NET 2.0) têm builds próprios; os KBs da tabela cobrem 3.5 junto com 4.x, mas o script avalia apenas o `System.Web.dll` do .NET 4.x.
- Containers: a atualização do host não corrige o .NET Framework dentro de imagens de container; reconstrua as imagens.
- Os dados de KBs e versões vêm de fontes secundárias (abaixo). O aviso oficial da Microsoft não pôde ser consultado na criação da primeira versão.

## Fontes

- Aviso oficial (confirme aqui): https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
- Palo Alto Unit 42: https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/
- Arctic Wolf: https://arcticwolf.com/resources/blog/nemesiis-cve-2026-142748-unauthenticated-remote-code-execution-in-asp-net-on-net-framework-exploited/
- Pentest-Tools (tabela de KBs): https://pentest-tools.com/network-vulnerability-scanning/nemesiis-scanner-cve-2026-142748
- Acronis: https://www.acronis.com/en/blog/posts/critical-nemesiis-vulnerability-in-iis-and-aspnet-what-you-need-to-know/
- The Hacker News: https://thehackernews.com/2026/12/critical-aspnet-nemesiis-flaw-under.html
- Huntress: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet

## Licença

[MIT](LICENSE) — uso livre, inclusive para modificar e redistribuir. O software é fornecido "como está", sem garantias; a responsabilidade pelo uso e pela interpretação dos resultados é de quem executa.
