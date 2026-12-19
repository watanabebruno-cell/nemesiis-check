<#
.SYNOPSIS
    Verificador rapido da falha NemesIIS (CVE-2026-142748) - ASP.NET / IIS.

.DESCRIPTION
    SOMENTE LE. Nao altera nada nos servidores.
    Para cada servidor mostra: se o IIS/ASP.NET esta presente, se o .NET Framework
    esta corrigido, qual KB aplicar e o link direto do Catalogo do Microsoft Update.
    Se nao existe correcao para o sistema (ex.: Windows Server 2012/2012 R2),
    avisa e sugere atualizar o sistema ou remover/desativar o IIS.

.PARAMETER Servidores
    Lista de servidores. Ex.: -Servidores SRV-APP,SRV-WEB

.PARAMETER ListaServidores
    Arquivo .txt com um servidor por linha (linhas com # sao ignoradas).

.PARAMETER AD
    Busca todos os Windows Server ativos no Active Directory (precisa do modulo ActiveDirectory/RSAT).

.PARAMETER Credencial
    Credencial para acesso remoto (opcional). Ex.: -Credencial (Get-Credential)

.PARAMETER Saida
    Pasta onde salvar o relatorio (TXT e CSV). Padrao: pasta atual.

.EXAMPLE
    .\Verificar-NemesIIS.ps1                      # verifica esta maquina
    .\Verificar-NemesIIS.ps1 -Servidores SRV1,SRV2
    .\Verificar-NemesIIS.ps1 -ListaServidores .\servidores.txt
    .\Verificar-NemesIIS.ps1 -AD

.NOTES
    Requisitos: PowerShell 3.0+ na maquina que executa; nos servidores remotos, WinRM habilitado
    e conta com permissao de administrador. Execute como Administrador.
#>
[CmdletBinding()]
param(
    [string[]]$Servidores,
    [string]$ListaServidores,
    [switch]$AD,
    [System.Management.Automation.PSCredential]$Credencial,
    [string]$Saida = (Get-Location).Path
)

$ErrorActionPreference = 'Continue'

# ----------------------------------------------------------------------------
# DADOS DA FALHA (fontes: Arctic Wolf, Palo Alto Unit 42, Pentest-Tools, Acronis,
# Huntress, Field Effect, The Hacker News - dez/2026). Confira no MSRC antes de
# usar como evidencia formal: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
# ----------------------------------------------------------------------------
$LinkMSRC      = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
$CatalogoBase  = 'https://www.catalog.update.microsoft.com/Search.aspx?q='

# Chave = "build do Windows|familia do .NET"  ->  KB que corrige
#   familia: 481 = .NET 4.8.1 | 48 = .NET 4.8 | 47 = .NET 4.6.2 a 4.7.2
$TabelaKB = @{
    '26100|481' = 'KB5137282'   # Server 2025 / Windows 11 24H2 e 25H2
    '22631|481' = 'KB5137286'   # Windows 11 23H2
    '20348|481' = 'KB5137284'   # Server 2022 com .NET 4.8.1
    '20348|48'  = 'KB5137287'   # Server 2022 com .NET 4.8
    '19045|481' = 'KB5137285'   # Windows 10 22H2
    '19045|48'  = 'KB5137288'
    '19044|481' = 'KB5137285'   # Windows 10 21H2
    '19044|48'  = 'KB5137288'
    '17763|48'  = 'KB5137289'   # Server 2019 / Windows 10 1809 com .NET 4.8
    '17763|47'  = 'KB5137290'   # Server 2019 / Windows 10 1809 com .NET 4.7.2
    '14393|48'  = 'KB5137295'   # Server 2016 / Windows 10 1607 com .NET 4.8
    '14393|47'  = 'KB5134786'   # Server 2016 / Windows 10 1607 com .NET 4.6.2 a 4.7.2
}
# Versao minima do System.Web.dll (v4.0.30319) que ja contem a correcao
$VersaoCorrigida = @{
    '481' = '4.8.9366.0'
    '48'  = '4.8.4813.0'
    '47'  = '4.7.4152.0'
}
$TodasKBs = @($TabelaKB.Values | Sort-Object -Unique)

# ----------------------------------------------------------------------------
# COLETOR (roda na maquina verificada; so le informacoes)
# ----------------------------------------------------------------------------
$Coletor = {
    param($kbs)

    $os = Get-WmiObject Win32_OperatingSystem

    # Versao do .NET Framework 4.x (numero "Release")
    $rel = 0
    try {
        $rel = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release
    } catch { }

    # System.Web.dll do .NET 4.x (32 e 64 bits): fica com a MENOR versao encontrada
    $versoes = @()
    foreach ($sub in @('Framework64\v4.0.30319', 'Framework\v4.0.30319')) {
        $p = Join-Path $env:windir ("Microsoft.NET\" + $sub + "\System.Web.dll")
        if (Test-Path $p) {
            $vi = (Get-Item $p).VersionInfo
            $versoes += [version]('{0}.{1}.{2}.{3}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart)
        }
    }
    $sw4 = $null
    if ($versoes.Count -gt 0) { $sw4 = (($versoes | Sort-Object)[0]).ToString() }

    # IIS e ASP.NET
    $inet = $null
    try { $inet = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction Stop } catch { }
    $svc = Get-WmiObject Win32_Service -Filter "Name='W3SVC'" -ErrorAction SilentlyContinue
    $iisInstalado = ([bool]$inet) -or ([bool]$svc)

    $asp = $null
    $comp = $null
    try { $comp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components' -ErrorAction Stop } catch { }
    if ($iisInstalado -and $comp) {
        $asp = $false
        if (($comp.ASPNET -eq 1) -or ($comp.ASPNET45 -eq 1)) { $asp = $true }
    }

    # Aplicacoes que usam ASP.NET e costumam estar expostas
    $apps = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\ExchangeServer') { $apps += 'Exchange' }
    if (Test-Path (Join-Path $env:windir 'Web\RDWeb')) { $apps += 'RD Web Access' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions') { $apps += 'SharePoint' }

    # Reinicio pendente?
    $pend = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
            (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')

    # Quais KBs da lista ja estao instaladas
    $hf = @()
    try {
        $hf = @(Get-HotFix -ErrorAction Stop | Where-Object { $kbs -contains $_.HotFixID } |
                ForEach-Object { New-Object PSObject -Property @{ ID = $_.HotFixID; Em = $_.InstalledOn } })
    } catch { }

    $estadoIIS = '(servico W3SVC nao existe)'
    if ($svc) { $estadoIIS = ('{0} / inicio {1}' -f $svc.State, $svc.StartMode) }

    New-Object PSObject -Property @{
        Servidor       = $env:COMPUTERNAME
        SO             = ([string]$os.Caption).Trim()
        OSBuild        = [int]$os.BuildNumber
        UltimoBoot     = $os.ConvertToDateTime($os.LastBootUpTime)
        NetRelease     = $rel
        SystemWeb4     = $sw4
        IISInstalado   = $iisInstalado
        IISEstado      = $estadoIIS
        IISRodando     = [bool]($svc -and $svc.State -eq 'Running')
        ASPNET         = $asp
        Apps           = $apps
        RebootPendente = $pend
        HotFixes       = $hf
    }
}

# ----------------------------------------------------------------------------
# FUNCOES DE AVALIACAO
# ----------------------------------------------------------------------------
function Get-FamiliaNet([int]$release) {
    if     ($release -ge 533320) { return '481' }
    elseif ($release -ge 528040) { return '48'  }
    elseif ($release -ge 394802) { return '47'  }
    else                         { return 'old' }
}

function Get-NomeFamilia([string]$f) {
    switch ($f) {
        '481'  { '.NET Framework 4.8.1' }
        '48'   { '.NET Framework 4.8' }
        '47'   { '.NET Framework 4.6.2 a 4.7.2' }
        default { '.NET Framework anterior a 4.6.2' }
    }
}

function Avaliar($d) {
    $build = [int]$d.OSBuild
    $fam   = Get-FamiliaNet ([int]$d.NetRelease)
    $kb    = $null
    if ($TabelaKB.ContainsKey("$build|$fam")) { $kb = $TabelaKB["$build|$fam"] }

    $fixVer = $null
    if ($VersaoCorrigida.ContainsKey($fam)) { $fixVer = [version]$VersaoCorrigida[$fam] }
    $swVer = $null
    if ($d.SystemWeb4) { try { $swVer = [version]$d.SystemWeb4 } catch { } }

    $apps = @($d.Apps)
    $linkKB = $null
    if ($kb) { $linkKB = $CatalogoBase + $kb }
    else     { $linkKB = $CatalogoBase + [uri]::EscapeDataString('2026-12 .NET Framework') }

    $status = ''; $titulo = ''; $explica = ''; $acao = ''; $cor = 'White'

    # Servidor com sistema/.NET sem correcao da Microsoft
    $semCorrecao = ($build -lt 14393) -or ($fam -eq 'old')

    if (-not $d.IISInstalado) {
        $status = 'SEM_IIS'; $cor = 'Green'
        $titulo = 'NAO AFETADO (este servidor nao tem IIS)'
        $explica = 'A falha NemesIIS e explorada pelo IIS/ASP.NET. Sem o IIS instalado, nao ha porta de entrada por esse caminho.'
        $acao = 'Nenhuma acao urgente. Mantenha o Windows Update em dia na rotina normal.'
        if ($swVer -and $fixVer -and $swVer -lt $fixVer -and -not $semCorrecao) {
            $acao = 'Nenhuma acao urgente. O .NET esta desatualizado: aplique ' + $kb + ' na proxima janela de manutencao.'
        }
    }
    elseif ($semCorrecao) {
        $status = 'SEM_CORRECAO'; $cor = 'Red'
        $titulo = 'VULNERAVEL - A FALHA EXISTE E NAO HA CORRECAO PARA ESTE SISTEMA'
        $explica = 'Este servidor tem IIS e roda um sistema/.NET para o qual a Microsoft nao publicou patch (Windows Server 2012/2012 R2 ou anterior). Qualquer pessoa na rede (ou na internet, se o site estiver publicado) pode tentar executar codigo no servidor sem senha. A falha ja esta sendo explorada em massa.'
        $acao = "Escolha UMA das saidas, na ordem de preferencia:`n" +
                "   1) ATUALIZAR O SISTEMA: migrar o site/aplicacao para Windows Server 2019, 2022 ou 2025 (ja tem patch).`n" +
                "   2) REMOVER O SERVICO: se o IIS nao e necessario, desative agora:`n" +
                "        Stop-Service W3SVC -Force ; Set-Service W3SVC -StartupType Disabled`n" +
                "      (ou remova a funcao 'Web Server (IIS)' no Gerenciador do Servidor).`n" +
                "   3) ENQUANTO NAO RESOLVE: tire o servidor da internet (sem NAT/DMZ/redirecionamento de porta 80/443),`n" +
                "      libere acesso so para IPs necessarios no firewall e coloque um WAF na frente. Isso reduz o risco, nao elimina."
        $kb = $null; $linkKB = $null
    }
    elseif ($swVer -eq $null) {
        $status = 'ERRO'; $cor = 'DarkYellow'
        $titulo = 'NAO CONSEGUI LER A VERSAO DO .NET (verifique manualmente)'
        $explica = 'O arquivo System.Web.dll do .NET 4.x nao foi encontrado ou nao pode ser lido.'
        $acao = 'Confira manualmente a versao de C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll e compare com ' + $fixVer + '.'
    }
    elseif ($fixVer -and $swVer -ge $fixVer) {
        # Arquivo ja corrigido. Falta so garantir o reinicio.
        $reiniciar = [bool]$d.RebootPendente
        if ($kb) {
            foreach ($h in @($d.HotFixes)) {
                if ($h.ID -eq $kb -and $h.Em) {
                    try { if (([datetime]$h.Em).Date -gt ([datetime]$d.UltimoBoot).Date) { $reiniciar = $true } } catch { }
                }
            }
        }
        if ($reiniciar) {
            $status = 'REINICIAR'; $cor = 'Yellow'
            $titulo = 'CORRIGIDO, MAS FALTA REINICIAR O SERVIDOR'
            $explica = 'O patch ja esta instalado, porem o servidor so fica protegido depois de reiniciar (a versao antiga continua carregada na memoria).'
            $acao = 'Agende o reinicio do servidor. Depois rode este verificador de novo.'
        }
        else {
            $status = 'PROTEGIDO'; $cor = 'Green'
            $titulo = 'PROTEGIDO - patch aplicado'
            $explica = 'O .NET Framework esta na versao corrigida e nao ha reinicio pendente.'
            $acao = 'Nenhuma acao necessaria para esta falha.'
            $kb = $null; $linkKB = $null
        }
    }
    else {
        # Arquivo desatualizado
        $instalada = $false
        foreach ($h in @($d.HotFixes)) { if ($kb -and $h.ID -eq $kb) { $instalada = $true } }
        if ($instalada) {
            $status = 'REINICIAR'; $cor = 'Yellow'
            $titulo = 'PATCH INSTALADO, MAS FALTA REINICIAR (ainda vulneravel)'
            $explica = "O $kb esta instalado, mas o servidor ainda usa o arquivo antigo. Enquanto nao reiniciar, continua vulneravel."
            $acao = 'Reinicie o servidor o quanto antes e rode este verificador de novo.'
        }
        elseif (($d.ASPNET -eq $false) -and ($apps.Count -eq 0)) {
            $status = 'BAIXO'; $cor = 'Yellow'
            $titulo = 'RISCO BAIXO - IIS sem ASP.NET, mas o .NET esta desatualizado'
            $explica = 'O IIS esta instalado, mas o recurso ASP.NET nao aparece habilitado, entao a falha provavelmente nao e explorável. O .NET, porem, esta sem o patch.'
            $acao = 'Aplique o ' + $kb + ' na proxima janela. Se o IIS nao e usado, melhor remover a funcao.'
        }
        else {
            $status = 'VULNERAVEL'; $cor = 'Red'
            $titulo = 'VULNERAVEL - APLIQUE O PATCH AGORA'
            $explica = 'Este servidor tem IIS com ASP.NET e o .NET Framework esta SEM a correcao. Um unico pedido HTTP pode permitir execucao de codigo sem senha. A falha esta sendo explorada em massa.'
            if ($kb) { $acao = "1) Baixe e instale o $kb (link abaixo).`n   2) REINICIE o servidor (obrigatorio).`n   3) Rode este verificador de novo para confirmar." }
            else     { $acao = "1) Instale a atualizacao cumulativa do .NET Framework de dezembro/2026 para este Windows (use o link de busca abaixo).`n   2) REINICIE o servidor.`n   3) Rode este verificador de novo." }
        }
    }

    # Observacoes extras
    $notas = @()
    if ($d.IISInstalado -and -not $d.IISRodando) {
        $notas += 'O servico do IIS (W3SVC) esta PARADO/desabilitado: hoje nao atende ataques, mas fica exposto se for iniciado.'
    }
    if ($apps.Count -gt 0) {
        $notas += ('Usa ASP.NET em: ' + ($apps -join ', ') + ' (alvos frequentes dos ataques - prioridade alta).')
    }

    New-Object PSObject -Property @{
        Servidor   = $d.Servidor
        SO         = $d.SO
        Build      = $build
        DotNet     = (Get-NomeFamilia $fam)
        SystemWeb  = $d.SystemWeb4
        Esperada   = $(if ($fixVer -and -not $semCorrecao) { $fixVer.ToString() } else { '(sem correcao)' })
        IIS        = $d.IISEstado
        ASPNET     = $(if ($d.ASPNET -eq $true) { 'Sim' } elseif ($d.ASPNET -eq $false) { 'Nao' } else { '?' })
        UltimoBoot = $d.UltimoBoot
        Status     = $status
        Cor        = $cor
        Titulo     = $titulo
        Explica    = $explica
        Acao       = $acao
        KB         = $kb
        Link       = $linkKB
        Notas      = $notas
    }
}

# ----------------------------------------------------------------------------
# SAIDA (console + arquivo)
# ----------------------------------------------------------------------------
$script:Relatorio = New-Object System.Collections.ArrayList
function Linha([string]$texto = '', [string]$cor = 'Gray') {
    Write-Host $texto -ForegroundColor $cor
    [void]$script:Relatorio.Add($texto)
}

function Mostrar($r) {
    Linha ''
    Linha ('=' * 78) 'DarkGray'
    Linha ('  SERVIDOR: ' + $r.Servidor) 'Cyan'
    Linha ('=' * 78) 'DarkGray'
    if ($r.SO) {
        Linha ('  Sistema   : {0} (build {1})' -f $r.SO, $r.Build)
        Linha ('  .NET      : {0}   |   System.Web.dll: {1}  (corrigida a partir de: {2})' -f $r.DotNet, $r.SystemWeb, $r.Esperada)
        Linha ('  IIS       : {0}   |   ASP.NET habilitado: {1}' -f $r.IIS, $r.ASPNET)
        Linha ('  Ligado desde: {0}' -f $r.UltimoBoot)
    }
    Linha ''
    Linha ('  RESULTADO: ' + $r.Titulo) $r.Cor
    Linha ''
    Linha ('  O que significa:') 'White'
    Linha ('    ' + $r.Explica)
    foreach ($n in @($r.Notas)) { Linha ('    * ' + $n) 'Yellow' }
    Linha ''
    Linha ('  O que fazer:') 'White'
    Linha ('    ' + $r.Acao)
    if ($r.KB) {
        Linha ''
        Linha ('  Patch a aplicar : ' + $r.KB) 'White'
    }
    if ($r.Link) {
        Linha ('  Catalogo Microsoft Update (download direto):') 'White'
        Linha ('    ' + $r.Link) 'Cyan'
    }
}

# ----------------------------------------------------------------------------
# EXECUCAO
# ----------------------------------------------------------------------------
Write-Host ''
Write-Host '  VERIFICADOR NemesIIS  (CVE-2026-142748 - ASP.NET / IIS)' -ForegroundColor Cyan
Write-Host '  Somente leitura: nenhuma alteracao e feita nos servidores.' -ForegroundColor DarkGray

# Monta a lista de alvos
$alvos = @()
if ($Servidores)      { $alvos += $Servidores }
if ($ListaServidores) {
    if (Test-Path $ListaServidores) {
        $alvos += Get-Content $ListaServidores | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') }
    } else {
        Write-Host ("  Arquivo nao encontrado: " + $ListaServidores) -ForegroundColor Red
        exit 1
    }
}
if ($AD) {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $alvos += Get-ADComputer -Filter { OperatingSystem -like '*Server*' -and Enabled -eq $true } |
                  Select-Object -ExpandProperty DNSHostName | Where-Object { $_ }
    } catch {
        Write-Host '  Nao consegui consultar o AD (modulo ActiveDirectory/RSAT ausente ou sem permissao).' -ForegroundColor Red
        exit 1
    }
}
$alvos = @($alvos | Where-Object { $_ } | Sort-Object -Unique)
$local = ($alvos.Count -eq 0)

$ehAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $ehAdmin -and $local) {
    Write-Host '  ATENCAO: execute como Administrador para a leitura completa.' -ForegroundColor Yellow
}

$brutos = @()
$falhas = @()

if ($local) {
    Write-Host '  Verificando esta maquina...' -ForegroundColor DarkGray
    $brutos = @(& $Coletor $TodasKBs)
}
else {
    Write-Host ("  Verificando {0} servidor(es)..." -f $alvos.Count) -ForegroundColor DarkGray
    $icp = @{
        ComputerName  = $alvos
        ScriptBlock   = $Coletor
        ArgumentList  = (, $TodasKBs)
        ErrorAction   = 'SilentlyContinue'
        ErrorVariable = 'errosRemotos'
    }
    if ($Credencial) { $icp.Credential = $Credencial }
    $brutos = @(Invoke-Command @icp)
    $responderam = @($brutos | ForEach-Object { $_.PSComputerName })
    foreach ($a in $alvos) {
        if ($responderam -notcontains $a) {
            $motivo = 'sem resposta (WinRM desligado, firewall, nome incorreto ou sem permissao)'
            foreach ($e in @($errosRemotos)) {
                if ($e.TargetObject -and ([string]$e.TargetObject).ToLower() -eq $a.ToLower()) {
                    $motivo = ($e.Exception.Message -split "`n")[0]
                }
            }
            $falhas += (New-Object PSObject -Property @{ Servidor = $a; Motivo = $motivo })
        }
    }
}

$resultados = @()
foreach ($b in $brutos) {
    if ($b.PSComputerName -and -not $local) { $b.Servidor = $b.PSComputerName }
    $r = Avaliar $b
    $resultados += $r
    Mostrar $r
}
foreach ($f in $falhas) {
    $r = New-Object PSObject -Property @{
        Servidor = $f.Servidor; SO = $null; Build = $null; DotNet = $null; SystemWeb = $null; Esperada = $null
        IIS = $null; ASPNET = $null; UltimoBoot = $null; Status = 'SEM_ACESSO'; Cor = 'DarkYellow'
        Titulo  = 'NAO CONSEGUI ACESSAR O SERVIDOR (nao foi verificado!)'
        Explica = 'Motivo: ' + $f.Motivo
        Acao    = 'Rode o script localmente neste servidor (Verificar-NemesIIS.bat) ou habilite o WinRM: Enable-PSRemoting -Force'
        KB = $null; Link = $null; Notas = @()
    }
    $resultados += $r
    Mostrar $r
}

# Resumo
Linha ''
Linha ('=' * 78) 'DarkGray'
Linha '  RESUMO' 'Cyan'
Linha ('=' * 78) 'DarkGray'
$ordem = @{ 'SEM_CORRECAO' = 0; 'VULNERAVEL' = 1; 'REINICIAR' = 2; 'BAIXO' = 3; 'SEM_ACESSO' = 4; 'ERRO' = 5; 'SEM_IIS' = 6; 'PROTEGIDO' = 7 }
$tabela = $resultados | Sort-Object { $ordem[$_.Status] }, Servidor |
          Format-Table -AutoSize @{ n = 'Servidor'; e = { $_.Servidor } },
                                   @{ n = 'Situacao'; e = { $_.Status } },
                                   @{ n = 'Patch'; e = { $_.KB } },
                                   @{ n = 'Sistema'; e = { $_.SO } } | Out-String -Width 200
foreach ($l in ($tabela -split "`r?`n")) { if ($l.Trim()) { Linha ('  ' + $l) } }

$qVul  = @($resultados | Where-Object { $_.Status -eq 'VULNERAVEL' }).Count
$qSem  = @($resultados | Where-Object { $_.Status -eq 'SEM_CORRECAO' }).Count
$qRei  = @($resultados | Where-Object { $_.Status -eq 'REINICIAR' }).Count
$qOk   = @($resultados | Where-Object { $_.Status -eq 'PROTEGIDO' -or $_.Status -eq 'SEM_IIS' }).Count
$qNao  = @($resultados | Where-Object { $_.Status -eq 'SEM_ACESSO' -or $_.Status -eq 'ERRO' }).Count
Linha ''
Linha ("  Vulneraveis (aplicar patch) : {0}" -f $qVul)  $(if ($qVul) { 'Red' } else { 'Green' })
Linha ("  Vulneraveis SEM correcao    : {0}" -f $qSem)  $(if ($qSem) { 'Red' } else { 'Green' })
Linha ("  Falta reiniciar             : {0}" -f $qRei)  $(if ($qRei) { 'Yellow' } else { 'Green' })
Linha ("  Protegidos / sem IIS        : {0}" -f $qOk)   'Green'
Linha ("  Nao verificados             : {0}" -f $qNao)  $(if ($qNao) { 'Yellow' } else { 'Green' })
Linha ''
Linha '  Observacoes:' 'White'
Linha '   - Este verificador cobre SOMENTE o CVE-2026-142748 (NemesIIS, .NET Framework/ASP.NET).'
Linha '   - Falhas relacionadas, tratadas por atualizacoes separadas, NAO sao checadas aqui:'
Linha '       CVE-2026-145705 (IIS2Bleed, http.sys) -> atualizacao cumulativa do Windows de dez/2026'
Linha '       CVE-2026-105519 (IIS + autenticacao Forms) -> atualizacao fora de ciclo da Microsoft'
Linha '   - Servidor que ficou exposto a internet sem patch apos 08/12/2026 pode ja ter sido invadido:'
Linha '     alem do patch, avalie girar as machineKey do ASP.NET e procurar arquivos suspeitos em C:\Windows\Temp.'
Linha ('   - Confirme KBs e versoes no aviso oficial: ' + $LinkMSRC)

# Salva relatorio
try {
    if (-not (Test-Path $Saida)) { New-Item -ItemType Directory -Path $Saida -Force | Out-Null }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmm'
    $txt = Join-Path $Saida ("NemesIIS-" + $stamp + ".txt")
    $csv = Join-Path $Saida ("NemesIIS-" + $stamp + ".csv")
    $script:Relatorio | Out-File -FilePath $txt -Encoding UTF8
    $resultados | Select-Object Servidor, Status, Titulo, SO, Build, DotNet, SystemWeb, Esperada, IIS, ASPNET, KB, Link |
        Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8
    Write-Host ''
    Write-Host ('  Relatorio salvo em: ' + $txt) -ForegroundColor DarkGray
    Write-Host ('                      ' + $csv) -ForegroundColor DarkGray
} catch {
    Write-Host ('  Nao consegui salvar o relatorio: ' + $_.Exception.Message) -ForegroundColor Yellow
}
Write-Host ''
