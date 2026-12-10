# IP Tray Manager - version PowerShell (aucune installation requise)
# Icône dans la zone de notification pour appliquer rapidement des profils IP.

param([switch]$Elevated)

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$AppName      = 'IP Tray Manager'
$ScriptPath   = $PSCommandPath
$AppDir       = Join-Path $env:APPDATA 'IPTrayManager'
$ProfilesFile = Join-Path $AppDir 'profiles.json'
$LogFile      = Join-Path $AppDir 'ip_tray_manager.log'
$LastOkFile   = Join-Path $AppDir 'last_ok_profile.txt'
$TargetFile   = Join-Path $AppDir 'carte.txt'
$TaskName     = 'IPTrayManager'
$VendorFile   = Join-Path (Split-Path $ScriptPath) 'fabricants.txt'   # liste des fabricants (début de MAC)
$ManufUrl     = 'https://www.wireshark.org/download/automated/data/manuf'
$Utf8NoBom    = New-Object System.Text.UTF8Encoding($false)

if (-not (Test-Path $AppDir)) { New-Item -ItemType Directory -Path $AppDir | Out-Null }

# ================================================================ utilitaires

function Write-Log([string]$Message) {
    try {
        $line = '{0:yyyy-MM-dd HH:mm:ss}  {1}' -f (Get-Date), $Message.TrimEnd()
        [IO.File]::AppendAllText($LogFile, $line + "`r`n", $Utf8NoBom)
    } catch {}
}

function Show-Message([string]$Text, [string]$Icon = 'Information') {
    [void][Windows.Forms.MessageBox]::Show($Text, $AppName, 'OK', $Icon)
}

function Show-Balloon([string]$Text, [string]$Icon = 'Info') {
    if ($script:Tray) { $script:Tray.ShowBalloonTip(3000, $AppName, $Text, $Icon) }
}

# ================================================================ droits admin

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if ($Elevated) {
        Write-Log 'STOP : relance admin déjà tentée, toujours pas administrateur.'
        Show-Message "Droits administrateur non obtenus.`n`nChanger l'adresse IP nécessite les droits admin." 'Error'
        exit 1
    }
    try {
        Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList `
            "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$ScriptPath`" -Elevated"
    } catch {
        Write-Log "Relance admin refusée : $_"
        Show-Message "Impossible d'obtenir les droits administrateur (UAC refusé ?).`n`n$_" 'Error'
    }
    exit
}

# Une seule instance à la fois
$script:Mutex = New-Object Threading.Mutex($false, 'Local\IPTrayManager_PS')
if (-not $script:Mutex.WaitOne(0)) {
    Show-Message "$AppName est déjà lancé (icône près de l'horloge)."
    exit
}

Write-Log '=============================='
Write-Log "Démarrage $AppName (PowerShell $($PSVersionTable.PSVersion))"

# Identité propre dans la barre des tâches : sans ça, Windows regroupe les fenêtres sous l'icône
# de PowerShell. Avec un identifiant dédié, il affiche l'icône des fenêtres (le logo).
try {
    Add-Type -Namespace IPTM -Name Shell -MemberDefinition `
        '[DllImport("shell32.dll", CharSet = CharSet.Unicode)] public static extern int SetCurrentProcessExplicitAppUserModelID(string id);'
    [void][IPTM.Shell]::SetCurrentProcessExplicitAppUserModelID('IPTrayManager.App')
} catch { Write-Log "AppUserModelID non défini : $_" }

# ================================================================ adresses IP

function Test-IPv4([string]$s) {
    $s -match '^\d{1,3}(\.\d{1,3}){3}$' -and [Net.IPAddress]::TryParse($s, [ref]$null)
}

# Accepte "255.255.255.0", "24" ou "/24"
function ConvertTo-Mask([string]$m) {
    $m = "$m".Trim().TrimStart('/')
    if ($m -match '^\d{1,2}$' -and [int]$m -le 32) {
        $bin = ('1' * [int]$m).PadRight(32, '0')
        return (0..3 | ForEach-Object { [Convert]::ToInt32($bin.Substring($_ * 8, 8), 2) }) -join '.'
    }
    return $m
}

function ConvertTo-IntIp([string]$Ip) {
    $b = ([Net.IPAddress]$Ip).GetAddressBytes()
    [int64]$b[0] * 16777216 + [int64]$b[1] * 65536 + [int64]$b[2] * 256 + [int64]$b[3]
}

function ConvertFrom-IntIp([int64]$n) {
    '{0}.{1}.{2}.{3}' -f (($n -shr 24) -band 255), (($n -shr 16) -band 255), (($n -shr 8) -band 255), ($n -band 255)
}

function ConvertTo-Prefix([string]$Mask) {
    ([Convert]::ToString((ConvertTo-IntIp $Mask), 2) -replace '0', '').Length
}

# "192.168.0.50/24; 10.0.0.5" -> liste d'objets {Ip, Mask} (masque /24 par défaut)
function ConvertFrom-IpList([string]$Text) {
    $items = @()
    foreach ($part in ("$Text" -split '[;,\s]+' | Where-Object { $_ })) {
        $ip, $mask = $part -split '/', 2
        $mask = if ($mask) { ConvertTo-Mask $mask } else { '255.255.255.0' }
        if (-not (Test-IPv4 $ip) -or -not (Test-IPv4 $mask)) {
            return [pscustomobject]@{ Items = @(); Error = "IP supplémentaire invalide : « $part »" }
        }
        $items += [pscustomobject]@{ Ip = $ip; Mask = $mask }
    }
    [pscustomobject]@{ Items = $items; Error = $null }
}

# ================================================================ cartes réseau

function Get-Adapters {
    $types = 'Ethernet', 'Wireless80211', 'GigabitEthernet'
    [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object { $types -contains "$($_.NetworkInterfaceType)" } |
        Sort-Object @{ Expression = {
            if ($_.Name -match 'vEthernet|VirtualBox|VMware|Bluetooth|Loopback') { 2 }
            elseif ("$($_.NetworkInterfaceType)" -eq 'Wireless80211') { 1 }
            else { 0 } } }, Name
}

function Get-AdapterNames { @(Get-Adapters | ForEach-Object { $_.Name }) }

function Get-NicByName([string]$Name) { Get-Adapters | Where-Object { $_.Name -eq $Name } | Select-Object -First 1 }

# Cartes proposées dans les listes déroulantes : seulement celles connectées (hors Bluetooth/virtuelles),
# plus la carte actuellement choisie pour qu'elle ne disparaisse pas quand on débranche le câble
function Get-AvailableAdapterNames {
    $up = @(Get-Adapters | Where-Object {
        "$($_.OperationalStatus)" -eq 'Up' -and $_.Name -notmatch 'vEthernet|VirtualBox|VMware|Bluetooth|Loopback'
    } | ForEach-Object { $_.Name })
    $all = Get-AdapterNames
    if ($script:Target -and $all -contains $script:Target -and $up -notcontains $script:Target) { $up = @($script:Target) + $up }
    if (-not $up.Count) { return $all }   # rien de connecté : on montre tout
    return $up
}

# Carte sur laquelle portent toutes les actions (choisie dans la liste déroulante, mémorisée)
function Get-TargetAdapter {
    $saved = if (Test-Path $TargetFile) { ([IO.File]::ReadAllText($TargetFile)).Trim() } else { '' }
    if ($saved -and (Get-AdapterNames) -contains $saved) { return $saved }
    return @(Get-AvailableAdapterNames)[0]
}

function Set-TargetAdapter([string]$Name) {
    if (-not $Name -or $Name -eq $script:Target) { return }
    $script:Target = $Name
    [IO.File]::WriteAllText($TargetFile, $Name, $Utf8NoBom)
    # Synchronise les listes déroulantes des fenêtres ouvertes
    $q = $script:QuickUi
    if ($q -and -not $q.Form.IsDisposed -and $q.Adapter.SelectedItem -ne $Name) { $q.Adapter.SelectedItem = $Name }
    # Fenêtre de scan : carte, rappel de la config et plage proposée
    $s = $script:Scan
    if ($s -and -not $s.Form.IsDisposed) {
        if ($s.Adapter.SelectedItem -ne $Name) {
            if (-not $s.Adapter.Items.Contains($Name)) { [void]$s.Adapter.Items.Add($Name) }
            $s.Adapter.SelectedItem = $Name
        }
        Update-ScanInfo
        $r = Get-AdapterRange $Name
        $s.From.Text = $r[0]; $s.To.Text = $r[1]
    }
}

function New-AdapterCombo($Parent, $X, $Y, $W) {
    $c = New-Object Windows.Forms.ComboBox
    $c.Location = New-Object Drawing.Point($X, $Y); $c.Width = $W; $c.DropDownStyle = 'DropDownList'
    foreach ($n in Get-AvailableAdapterNames) { [void]$c.Items.Add($n) }
    $c.SelectedItem = $script:Target
    $Parent.Controls.Add($c)
    $c
}

# Configuration IPv4 *enregistrée* de la carte (lue dans le registre : fonctionne même câble débranché)
function Get-AdapterRegConfig($Nic) {
    $k = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($Nic.Id)"
    $r = Get-ItemProperty $k -ErrorAction SilentlyContinue
    $dhcp = ([int]$r.EnableDHCP) -eq 1
    $addrs = @()
    if (-not $dhcp) {
        $ips = @($r.IPAddress); $masks = @($r.SubnetMask)
        for ($i = 0; $i -lt $ips.Count; $i++) {
            if ($ips[$i] -and $ips[$i] -ne '0.0.0.0') { $addrs += [pscustomobject]@{ Ip = $ips[$i]; Mask = $masks[$i] } }
        }
    }
    $gw = @($r.DefaultGateway | Where-Object { $_ }) | Select-Object -First 1
    $dns = @("$($r.NameServer)" -split '[ ,;]+' | Where-Object { $_ })
    [pscustomobject]@{
        Adapter   = $Nic.Name
        Dhcp      = $dhcp
        Addresses = $addrs
        Gateway   = "$gw"
        DnsMode   = $(if ($dns.Count) { 'static' } elseif ($dhcp) { 'dhcp' } else { 'static' })
        Dns       = $dns
    }
}

function Get-LiveIPv4($Nic) {
    @($Nic.GetIPProperties().UnicastAddresses |
        Where-Object { "$($_.Address.AddressFamily)" -eq 'InterNetwork' } |
        ForEach-Object { [pscustomobject]@{ Ip = "$($_.Address)"; Prefix = $_.PrefixLength } })
}

# IP actuelle d'une carte, ex. "192.168.1.254/24" ou "câble débranché" (le mode est affiché à part)
function Get-AdapterState($Nic) {
    if (-not $Nic) { return 'carte introuvable' }
    if ("$($Nic.OperationalStatus)" -ne 'Up') {
        $why = if ("$($Nic.NetworkInterfaceType)" -eq 'Wireless80211') { 'non connectée' } else { 'câble débranché' }
        $c = Get-AdapterRegConfig $Nic
        if (-not $c.Dhcp -and @($c.Addresses).Count) { return "$($c.Addresses[0].Ip)/$(ConvertTo-Prefix $c.Addresses[0].Mask) ($why)" }
        return $why
    }
    $ips = @(Get-LiveIPv4 $Nic)
    if ($ips.Count) { return ($ips | ForEach-Object { "$($_.Ip)/$($_.Prefix)" }) -join ', ' }
    return "pas d'adresse IPv4"
}

# ================================================================ commandes netsh

function Get-ConfigCommands($C) {
    $a = $C.Adapter
    $cmds = @()
    $addrs = @($C.Addresses)
    if ($C.Dhcp) {
        $cmds += , @('interface', 'ipv4', 'set', 'address', "name=$a", 'source=dhcp')
    } elseif ($addrs.Count) {
        $first = @('interface', 'ipv4', 'set', 'address', "name=$a", 'source=static', "addr=$($addrs[0].Ip)", "mask=$($addrs[0].Mask)")
        if ($C.Gateway) { $first += @("gateway=$($C.Gateway)", 'gwmetric=1') } else { $first += 'gateway=none' }
        $cmds += , $first
        foreach ($x in ($addrs | Select-Object -Skip 1)) {
            $cmds += , @('interface', 'ipv4', 'add', 'address', "name=$a", "addr=$($x.Ip)", "mask=$($x.Mask)")
        }
    }
    $dns = @($C.Dns | Where-Object { $_ })
    switch ($C.DnsMode) {
        'dhcp' { $cmds += , @('interface', 'ipv4', 'set', 'dnsservers', "name=$a", 'source=dhcp') }
        'static' {
            if (-not $dns.Count) {
                $cmds += , @('interface', 'ipv4', 'set', 'dnsservers', "name=$a", 'source=static', 'addr=none')
            } else {
                $cmds += , @('interface', 'ipv4', 'set', 'dnsservers', "name=$a", 'source=static', "addr=$($dns[0])", 'register=primary', 'validate=no')
                for ($i = 1; $i -lt $dns.Count; $i++) {
                    $cmds += , @('interface', 'ipv4', 'add', 'dnsservers', "name=$a", "addr=$($dns[$i])", "index=$($i + 1)", 'validate=no')
                }
            }
        }
        # 'keep' : DNS inchangés
    }
    return , $cmds
}

# ================================================================ tâches en arrière-plan (l'interface reste réactive)

# Exécute $Work (texte d'un scriptblock param($a)) dans un runspace séparé,
# puis appelle $OnDone($resultats, $Context, $erreur) sur le fil de l'interface.
function Start-Background([string]$Work, [hashtable]$Arg, [scriptblock]$OnDone, [hashtable]$Context) {
    $ps = [powershell]::Create()
    [void]$ps.AddScript($Work).AddArgument($Arg)
    $st = @{ PS = $ps; Handle = $ps.BeginInvoke(); OnDone = $OnDone; Context = $Context }
    $t = New-Object Windows.Forms.Timer
    $t.Interval = 150
    $t.Tag = $st
    $t.add_Tick({
        $st = $this.Tag
        if (-not $st.Handle.IsCompleted) { return }
        $this.Stop()
        $res = @(); $err = $null
        try { $res = @($st.PS.EndInvoke($st.Handle)) } catch { $err = $_ }
        foreach ($e in $st.PS.Streams.Error) { Write-Log "Arrière-plan : $e" }
        $st.PS.Dispose(); $this.Dispose()
        try { & $st.OnDone $res $st.Context $err }
        catch { Write-Log "Erreur : $_"; Show-Message "Erreur inattendue :`n$_" 'Error' }
    })
    $t.Start()
}

$NetshWork = {
    param($a)
    foreach ($c in $a.Cmds) {
        $out = (& netsh.exe @c 2>&1 | Out-String).Trim()
        $code = $LASTEXITCODE
        $ok = ($code -eq 0) -or ($out -match 'DHCP.*(already|d.j.)')
        [pscustomobject]@{ Cmd = 'netsh ' + ($c -join ' '); Out = $out; Ok = $ok }
        if (-not $ok) { break }
    }
}.ToString()

# Ping avec plusieurs essais : après un changement d'IP la carte peut mettre quelques secondes à répondre
$PingWork = {
    param($a)
    $p = New-Object Net.NetworkInformation.Ping
    for ($i = 1; $i -le 8; $i++) {
        try {
            $r = $p.Send($a.Target, 1000)
            if ("$($r.Status)" -eq 'Success') { return [pscustomobject]@{ Ok = $true; Ms = $r.RoundtripTime; Tries = $i } }
        } catch {}
        Start-Sleep -Milliseconds 800
    }
    [pscustomobject]@{ Ok = $false; Ms = 0; Tries = 8 }
}.ToString()

$ScanWork = {
    param($a)
    $hosts = $a.Hosts
    $sync = $a.Sync   # partagé avec l'interface : IP en cours, nombre testé, nombre trouvé
    $found = @{}
    # File d'attente : 32 pings en parallèle, le suivant part dès qu'un se termine
    $queue = New-Object Collections.Queue
    foreach ($h in $hosts) { $queue.Enqueue($h) }
    $inflight = New-Object Collections.ArrayList
    $done = 0
    while ($queue.Count -or $inflight.Count) {
        while ($queue.Count -and $inflight.Count -lt 32) {
            $ip = $queue.Dequeue()
            [void]$inflight.Add([pscustomobject]@{ Ip = $ip; Task = (New-Object Net.NetworkInformation.Ping).SendPingAsync($ip, 800) })
            $sync.Current = $ip
        }
        Start-Sleep -Milliseconds 40
        foreach ($x in @($inflight)) {
            if (-not $x.Task.IsCompleted) { continue }
            [void]$inflight.Remove($x); $done++
            if ("$($x.Task.Status)" -eq 'RanToCompletion' -and "$($x.Task.Result.Status)" -eq 'Success') {
                $found[$x.Ip] = [pscustomobject]@{ Ip = $x.Ip; Mac = ''; Ping = "$($x.Task.Result.RoundtripTime) ms"; Name = ''; Vendor = '' }
                $sync.Found = $found.Count
            }
        }
        $sync.Done = $done
    }
    $sync.Phase = 'names'
    # Table ARP : trouve aussi les équipements qui bloquent le ping
    $inRange = @{}; foreach ($h in $hosts) { $inRange[$h] = $true }
    try {
        Get-NetNeighbor -InterfaceIndex $a.IfIndex -AddressFamily IPv4 -ErrorAction Stop | ForEach-Object {
            $mac = "$($_.LinkLayerAddress)"
            if (-not $inRange.ContainsKey($_.IPAddress) -or -not $mac -or $mac -match '^(00-){5}00$|^(FF-){5}FF$') { return }
            if ($found.ContainsKey($_.IPAddress)) { $found[$_.IPAddress].Mac = $mac }
            elseif ("$($_.State)" -in 'Reachable', 'Delay', 'Probe', 'Stale') {
                $found[$_.IPAddress] = [pscustomobject]@{ Ip = $_.IPAddress; Mac = $mac; Ping = 'non (ARP)'; Name = ''; Vendor = '' }
            }
        }
    } catch {}
    # Noms DNS (au mieux, 3 s max)
    $list = @($found.Values)
    $dns = foreach ($x in $list) { [Net.Dns]::GetHostEntryAsync($x.Ip) }
    if ($list.Count) { try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]$dns, 3000) } catch {} }
    for ($i = 0; $i -lt $list.Count; $i++) {
        $t = @($dns)[$i]
        if ("$($t.Status)" -eq 'RanToCompletion' -and $t.Result.HostName -ne $list[$i].Ip) { $list[$i].Name = $t.Result.HostName }
    }
    # Fabricant d'après le début de l'adresse MAC (fabricants.txt, chargé une fois puis gardé en mémoire)
    $vend = $a.Vendors
    if ($vend.Count -eq 0 -and $a.VendorFile -and (Test-Path $a.VendorFile)) {
        foreach ($l in [IO.File]::ReadLines($a.VendorFile, [Text.Encoding]::UTF8)) {
            $k = $l.IndexOf("`t")
            if ($k -gt 0) { $vend[$l.Substring(0, $k)] = $l.Substring($k + 1) }
        }
    }
    foreach ($x in $list) {
        # Ce PC n'est pas dans la table ARP : on prend la MAC de la carte
        if (-not $x.Mac -and $a.OwnIps -contains $x.Ip) { $x.Mac = $a.OwnMac }
        $hex = ("$($x.Mac)" -replace '[^0-9A-Fa-f]', '').ToUpper()
        # Blocs IEEE de 36, 28 puis 24 bits : le plus précis gagne
        foreach ($n in 9, 7, 6) {
            if ($hex.Length -ge $n -and $vend.ContainsKey($hex.Substring(0, $n))) { $x.Vendor = $vend[$hex.Substring(0, $n)]; break }
        }
    }
    $list
}.ToString()

# Télécharge la liste des fabricants de Wireshark (format « manuf ») et la convertit en fabricants.txt :
# une ligne par bloc d'adresses, "PREFIXE_HEXA<TAB>Fabricant" (6, 7 ou 9 chiffres selon le bloc 24/28/36 bits)
$VendorUpdateWork = {
    param($a)
    $src = $a.Src
    if (-not $src) {
        $src = [IO.Path]::GetTempFileName()
        Invoke-WebRequest -Uri $a.Url -OutFile $src -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
    }
    $out = New-Object Collections.Generic.List[string]
    foreach ($line in [IO.File]::ReadLines($src, [Text.Encoding]::UTF8)) {
        if (-not $line -or $line[0] -eq '#') { continue }
        $parts = $line.Split("`t")
        if ($parts.Count -lt 2) { continue }
        $prefix = $parts[0].Trim(); $bits = 24
        if ($prefix -match '/(\d+)$') { $bits = [int]$matches[1]; $prefix = $prefix -replace '/\d+$', '' }
        $hex = ($prefix -replace '[^0-9A-Fa-f]', '').ToUpper()
        $n = [int][math]::Floor($bits / 4)
        if ($hex.Length -lt $n) { continue }
        $name = if ($parts.Count -ge 3 -and $parts[2].Trim()) { $parts[2].Trim() } else { $parts[1].Trim() }
        $out.Add($hex.Substring(0, $n) + "`t" + $name)
    }
    if (-not $a.Src) { Remove-Item $src -ErrorAction SilentlyContinue }
    if ($out.Count -lt 1000) { throw "Fichier inattendu : seulement $($out.Count) fabricants lus." }
    $tmp = $a.Dst + '.tmp'
    [IO.File]::WriteAllLines($tmp, $out, (New-Object Text.UTF8Encoding($false)))
    Move-Item -Force $tmp $a.Dst
    $out.Count
}.ToString()

# ================================================================ profils
# Un profil ne stocke pas de carte : il s'applique à la carte choisie dans la liste déroulante.

function New-IPProfile($Src) {
    [pscustomobject][ordered]@{
        name        = "$($Src.name)".Trim()
        mode        = $(if ("$($Src.mode)" -eq 'dhcp') { 'dhcp' } else { 'static' })
        ip          = "$($Src.ip)".Trim()
        mask        = "$($Src.mask)".Trim()
        gateway     = "$($Src.gateway)".Trim()
        dns1        = "$($Src.dns1)".Trim()
        dns2        = "$($Src.dns2)".Trim()
        extra_ips   = "$($Src.extra_ips)".Trim()
        ping_target = "$($Src.ping_target)".Trim()
    }
}

function Save-Profiles($List) {
    $json = ConvertTo-Json -InputObject @($List) -Depth 3
    [IO.File]::WriteAllText($ProfilesFile, $json, $Utf8NoBom)
}

function Get-Profiles {
    if (-not (Test-Path $ProfilesFile)) {
        Save-Profiles @(
            (New-IPProfile @{ name = 'DHCP'; mode = 'dhcp' }),
            (New-IPProfile @{ name = 'Fixe - 192.168.1.50'; mode = 'static'; ip = '192.168.1.50'; mask = '255.255.255.0' })
        )
    }
    try {
        $raw = [IO.File]::ReadAllText($ProfilesFile, [Text.Encoding]::UTF8)
        if (-not $raw.Trim()) { return @() }
        $data = ConvertFrom-Json $raw   # variable intermédiaire obligatoire : sinon PS 5.1 ne déroule pas le tableau
        return @($data | ForEach-Object { New-IPProfile $_ })
    } catch {
        Write-Log "Impossible de lire les profils : $_"
        Show-Message "Le fichier de profils est illisible :`n$ProfilesFile`n`n$_" 'Warning'
        return @()
    }
}

# Retourne un message d'erreur, ou $null si le profil est valide
function Test-Profile($P) {
    if ($P.mode -eq 'static') {
        if (-not (Test-IPv4 $P.ip)) { return "Adresse IP invalide : « $($P.ip) »" }
        if (-not (Test-IPv4 (ConvertTo-Mask $P.mask))) { return "Masque invalide : « $($P.mask) » (ex : 255.255.255.0 ou 24)" }
        foreach ($opt in $P.gateway, $P.dns1, $P.dns2) {
            if ($opt -and -not (Test-IPv4 $opt)) { return "Adresse invalide : « $opt »" }
        }
        $x = ConvertFrom-IpList $P.extra_ips
        if ($x.Error) { return $x.Error }
    }
    if ($P.ping_target -and $P.ping_target -notmatch '^[A-Za-z0-9.\-]+$') { return "Cible ping invalide : « $($P.ping_target) »" }
    return $null
}

function ConvertTo-Config($P, [string]$Adapter) {
    if ($P.mode -eq 'dhcp') {
        return [pscustomobject]@{ Adapter = $Adapter; Dhcp = $true; Addresses = @(); Gateway = ''; DnsMode = 'dhcp'; Dns = @() }
    }
    $addrs = @([pscustomobject]@{ Ip = $P.ip; Mask = (ConvertTo-Mask $P.mask) }) + @((ConvertFrom-IpList $P.extra_ips).Items)
    $dns = @($P.dns1, $P.dns2 | Where-Object { $_ })
    [pscustomobject]@{
        Adapter = $Adapter; Dhcp = $false; Addresses = $addrs; Gateway = $P.gateway
        DnsMode = $(if ($dns.Count) { 'static' } else { 'keep' }); Dns = $dns
    }
}

function Get-LastOk { if (Test-Path $LastOkFile) { ([IO.File]::ReadAllText($LastOkFile)).Trim() } else { '' } }
function Set-LastOk([string]$Name) { [IO.File]::WriteAllText($LastOkFile, $Name, $Utf8NoBom) }

# ================================================================ application d'un changement

# $Config : config complète (Get-ConfigCommands) ou objet avec .Adapter et .Cmds
# $Extra  : ProfileName, ClearLastOk, OnOk, OnFail (scriptblocks recevant $Extra)
function Invoke-ConfigChange($Config, [string]$Label, [string]$PingTarget, [hashtable]$Extra = @{}) {
    if ($script:Busy) { Show-Balloon 'Une modification est déjà en cours...' 'Warning'; return }
    $nic = Get-NicByName $Config.Adapter
    if (-not $nic) {
        Show-Message "La carte « $($Config.Adapter) » n'existe pas sur ce PC." 'Error'
        if ($Extra.OnFail) { & $Extra.OnFail $Extra }
        return
    }
    # (affectations séparées : "$x = if ..." aplatirait une liste d'une seule commande)
    if ($Config.Cmds) { $cmds = $Config.Cmds } else { $cmds = Get-ConfigCommands $Config }

    Set-TrayBusy $true "$AppName - en cours..."
    Write-Log "--- $Label"
    Start-Background $NetshWork @{ Cmds = $cmds } {
        param($res, $ctx, $err)
        Set-TrayBusy $false
        foreach ($r in $res) { Write-Log $r.Cmd; if ($r.Out) { Write-Log $r.Out } }
        $failed = @($res | Where-Object { -not $_.Ok })

        if ($err -or $failed.Count -or -not $res.Count) {
            $detail = if ($failed.Count) { $failed[0].Out } elseif ($err) { "$err" } else { 'aucune réponse de netsh' }
            Write-Log "ÉCHEC : $($ctx.Label) : $detail"
            Update-OpenMenu
            Show-Message "Échec : $($ctx.Label)`n`n$detail" 'Error'
            if ($ctx.Extra.OnFail) { & $ctx.Extra.OnFail $ctx.Extra }
            return
        }

        if ($ctx.Extra.ProfileName) { Set-LastOk $ctx.Extra.ProfileName }
        elseif ($ctx.Extra.ClearLastOk) { Set-LastOk '' }
        Write-Log "OK : $($ctx.Label)"
        $msg = $ctx.Label
        if ($ctx.Ping) { $msg += "`nTest de $($ctx.Ping)..." }
        Show-Balloon $msg
        if ($ctx.Extra.OnOk) { & $ctx.Extra.OnOk $ctx.Extra }
        if ($script:Cfg -and -not $script:Cfg.Form.IsDisposed) { Update-ProfileList $script:Cfg.List.SelectedIndex }
        Update-ScanInfo
        Update-OpenMenu
        if ($ctx.Ping) { Start-PingCheck $ctx.Ping }
    } @{ Label = $Label; Ping = $PingTarget; Extra = $Extra }
}

function Invoke-Profile($P, [hashtable]$Extra = @{}) {
    $e = Test-Profile $P
    if ($e) {
        Show-Message "Profil « $($P.name) » : $e" 'Warning'
        if ($Extra.OnFail) { & $Extra.OnFail $Extra }
        return
    }
    $adapter = $script:Target
    $Extra.ProfileName = $P.name
    Invoke-ConfigChange (ConvertTo-Config $P $adapter) "Profil « $($P.name) » appliqué sur $adapter" $P.ping_target $Extra
}

function Remove-ExtraIp([string]$Adapter, [string]$Ip) {
    $cmd = @{ Adapter = $Adapter; Cmds = @(, @('interface', 'ipv4', 'delete', 'address', "name=$Adapter", "addr=$Ip")) }
    Invoke-ConfigChange $cmd "IP retirée : $Ip ($Adapter)" '' @{}
}

function Start-PingCheck([string]$Target) {
    Start-Background $PingWork @{ Target = $Target } {
        param($res, $ctx, $err)
        $r = @($res)[0]
        if ($r -and $r.Ok) {
            Write-Log "Ping $($ctx.Target) : OK ($($r.Ms) ms)"
            Show-Balloon "✓ $($ctx.Target) répond ($($r.Ms) ms)"
        } else {
            Write-Log "Ping $($ctx.Target) : pas de réponse"
            Show-Balloon "✗ $($ctx.Target) ne répond pas.`nVérifie le câble, l'IP de l'équipement ou son pare-feu." 'Warning'
        }
    } @{ Target = $Target }
}

# ================================================================ démarrage auto

function Test-Autostart { [bool](Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) }

function Set-Autostart([bool]$On) {
    if ($On) {
        $user = "$env:USERDOMAIN\$env:USERNAME"
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument `
            "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$ScriptPath`" -Elevated"
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
        $principal = New-ScheduledTaskPrincipal -UserId $user -RunLevel Highest -LogonType Interactive
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    } else {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
}

# ================================================================ helpers WinForms

$UiFont = New-Object Drawing.Font('Segoe UI', 9)

try {
    Add-Type -Namespace IPTM -Name Native -MemberDefinition `
        '[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessage(IntPtr h, int m, IntPtr w, string l);'
} catch {}

# Texte d'aide grisé dans un champ vide
function Set-Hint($TextBox, [string]$Hint) {
    try { [void][IPTM.Native]::SendMessage($TextBox.Handle, 0x1501, [IntPtr]1, $Hint) } catch {}
}

function Add-Label($Parent, $Text, $X, $Y, $W = 110) {
    $l = New-Object Windows.Forms.Label
    $l.Text = $Text; $l.Location = New-Object Drawing.Point($X, ($Y + 3)); $l.Size = New-Object Drawing.Size($W, 20)
    $Parent.Controls.Add($l); $l
}
function Add-TextBox($Parent, $X, $Y, $W = 225, $Hint = '') {
    $t = New-Object Windows.Forms.TextBox
    $t.Location = New-Object Drawing.Point($X, $Y); $t.Width = $W
    $Parent.Controls.Add($t)
    if ($Hint) { Set-Hint $t $Hint }
    $t
}
function Add-Button($Parent, $Text, $X, $Y, $W, [scriptblock]$OnClick) {
    $b = New-Object Windows.Forms.Button
    $b.Text = $Text; $b.Location = New-Object Drawing.Point($X, $Y); $b.Size = New-Object Drawing.Size($W, 28)
    $b.add_Click($OnClick); $Parent.Controls.Add($b); $b
}

# ================================================================ fenêtre de configuration

function Update-ProfileList([int]$Select = -1) {
    $c = $script:Cfg
    $script:Profiles = @(Get-Profiles)
    $last = Get-LastOk
    $c.List.BeginUpdate(); $c.List.Items.Clear()
    foreach ($p in $script:Profiles) {
        $mark = if ($p.name -eq $last) { '✓ ' } else { '    ' }
        $detail = if ($p.mode -eq 'dhcp') { 'DHCP' } else { $p.ip }
        [void]$c.List.Items.Add("$mark$($p.name)   [$detail]")
    }
    $c.List.EndUpdate()
    if ($Select -ge 0 -and $Select -lt $c.List.Items.Count) { $c.List.SelectedIndex = $Select }
}

function Set-FormMode {
    $c = $script:Cfg; $static = $c.Static.Checked
    foreach ($t in $c.Ip, $c.Mask, $c.Gw, $c.Dns1, $c.Dns2, $c.Extra) { $t.Enabled = $static }
}

function Clear-ProfileForm {
    $c = $script:Cfg
    $c.List.ClearSelected()
    $c.Name.Text = ''
    $c.Static.Checked = $true; $c.Ip.Text = ''; $c.Mask.Text = '255.255.255.0'
    foreach ($t in $c.Gw, $c.Dns1, $c.Dns2, $c.Extra, $c.Ping) { $t.Text = '' }
    $c.Name.Focus() | Out-Null
}

function Get-SelectedProfile {
    $i = $script:Cfg.List.SelectedIndex
    if ($i -lt 0) { return $null }
    return $script:Profiles[$i]
}

# Fenêtre réservée à la gestion des profils : on les applique depuis le menu de l'icône.
function Build-ConfigWindow {
    $f = New-Object Windows.Forms.Form
    $f.Text = "$AppName - Profils"; $f.Font = $UiFont
    $f.ClientSize = New-Object Drawing.Size(640, 380)
    $f.FormBorderStyle = 'FixedSingle'; $f.MaximizeBox = $false
    $f.StartPosition = 'CenterScreen'; $f.Icon = $script:WinIcon

    $c = @{ Form = $f }
    $script:Cfg = $c

    $c.List = New-Object Windows.Forms.ListBox
    $c.List.Location = New-Object Drawing.Point(12, 12); $c.List.Size = New-Object Drawing.Size(240, 284)
    $c.List.IntegralHeight = $false
    $f.Controls.Add($c.List)

    [void](Add-Button $f 'Supprimer' 12 306 240 {
        $p = Get-SelectedProfile
        if (-not $p) { Show-Message 'Sélectionne un profil.' 'Warning'; return }
        $ans = [Windows.Forms.MessageBox]::Show("Supprimer le profil « $($p.name) » ?", $AppName, 'YesNo', 'Question')
        if ($ans -ne 'Yes') { return }
        $i = $script:Cfg.List.SelectedIndex
        $rest = @(for ($k = 0; $k -lt $script:Profiles.Count; $k++) { if ($k -ne $i) { $script:Profiles[$k] } })
        Save-Profiles $rest
        Update-ProfileList; Clear-ProfileForm
        $script:Cfg.Status.Text = "Profil supprimé : $($p.name)"
    })

    $x0 = 270; $x1 = 390; $y = 12; $dy = 32
    [void](Add-Label $f 'Nom du profil' $x0 $y);  $c.Name = Add-TextBox $f $x1 $y; $y += $dy
    [void](Add-Label $f 'Mode' $x0 $y)
    $c.Static = New-Object Windows.Forms.RadioButton
    $c.Static.Text = 'IP fixe'; $c.Static.Location = New-Object Drawing.Point($x1, ($y + 1)); $c.Static.AutoSize = $true
    $c.Dhcp = New-Object Windows.Forms.RadioButton
    $c.Dhcp.Text = 'DHCP (auto)'; $c.Dhcp.Location = New-Object Drawing.Point(($x1 + 90), ($y + 1)); $c.Dhcp.AutoSize = $true
    $f.Controls.AddRange(@($c.Static, $c.Dhcp)); $y += $dy
    [void](Add-Label $f 'Adresse IP' $x0 $y);       $c.Ip = Add-TextBox $f $x1 $y 225 'ex : 192.168.1.50'; $y += $dy
    [void](Add-Label $f 'Masque' $x0 $y);           $c.Mask = Add-TextBox $f $x1 $y 225 '255.255.255.0 ou 24'; $y += $dy
    [void](Add-Label $f 'Passerelle' $x0 $y);       $c.Gw = Add-TextBox $f $x1 $y 225 'optionnel'; $y += $dy
    [void](Add-Label $f 'DNS primaire' $x0 $y);     $c.Dns1 = Add-TextBox $f $x1 $y 225 'optionnel'; $y += $dy
    [void](Add-Label $f 'DNS secondaire' $x0 $y);   $c.Dns2 = Add-TextBox $f $x1 $y 225 'optionnel'; $y += $dy
    [void](Add-Label $f 'IP supplémentaires' $x0 $y 118); $c.Extra = Add-TextBox $f $x1 $y 225 'ex : 192.168.0.50/24; 10.0.0.5/8'; $y += $dy
    [void](Add-Label $f 'Tester (ping)' $x0 $y);    $c.Ping = Add-TextBox $f $x1 $y 225 'IP de l''équipement, optionnel'; $y += $dy

    $c.Static.add_CheckedChanged({ Set-FormMode })

    # Enregistrer : met à jour le profil portant ce nom, sinon en crée un nouveau ; puis vide le formulaire
    [void](Add-Button $f 'Enregistrer' $x1 306 225 {
        $c = $script:Cfg
        $p = New-IPProfile @{
            name = $c.Name.Text; mode = $(if ($c.Dhcp.Checked) { 'dhcp' } else { 'static' })
            ip = $c.Ip.Text; mask = (ConvertTo-Mask $c.Mask.Text); gateway = $c.Gw.Text
            dns1 = $c.Dns1.Text; dns2 = $c.Dns2.Text; extra_ips = $c.Extra.Text; ping_target = $c.Ping.Text
        }
        if (-not $p.name) { Show-Message 'Donne un nom au profil.' 'Warning'; return }
        $e = Test-Profile $p
        if ($e) { Show-Message $e 'Warning'; return }
        if ($p.mode -eq 'dhcp') { $p.ip = ''; $p.mask = ''; $p.gateway = ''; $p.dns1 = ''; $p.dns2 = ''; $p.extra_ips = '' }

        $list = [Collections.ArrayList]@($script:Profiles)
        $i = -1
        for ($k = 0; $k -lt $list.Count; $k++) { if ($list[$k].name -eq $p.name) { $i = $k } }
        $isNew = $i -lt 0
        if ($isNew) { [void]$list.Add($p) } else { $list[$i] = $p }
        Save-Profiles $list
        Update-ProfileList
        Clear-ProfileForm
        $c.Status.Text = $(if ($isNew) { "Profil créé : $($p.name)" } else { "Profil modifié : $($p.name)" })
    })

    $c.Status = Add-Label $f "Profils : $ProfilesFile" 12 350 616
    $c.Status.ForeColor = [Drawing.Color]::DimGray

    $c.List.add_SelectedIndexChanged({
        $p = Get-SelectedProfile
        if (-not $p) { return }
        $c = $script:Cfg
        $c.Name.Text = $p.name
        if ($p.mode -eq 'dhcp') { $c.Dhcp.Checked = $true } else { $c.Static.Checked = $true }
        $c.Ip.Text = $p.ip; $c.Mask.Text = $p.mask; $c.Gw.Text = $p.gateway
        $c.Dns1.Text = $p.dns1; $c.Dns2.Text = $p.dns2; $c.Extra.Text = $p.extra_ips; $c.Ping.Text = $p.ping_target
    })

    # La croix masque la fenêtre au lieu de quitter l'application
    $f.add_FormClosing({
        if ($_.CloseReason -eq 'UserClosing') { $_.Cancel = $true; $script:Cfg.Form.Hide() }
    })

    Clear-ProfileForm
    Update-ProfileList
}

function Show-ConfigWindow {
    if (-not $script:Cfg) { Build-ConfigWindow }
    Update-ProfileList
    $script:Cfg.Form.Show()
    $script:Cfg.Form.WindowState = 'Normal'
    $script:Cfg.Form.Activate()
}

# ================================================================ IP rapide

function Show-QuickIp {
    if ($script:QuickUi -and -not $script:QuickUi.Form.IsDisposed) { $script:QuickUi.Form.Activate(); return }

    $f = New-Object Windows.Forms.Form
    $f.Text = 'IP rapide'; $f.Font = $UiFont; $f.Icon = $script:WinIcon
    $f.ClientSize = New-Object Drawing.Size(330, 268)
    $f.FormBorderStyle = 'FixedToolWindow'; $f.TopMost = $true; $f.StartPosition = 'Manual'
    $wa = [Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $f.Location = New-Object Drawing.Point(($wa.Right - 350), ($wa.Bottom - 320))

    $q = @{ Form = $f }
    $script:QuickUi = $q
    $x0 = 12; $x1 = 125; $w = 190; $y = 12; $dy = 30
    [void](Add-Label $f 'Carte' $x0 $y 105);        $q.Adapter = New-AdapterCombo $f $x1 $y $w; $y += $dy
    [void](Add-Label $f 'Adresse IP' $x0 $y 105);   $q.Ip = Add-TextBox $f $x1 $y $w 'ex : 192.168.1.50'; $y += $dy
    [void](Add-Label $f 'Masque' $x0 $y 105);       $q.Mask = Add-TextBox $f $x1 $y $w '255.255.255.0 ou 24'; $y += $dy
    [void](Add-Label $f 'Passerelle' $x0 $y 105);   $q.Gw = Add-TextBox $f $x1 $y $w 'optionnel'; $y += $dy
    [void](Add-Label $f 'Tester (ping)' $x0 $y 105); $q.Ping = Add-TextBox $f $x1 $y $w 'optionnel'; $y += $dy
    $q.Add = New-Object Windows.Forms.CheckBox
    $q.Add.Text = "Ajouter à l'IP actuelle (garder l'existante)"
    $q.Add.Location = New-Object Drawing.Point($x0, $y); $q.Add.AutoSize = $true
    $f.Controls.Add($q.Add); $y += $dy
    [void](Add-Label $f 'Enregistrer sous' $x0 $y 110); $q.Save = Add-TextBox $f $x1 $y $w 'nom de profil, optionnel'; $y += $dy + 6
    $q.Mask.Text = '255.255.255.0'

    $q.Adapter.add_SelectedIndexChanged({ Set-TargetAdapter $script:QuickUi.Adapter.SelectedItem })
    $q.Add.add_CheckedChanged({
        $q = $script:QuickUi
        $q.Gw.Enabled = -not $q.Add.Checked
        $q.Save.Enabled = -not $q.Add.Checked
    })

    $q.Btn = Add-Button $f 'Appliquer' $x1 $y $w {
        $q = $script:QuickUi
        $adapter = "$($q.Adapter.SelectedItem)"; $ip = $q.Ip.Text.Trim(); $mask = ConvertTo-Mask $q.Mask.Text
        $ping = $q.Ping.Text.Trim()
        if (-not $adapter)          { Show-Message 'Choisis une carte réseau.' 'Warning'; return }
        if (-not (Test-IPv4 $ip))   { Show-Message 'Adresse IP invalide.' 'Warning'; return }
        if (-not (Test-IPv4 $mask)) { Show-Message 'Masque invalide (ex : 255.255.255.0 ou 24).' 'Warning'; return }
        if ($ping -and $ping -notmatch '^[A-Za-z0-9.\-]+$') { Show-Message 'Cible ping invalide.' 'Warning'; return }

        $extra = @{
            Form   = $q.Form; SaveAs = ''
            OnOk   = {
                param($x)
                if ($x.SaveAs) {
                    $list = [Collections.ArrayList]@(Get-Profiles)
                    $idx = -1
                    for ($k = 0; $k -lt $list.Count; $k++) { if ($list[$k].name -eq $x.SaveAs) { $idx = $k } }
                    if ($idx -ge 0) { $list[$idx] = $x.Profile } else { [void]$list.Add($x.Profile) }
                    Save-Profiles $list
                    if ($script:Cfg) { Update-ProfileList }
                }
                $x.Form.Close()
            }
            OnFail = { param($x) if (-not $x.Form.IsDisposed) { $script:QuickUi.Btn.Enabled = $true; $script:QuickUi.Btn.Text = 'Appliquer' } }
        }

        if ($q.Add.Checked) {
            $nic = Get-NicByName $adapter
            if (-not $nic) { Show-Message "La carte « $adapter » n'existe pas." 'Warning'; return }
            if ((Get-AdapterRegConfig $nic).Dhcp) {
                Show-Message ("La carte « $adapter » est en DHCP : on ne peut pas lui ajouter une IP fixe.`n`n" +
                    "Décoche « Ajouter » pour remplacer sa configuration, ou applique d'abord un profil en IP fixe.") 'Warning'
                return
            }
            $cfg = @{ Adapter = $adapter; Cmds = @(, @('interface', 'ipv4', 'add', 'address', "name=$adapter", "addr=$ip", "mask=$mask")) }
            $label = "IP ajoutée : $ip sur $adapter"
        } else {
            $name = $q.Save.Text.Trim()
            $p = New-IPProfile @{ name = $(if ($name) { $name } else { 'IP rapide' }); mode = 'static'
                                  ip = $ip; mask = $mask; gateway = $q.Gw.Text; ping_target = $ping }
            $e = Test-Profile $p
            if ($e) { Show-Message $e 'Warning'; return }
            $extra.SaveAs = $name; $extra.Profile = $p
            if ($name) { $extra.ProfileName = $name } else { $extra.ClearLastOk = $true }
            $cfg = ConvertTo-Config $p $adapter
            $label = "IP appliquée : $ip sur $adapter"
        }
        $q.Btn.Enabled = $false; $q.Btn.Text = 'Application...'
        Invoke-ConfigChange $cfg $label $ping $extra
    }
    $f.AcceptButton = $q.Btn
    $f.Show(); $f.Activate(); $q.Ip.Focus() | Out-Null
}

# ================================================================ recherche d'équipements

# Plage proposée par défaut : le sous-réseau de la carte (ex. 192.168.1.1 -> 192.168.1.254)
function Get-AdapterRange([string]$Name) {
    $nic = Get-NicByName $Name
    if (-not $nic) { return @('', '') }
    $ip = $null; $prefix = 24
    $live = @(Get-LiveIPv4 $nic | Where-Object { $_.Ip -notlike '169.254.*' })
    if ($live.Count) { $ip = $live[0].Ip; $prefix = $live[0].Prefix }
    else {
        $c = Get-AdapterRegConfig $nic
        if (@($c.Addresses).Count) { $ip = $c.Addresses[0].Ip; $prefix = ConvertTo-Prefix $c.Addresses[0].Mask }
    }
    if (-not $ip) { return @('', '') }
    if ($prefix -lt 22 -or $prefix -gt 30) { $prefix = 24 }
    $size = [int64][math]::Pow(2, 32 - $prefix)
    $n = ConvertTo-IntIp $ip
    $net = $n - ($n % $size)
    @((ConvertFrom-IntIp ($net + 1)), (ConvertFrom-IntIp ($net + $size - 2)))
}

# Liste des adresses de $From à $To (1024 maximum)
function Get-HostsFromRange([string]$From, [string]$To) {
    $From = $From.Trim(); $To = $To.Trim()
    if (-not (Test-IPv4 $From)) { return [pscustomobject]@{ Hosts = @(); Error = "Adresse de début invalide : « $From »" } }
    if (-not (Test-IPv4 $To))   { return [pscustomobject]@{ Hosts = @(); Error = "Adresse de fin invalide : « $To »" } }
    $a = ConvertTo-IntIp $From; $b = ConvertTo-IntIp $To
    if ($b -lt $a) { return [pscustomobject]@{ Hosts = @(); Error = "L'adresse de fin doit être après celle de début." } }
    if ($b - $a + 1 -gt 1024) { return [pscustomobject]@{ Hosts = @(); Error = 'Plage trop grande : 1024 adresses maximum.' } }
    $hosts = for ($k = $a; $k -le $b; $k++) { ConvertFrom-IntIp $k }
    [pscustomobject]@{ Hosts = @($hosts); Error = $null }
}

function Start-Scan {
    $s = $script:Scan
    $r = Get-HostsFromRange $s.From.Text $s.To.Text
    if ($r.Error) { $s.Status.ForeColor = [Drawing.Color]::Firebrick; $s.Status.Text = $r.Error; return }
    Update-ScanInfo
    $nic = Get-NicByName $script:Target
    $idx = 0; $own = @(); $ownMac = ''
    if ($nic) {
        try { $idx = $nic.GetIPProperties().GetIPv4Properties().Index } catch {}
        $own = @(Get-LiveIPv4 $nic | ForEach-Object { $_.Ip })
        $ownMac = ($nic.GetPhysicalAddress().GetAddressBytes() | ForEach-Object { '{0:X2}' -f $_ }) -join '-'
    }
    $s.Btn.Enabled = $false; $s.List.Items.Clear()
    $s.Status.ForeColor = [Drawing.Color]::DimGray
    $s.Status.Text = "Démarrage du scan de $($r.Hosts.Count) adresse(s)..."
    Write-Log "Scan $($s.From.Text) -> $($s.To.Text) sur $($script:Target)"

    # Progression en direct : le scan (autre fil) écrit dans $sync, ce minuteur l'affiche
    $sync = [hashtable]::Synchronized(@{ Current = ''; Done = 0; Found = 0; Total = $r.Hosts.Count; Phase = 'ping' })
    $s.Sync = $sync
    $s.Progress = New-Object Windows.Forms.Timer
    $s.Progress.Interval = 100
    $s.Progress.add_Tick({
        $s = $script:Scan
        if (-not $s -or $s.Form.IsDisposed) { $this.Stop(); return }
        $y = $s.Sync
        $s.Status.Text = if ($y.Phase -eq 'names') {
            "Recherche des adresses MAC et des noms... ($($y.Found) trouvé(s))"
        } elseif ($y.Current) {
            "Test de $($y.Current)  ($($y.Done)/$($y.Total) testées, $($y.Found) trouvé(s))"
        } else { $s.Status.Text }
    })
    $s.Progress.Start()

    $scanArgs = @{ Hosts = $r.Hosts; IfIndex = $idx; Sync = $sync; OwnIps = $own; OwnMac = $ownMac
                   Vendors = $script:VendorCache; VendorFile = $VendorFile }
    Start-Background $ScanWork $scanArgs {
        param($res, $ctx, $err)
        $s = $script:Scan
        if (-not $s -or $s.Form.IsDisposed) { return }
        $s.Progress.Stop(); $s.Progress.Dispose()
        $s.Btn.Enabled = $true
        $byIp = @{}
        foreach ($d in $res) { if ($d) { $byIp[$d.Ip] = $d } }
        # Une ligne par adresse de la plage, dans l'ordre ; celles sans réponse en gris
        $s.List.BeginUpdate()
        foreach ($h in $ctx.Hosts) {
            $it = New-Object Windows.Forms.ListViewItem($h)
            $d = $byIp[$h]
            if ($d) {
                $name = $d.Name
                if ($ctx.Own -contains $h) { $name = ('(ce PC) ' + $name).Trim() }
                foreach ($v in $d.Mac, $d.Ping, $d.Vendor, $name) { [void]$it.SubItems.Add("$v") }
            } else {
                foreach ($v in '', '-', '', '') { [void]$it.SubItems.Add($v) }
                $it.ForeColor = [Drawing.Color]::Silver
            }
            [void]$s.List.Items.Add($it)
        }
        $s.List.EndUpdate()
        $sec = [math]::Round(((Get-Date) - $ctx.Start).TotalSeconds)
        $s.Status.Text = "$($byIp.Count) équipement(s) trouvé(s) sur $($ctx.Hosts.Count) adresse(s) en $sec s. Double-clic = copier l'IP."
        if (-not (Test-Path $VendorFile)) { $s.Status.Text += '  (fabricants : Paramètres > Télécharger la liste)' }
        Write-Log "Scan terminé : $($byIp.Count) équipement(s) sur $($ctx.Hosts.Count)"
    } @{ Own = $own; Start = (Get-Date); Hosts = $r.Hosts }
}

# Liste des fabricants : Wireshark la publie une fois par semaine et demande de ne pas la
# télécharger plus souvent, d'où le refus si le fichier a moins de 7 jours
function Update-VendorList {
    $vf = Get-Item $VendorFile -ErrorAction SilentlyContinue
    if ($vf -and ((Get-Date) - $vf.LastWriteTime).TotalDays -lt 7) {
        Show-Message ("La liste des fabricants date du $($vf.LastWriteTime.ToString('dd/MM/yyyy')) : elle est à jour.`n`n" +
            "Elle est publiée une fois par semaine ; réessaie dans quelques jours.")
        return
    }
    if ($script:VendorUpdating) { return }
    $script:VendorUpdating = $true
    Write-Log "Téléchargement de la liste des fabricants : $ManufUrl"
    Show-Balloon 'Téléchargement de la liste des fabricants...'
    Start-Background $VendorUpdateWork @{ Url = $ManufUrl; Dst = $VendorFile } {
        param($res, $ctx, $err)
        $script:VendorUpdating = $false
        if ($err) {
            Write-Log "Échec liste des fabricants : $err"
            Show-Message "Impossible de télécharger la liste des fabricants :`n`n$err" 'Error'
            return
        }
        $script:VendorCache.Clear()   # rechargée au prochain scan
        Write-Log "Liste des fabricants à jour : $(@($res)[-1]) entrées"
        Show-Balloon "Liste des fabricants à jour ($(@($res)[-1]) entrées)."
    } @{}
}

# Ex. "192.168.1.50/24  |  profil GTB"
function Update-ScanInfo {
    $s = $script:Scan
    if (-not $s -or $s.Form.IsDisposed) { return }
    $nic = Get-NicByName $script:Target
    $prof = Get-ActiveProfile $nic @(Get-Profiles)
    $txt = Get-AdapterState $nic
    $txt += if ($prof) { "  |  profil $($prof.name)" } else { '  |  aucun profil' }
    $s.Info.Text = $txt
}

function Copy-ScanIp {
    $s = $script:Scan
    if (-not $s.List.SelectedItems.Count) { return }
    $ip = $s.List.SelectedItems[0].Text
    [Windows.Forms.Clipboard]::SetText($ip)
    $s.Status.Text = "IP copiée : $ip"
}

function Show-ScanWindow {
    if ($script:Scan -and -not $script:Scan.Form.IsDisposed) { $script:Scan.Form.Activate(); return }

    $f = New-Object Windows.Forms.Form
    $f.Text = 'Rechercher les équipements'; $f.Font = $UiFont; $f.Icon = $script:WinIcon
    $f.ClientSize = New-Object Drawing.Size(720, 470)
    $f.FormBorderStyle = 'FixedSingle'; $f.MaximizeBox = $false; $f.StartPosition = 'CenterScreen'

    $s = @{ Form = $f }
    $script:Scan = $s
    # Carte utilisée pour la recherche (partagée avec le menu) + rappel de sa config
    [void](Add-Label $f 'Carte' 12 12 45)
    $s.Adapter = New-AdapterCombo $f 60 12 180
    $s.Info = Add-Label $f '' 252 12 456
    $s.Info.Font = New-Object Drawing.Font($UiFont, [Drawing.FontStyle]::Bold)
    $s.Adapter.add_SelectedIndexChanged({ Set-TargetAdapter "$($script:Scan.Adapter.SelectedItem)" })
    [void](Add-Label $f 'De' 12 46 45);  $s.From = Add-TextBox $f 60 46 130 'ex : 192.168.1.1'
    [void](Add-Label $f 'à' 200 46 15);  $s.To = Add-TextBox $f 220 46 130 'ex : 192.168.1.254'
    $s.Btn = Add-Button $f 'Scanner' 566 44 142 { Start-Scan }

    $s.List = New-Object Windows.Forms.ListView
    $s.List.Location = New-Object Drawing.Point(12, 82); $s.List.Size = New-Object Drawing.Size(696, 336)
    $s.List.View = 'Details'; $s.List.FullRowSelect = $true; $s.List.GridLines = $true; $s.List.MultiSelect = $false
    foreach ($col in @(@('Adresse IP', 105), @('Adresse MAC', 125), @('Ping', 70), @('Fabricant', 230), @('Nom', 140))) {
        [void]$s.List.Columns.Add($col[0], $col[1])
    }
    $f.Controls.Add($s.List)
    $s.List.add_DoubleClick({ Copy-ScanIp })

    $s.Status = Add-Label $f 'Indique la plage à scanner, puis clique sur Scanner.' 12 432 545
    $s.Status.ForeColor = [Drawing.Color]::DimGray
    [void](Add-Button $f "Copier l'IP" 566 428 142 { Copy-ScanIp })

    Update-ScanInfo
    $r = Get-AdapterRange $script:Target
    $s.From.Text = $r[0]; $s.To.Text = $r[1]
    $f.AcceptButton = $s.Btn
    $f.Show(); $f.Activate()
}

# ================================================================ icône + menu

function New-AppIcon([Drawing.Color]$Color) {
    $bmp = New-Object Drawing.Bitmap(32, 32)
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $fill = New-Object Drawing.SolidBrush($Color)
    $white = [Drawing.Brushes]::White
    $path = New-Object Drawing.Drawing2D.GraphicsPath
    $r = 8
    $path.AddArc(1, 1, $r, $r, 180, 90); $path.AddArc((31 - $r), 1, $r, $r, 270, 90)
    $path.AddArc((31 - $r), (31 - $r), $r, $r, 0, 90); $path.AddArc(1, (31 - $r), $r, $r, 90, 90)
    $path.CloseFigure()
    $g.FillPath($fill, $path)
    $g.FillRectangle($white, 8, 8, 16, 10)
    $g.FillRectangle($white, 13, 19, 6, 3)
    $g.FillRectangle($white, 9, 23, 14, 3)
    $g.Dispose()
    [Drawing.Icon]::FromHandle($bmp.GetHicon())
}

# Icône à partir de logo.png (dossier du script), recadrée sur le dessin ; $Opacity < 1 = version estompée
function New-LogoIcon([float]$Opacity = 1.0, [int]$Size = 32) {
    $file = Join-Path (Split-Path $ScriptPath) 'logo.png'
    if (-not (Test-Path $file)) { return $null }
    try {
        $src = New-Object Drawing.Bitmap($file)
        # Cadre englobant des pixels visibles (échantillonné tous les 4 px, c'est suffisant)
        $minX = $src.Width; $minY = $src.Height; $maxX = 0; $maxY = 0
        for ($y = 0; $y -lt $src.Height; $y += 4) {
            for ($x = 0; $x -lt $src.Width; $x += 4) {
                if ($src.GetPixel($x, $y).A -gt 30) {
                    if ($x -lt $minX) { $minX = $x }; if ($x -gt $maxX) { $maxX = $x }
                    if ($y -lt $minY) { $minY = $y }; if ($y -gt $maxY) { $maxY = $y }
                }
            }
        }
        if ($maxX -le $minX) { $minX = 0; $minY = 0; $maxX = $src.Width - 1; $maxY = $src.Height - 1 }
        $side = [math]::Max($maxX - $minX, $maxY - $minY) + 8
        $cx = ($minX + $maxX) / 2; $cy = ($minY + $maxY) / 2
        $srcRect = New-Object Drawing.RectangleF(($cx - $side / 2), ($cy - $side / 2), $side, $side)

        $bmp = New-Object Drawing.Bitmap($Size, $Size)
        $g = [Drawing.Graphics]::FromImage($bmp)
        $g.InterpolationMode = 'HighQualityBicubic'; $g.SmoothingMode = 'AntiAlias'; $g.PixelOffsetMode = 'HighQuality'
        $attr = New-Object Drawing.Imaging.ImageAttributes
        $cm = New-Object Drawing.Imaging.ColorMatrix
        $cm.Matrix33 = $Opacity
        $attr.SetColorMatrix($cm)
        $g.DrawImage($src, (New-Object Drawing.Rectangle(0, 0, $Size, $Size)), $srcRect.X, $srcRect.Y, $srcRect.Width, $srcRect.Height, [Drawing.GraphicsUnit]::Pixel, $attr)
        $g.Dispose(); $src.Dispose()
        return [Drawing.Icon]::FromHandle($bmp.GetHicon())
    } catch {
        Write-Log "Logo illisible : $_"
        return $null
    }
}

# Icône estompée pendant qu'un changement est en cours
function Set-TrayBusy([bool]$Busy, [string]$Text = $AppName) {
    $script:Busy = $Busy
    $script:Tray.Icon = if ($Busy) { $script:BusyIcon } else { $script:AppIcon }
    $tip = if ($Busy) { $Text } else { $AppName }
    $script:Tray.Text = $tip.Substring(0, [math]::Min(63, $tip.Length))   # limite Windows : 63 caractères
}

function Add-MenuItem($Menu, $Text, [scriptblock]$OnClick) {
    $it = New-Object Windows.Forms.ToolStripMenuItem($Text)
    if ($OnClick) { $it.add_Click($OnClick) }
    if ($Menu -is [Windows.Forms.ToolStripMenuItem]) { [void]$Menu.DropDownItems.Add($it) } else { [void]$Menu.Items.Add($it) }
    $it
}

# Profil qui correspond à la config actuelle de la carte (le dernier appliqué en priorité), ou $null
function Get-ActiveProfile($Nic, $Profiles) {
    if (-not $Nic) { return $null }
    $c = Get-AdapterRegConfig $Nic
    $first = @($c.Addresses) | Select-Object -First 1
    $match = @($Profiles | Where-Object {
        if ($_.mode -eq 'dhcp') { $c.Dhcp } else { (-not $c.Dhcp) -and $first -and $_.ip -eq $first.Ip }
    })
    $last = Get-LastOk
    $pref = $match | Where-Object { $_.name -eq $last } | Select-Object -First 1
    if ($pref) { return $pref }
    return $match | Select-Object -First 1
}

function Format-ProfileChoice($P) {
    if ($P.mode -eq 'dhcp') { "$($P.name)  -  auto" } else { "$($P.name)  -  $($P.ip)" }
}

# Rafraîchit le menu s'il est ouvert (après un changement d'IP)
function Update-OpenMenu {
    if ($script:Menu -and $script:Menu.Visible -and $script:MenuState) { Update-AdapterMenuItems }
}

# Éléments du menu qui dépendent de la carte choisie (rafraîchis quand on change de carte)
function Update-AdapterMenuItems {
    $nic = Get-NicByName $script:Target
    $script:MenuState.Text = '      ' + $(if ($script:Busy) { '⏳ Application en cours...' } else { Get-AdapterState $nic })

    $c = if ($nic) { Get-AdapterRegConfig $nic } else { $null }

    # Liste des profils : présélectionne celui qui correspond à la config actuelle de la carte
    $pc = $script:MenuProfiles
    $list = @($script:MenuProfileList)
    $active = Get-ActiveProfile $nic $list
    $script:MenuSync = $true   # évite d'appliquer un profil en remplissant la liste
    $pc.Items.Clear()
    $script:MenuProfileOffset = 0
    if (-not $list.Count) {
        [void]$pc.Items.Add('Aucun profil : voir Configurer les profils')
    } elseif (-not $active) {
        [void]$pc.Items.Add('Choisir un profil...')
        $script:MenuProfileOffset = 1
    }
    foreach ($p in $list) { [void]$pc.Items.Add((Format-ProfileChoice $p)) }
    $sel = 0
    if ($active) { for ($k = 0; $k -lt $list.Count; $k++) { if ($list[$k].name -eq $active.name) { $sel = $k } } }
    $pc.SelectedIndex = $sel
    $pc.Enabled = [bool]$nic -and $list.Count -gt 0
    $script:MenuSync = $false

    $sub = $script:MenuRemove
    $sub.DropDownItems.Clear()
    $addrs = @()
    if ($c -and -not $c.Dhcp) { $addrs = @($c.Addresses) }
    foreach ($a in $addrs) {
        $ri = Add-MenuItem $sub $a.Ip { Remove-ExtraIp $this.Tag.Adapter $this.Tag.Ip }
        $ri.Tag = [pscustomobject]@{ Adapter = $script:Target; Ip = $a.Ip }
    }
    $sub.Visible = $addrs.Count -gt 1
}

function Update-TrayMenu {
    $m = $script:Menu
    $m.Items.Clear()
    $script:Target = Get-TargetAdapter

    # Liste déroulante : la carte sur laquelle portent toutes les actions
    $combo = New-Object Windows.Forms.ToolStripComboBox
    $combo.DropDownStyle = 'DropDownList'
    $combo.AutoSize = $false; $combo.Width = 210
    $combo.ToolTipText = 'Carte réseau modifiée par les actions du menu'
    foreach ($n in Get-AvailableAdapterNames) { [void]$combo.Items.Add($n) }
    $combo.SelectedItem = $script:Target
    $combo.add_SelectedIndexChanged({
        Set-TargetAdapter "$($this.SelectedItem)"
        Update-AdapterMenuItems
    })
    [void]$m.Items.Add($combo)

    # Liste déroulante des profils : choisir un profil l'applique tout de suite à la carte choisie
    $script:MenuProfileList = @(Get-Profiles)
    $pc = New-Object Windows.Forms.ToolStripComboBox
    $pc.DropDownStyle = 'DropDownList'
    $pc.AutoSize = $false; $pc.Width = 210
    $pc.ToolTipText = 'Profil à appliquer sur la carte choisie'
    $pc.add_SelectedIndexChanged({
        if ($script:MenuSync) { return }
        $i = $this.SelectedIndex - $script:MenuProfileOffset
        if ($i -lt 0 -or $i -ge @($script:MenuProfileList).Count) { return }
        $p = @($script:MenuProfileList)[$i]
        # Le menu reste ouvert : la ligne d'état affiche la progression puis la nouvelle IP
        Invoke-Profile $p
        if ($script:Busy) { $script:MenuState.Text = '      ⏳ Application en cours...' }
    })
    $script:MenuProfiles = $pc
    [void]$m.Items.Add($pc)

    $script:MenuState = Add-MenuItem $m '' $null
    $script:MenuState.Enabled = $false
    [void]$m.Items.Add((New-Object Windows.Forms.ToolStripSeparator))

    $it = Add-MenuItem $m 'IP rapide...' { Show-QuickIp }
    $it.Font = New-Object Drawing.Font($m.Font, [Drawing.FontStyle]::Bold)
    $script:MenuRemove = Add-MenuItem $m 'Retirer une IP' $null
    [void](Add-MenuItem $m 'Rechercher les équipements...' { Show-ScanWindow })
    [void](Add-MenuItem $m 'Configurer les profils...' { Show-ConfigWindow })
    [void]$m.Items.Add((New-Object Windows.Forms.ToolStripSeparator))

    $settings = Add-MenuItem $m 'Paramètres' $null
    $auto = Add-MenuItem $settings 'Démarrer avec Windows' {
        try {
            Set-Autostart (-not $script:Autostart)
            $script:Autostart = Test-Autostart
        } catch {
            Write-Log "Erreur démarrage auto : $_"
            Show-Message "Impossible de modifier le démarrage automatique :`n$_" 'Error'
        }
    }
    $auto.Checked = $script:Autostart
    [void](Add-MenuItem $settings 'Ouvrir le log' { if (Test-Path $LogFile) { Start-Process notepad.exe $LogFile } })
    [void](Add-MenuItem $settings 'Ouvrir le dossier des profils' { Start-Process explorer.exe $AppDir })
    $vf = Get-Item $VendorFile -ErrorAction SilentlyContinue
    $vendorLabel = if ($vf) { "Mettre à jour la liste des fabricants (du $($vf.LastWriteTime.ToString('dd/MM/yyyy')))" } else { 'Télécharger la liste des fabricants' }
    [void](Add-MenuItem $settings $vendorLabel { Update-VendorList })

    [void](Add-MenuItem $m 'Quitter' {
        $script:Tray.Visible = $false
        $script:Tray.Dispose()
        $script:Ctx.ExitThread()
    })

    Update-AdapterMenuItems
}

# Logo de logo.png (icône dessinée en secours si le fichier manque)
$script:AppIcon   = New-LogoIcon 1.0
$script:BusyIcon  = New-LogoIcon 0.4
if (-not $script:AppIcon)  { $script:AppIcon  = New-AppIcon ([Drawing.Color]::FromArgb(40, 120, 220)) }
if (-not $script:BusyIcon) { $script:BusyIcon = New-AppIcon ([Drawing.Color]::FromArgb(230, 140, 30)) }
# Version plus grande pour les fenêtres (barre des tâches, Alt+Tab)
$script:WinIcon   = New-LogoIcon 1.0 64
if (-not $script:WinIcon)  { $script:WinIcon  = $script:AppIcon }
$script:Autostart = Test-Autostart
$script:Busy      = $false
$script:Profiles  = @()
$script:Cfg       = $null
$script:QuickUi   = $null
$script:Scan      = $null
$script:Target    = Get-TargetAdapter
$script:MenuSync  = $false
$script:VendorCache    = @{}      # fabricants.txt en mémoire (chargé au premier scan)
$script:VendorUpdating = $false
$script:MenuProfileList   = @()
$script:MenuProfileOffset = 0

$script:Menu = New-Object Windows.Forms.ContextMenuStrip
$script:Menu.ShowItemToolTips = $true
$script:Menu.add_Opening({
    param($s, $e)
    try { Update-TrayMenu } catch { Write-Log "Erreur menu : $_" }
    $e.Cancel = $false
})
[void]$script:Menu.Items.Add('...')   # un élément est requis pour que l'événement Opening se déclenche

$script:Tray = New-Object Windows.Forms.NotifyIcon
$script:Tray.Icon = $script:AppIcon
$script:Tray.Text = $AppName
$script:Tray.ContextMenuStrip = $script:Menu
$script:Tray.Visible = $true

# Clic gauche = ouvrir le menu aussi
$script:Tray.add_MouseUp({
    param($s, $e)
    if ($e.Button -eq 'Left') {
        $mi = [Windows.Forms.NotifyIcon].GetMethod('ShowContextMenu', [Reflection.BindingFlags]'Instance,NonPublic')
        $mi.Invoke($script:Tray, $null)
    }
})

Write-Log 'Icône prête'
$script:Ctx = New-Object Windows.Forms.ApplicationContext
[Windows.Forms.Application]::Run($script:Ctx)
Write-Log 'Arrêt'
