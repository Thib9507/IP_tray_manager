# IP Tray Manager - version PowerShell (aucune installation requise)
# Application Windows : profils IP de la carte réseau, IP rapide et découverte réseau.

param([switch]$Elevated, [switch]$Minimized)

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
$DhcpRuleName = 'IP Tray Manager - réponses DHCP'   # règle de pare-feu créée sur demande (Découverte réseau)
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

# ================================================================ droits admin

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if ($Elevated) {
        Write-Log 'STOP : relance admin déjà tentée, toujours pas administrateur.'
        Show-Message "Droits administrateur non obtenus.`n`nChanger l'adresse IP nécessite les droits admin." 'Error'
        exit 1
    }
    try {
        $more = if ($Minimized) { ' -Minimized' } else { '' }
        Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList `
            "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$ScriptPath`" -Elevated$more"
    } catch {
        Write-Log "Relance admin refusée : $_"
        Show-Message "Impossible d'obtenir les droits administrateur (UAC refusé ?).`n`n$_" 'Error'
    }
    exit
}

# Une seule instance à la fois
$script:Mutex = New-Object Threading.Mutex($false, 'Local\IPTrayManager_PS')
if (-not $script:Mutex.WaitOne(0)) {
    # Déjà lancée : on ramène sa fenêtre au premier plan
    try {
        Add-Type -Namespace IPTM -Name Win -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string t);
[DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int n);
[DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
'@
        $hw = [IPTM.Win]::FindWindow($null, $AppName)
        if ($hw -ne [IntPtr]::Zero) { [void][IPTM.Win]::ShowWindow($hw, 9); [void][IPTM.Win]::SetForegroundWindow($hw); exit }
    } catch {}
    Show-Message "$AppName est déjà lancé."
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
    $h = $script:Hdr
    if ($h -and $h.Adapter.SelectedItem -ne $Name) {
        if (-not $h.Adapter.Items.Contains($Name)) { [void]$h.Adapter.Items.Add($Name) }
        $h.Adapter.SelectedItem = $Name
    }
    Update-Header -Profiles
    # Découverte réseau : plage proposée ; l'infrastructure est réanalysée si l'onglet est affiché
    $s = $script:Scan
    if ($s) {
        $r = Get-AdapterRange $Name
        $s.From.Text = $r[0]; $s.To.Text = $r[1]
        if ($script:Tabs.SelectedTab -eq $script:Pages.Disco) { Start-Infra }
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

# Infrastructure réseau, sans modifier la config IP du PC :
# 1. le pare-feu laisse-t-il passer les réponses DHCP vers PowerShell ?
# 2. DHCPDISCOVER en diffusion, écoute des DHCPOFFER pendant 3 s, sans jamais répondre (aucune adresse acceptée)
# 3. ping des passerelles et question DNS aux serveurs DNS (config de la carte + propositions DHCP)
$InfraWork = {
    param($a)
    $r = [ordered]@{ Offers = @(); ProbeError = ''; Blocked = $false; Gateways = @(); Dns = @(); Domain = '' }

    try {
        $blocks = @(Get-NetFirewallApplicationFilter -ErrorAction Stop | Where-Object { $_.Program -like '*\powershell.exe' } |
            Get-NetFirewallRule | Where-Object { "$($_.Direction)" -eq 'Inbound' -and "$($_.Action)" -eq 'Block' -and "$($_.Enabled)" -eq 'True' })
        $allow = @(Get-NetFirewallRule -DisplayName $a.RuleName -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' })
        $r.Blocked = ($blocks.Count -gt 0) -or ($allow.Count -eq 0)
    } catch {}

    $toIps = { param($b) if (-not $b) { @() } else { @(for ($k = 0; $k + 3 -lt $b.Count; $k += 4) { '{0}.{1}.{2}.{3}' -f $b[$k], $b[$k + 1], $b[$k + 2], $b[$k + 3] }) } }
    if ($a.Ip) {
        $sock = $null
        try {
            $sock = New-Object Net.Sockets.Socket([Net.Sockets.AddressFamily]::InterNetwork, [Net.Sockets.SocketType]::Dgram, [Net.Sockets.ProtocolType]::Udp)
            $sock.SetSocketOption([Net.Sockets.SocketOptionLevel]::Socket, [Net.Sockets.SocketOptionName]::ReuseAddress, $true)
            $sock.SetSocketOption([Net.Sockets.SocketOptionLevel]::Socket, [Net.Sockets.SocketOptionName]::Broadcast, $true)
            $sock.Bind((New-Object Net.IPEndPoint([Net.IPAddress]::Parse($a.Ip), 68)))
            $xid = [byte[]](1..4 | ForEach-Object { Get-Random -Maximum 256 })
            $p = New-Object byte[] 300
            $p[0] = 1; $p[1] = 1; $p[2] = 6                       # requête, Ethernet, MAC de 6 octets
            [Array]::Copy($xid, 0, $p, 4, 4)
            $p[10] = 0x80                                          # réponse en diffusion
            [Array]::Copy([byte[]]$a.Mac, 0, $p, 28, 6)
            $opts = [byte[]](99, 130, 83, 99,  53, 1, 1,  55, 6, 1, 3, 6, 15, 51, 54,  255)   # cookie, DISCOVER, options voulues
            [Array]::Copy($opts, 0, $p, 236, $opts.Length)
            [void]$sock.SendTo($p, (New-Object Net.IPEndPoint([Net.IPAddress]::Broadcast, 67)))
            $sock.ReceiveTimeout = 400
            $buf = New-Object byte[] 1500
            $deadline = (Get-Date).AddSeconds(3)
            while ((Get-Date) -lt $deadline) {
                $from = [Net.EndPoint](New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0))
                try { $len = $sock.ReceiveFrom($buf, [ref]$from) } catch { continue }
                if ($len -lt 244 -or $buf[0] -ne 2) { continue }
                if (@(0..3 | Where-Object { $buf[4 + $_] -ne $xid[$_] }).Count) { continue }   # pas notre demande
                $o = @{}; $i = 240
                while ($i + 1 -lt $len -and $buf[$i] -ne 255) {
                    if ($buf[$i] -eq 0) { $i++; continue }
                    $l = [int]$buf[$i + 1]
                    if ($l -gt 0 -and $i + 1 + $l -lt $len) { $o[[int]$buf[$i]] = [byte[]]$buf[($i + 2)..($i + 1 + $l)] }
                    $i += 2 + $l
                }
                if (-not $o.ContainsKey(53) -or $o[53][0] -ne 2) { continue }   # 2 = DHCPOFFER
                $server = @(& $toIps $o[54])[0]
                if (-not $server) { $server = "$($from.Address)" }
                if (@($r.Offers | Where-Object { $_.Server -eq $server }).Count) { continue }   # renvoi du même serveur
                $lease = 0
                if ($o[51]) { $lease = [int64]$o[51][0] * 16777216 + [int64]$o[51][1] * 65536 + [int64]$o[51][2] * 256 + [int64]$o[51][3] }
                $r.Offers += [pscustomobject]@{
                    Server = $server; Offered = ('{0}.{1}.{2}.{3}' -f $buf[16], $buf[17], $buf[18], $buf[19])
                    Mask = @(& $toIps $o[1])[0]; Routers = @(& $toIps $o[3]); Dns = @(& $toIps $o[6])
                    Domain = $(if ($o[15]) { [Text.Encoding]::ASCII.GetString($o[15]).Trim([char]0) } else { '' }); Lease = $lease
                }
            }
        } catch {
            $r.ProbeError = if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { "$_" }
        } finally { if ($sock) { $sock.Close() } }
    }

    # Passerelles et DNS : ceux de la carte puis ceux proposés par les serveurs DHCP
    $gw = [ordered]@{}; $dn = [ordered]@{}
    foreach ($g in $a.Gateways) { $gw[$g] = 'carte' }
    foreach ($d in $a.Dns) { $dn[$d] = 'carte' }
    foreach ($of in $r.Offers) {
        foreach ($g in $of.Routers) { if (-not $gw.Contains($g)) { $gw[$g] = 'DHCP' } }
        foreach ($d in $of.Dns) { if (-not $dn.Contains($d)) { $dn[$d] = 'DHCP' } }
    }
    $pg = New-Object Net.NetworkInformation.Ping
    $r.Gateways = @(foreach ($k in $gw.Keys) {
        $ok = $false; $ms = 0
        foreach ($t in 1, 2) { try { $rep = $pg.Send($k, 1000); if ("$($rep.Status)" -eq 'Success') { $ok = $true; $ms = $rep.RoundtripTime; break } } catch {} }
        [pscustomobject]@{ Ip = $k; Source = $gw[$k]; Ok = $ok; Ms = $ms }
    })
    # Question DNS minimale (serveurs racine) : toute réponse portant le même identifiant prouve que le serveur répond
    $r.Dns = @(foreach ($k in $dn.Keys) {
        $ok = $false; $u = $null
        try {
            $u = New-Object Net.Sockets.UdpClient
            $u.Client.ReceiveTimeout = 1500
            $u.Connect($k, 53)
            $id = Get-Random -Maximum 65535
            $q = [byte[]]@(($id -shr 8), ($id -band 255), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1)
            [void]$u.Send($q, $q.Length)
            $ep = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
            $resp = $u.Receive([ref]$ep)
            $ok = $resp.Length -ge 2 -and $resp[0] -eq $q[0] -and $resp[1] -eq $q[1]
        } catch {} finally { if ($u) { $u.Close() } }
        [pscustomobject]@{ Ip = $k; Source = $dn[$k]; Ok = $ok }
    })
    $r.Domain = @(@($r.Offers | ForEach-Object { $_.Domain }) + $a.Suffix | Where-Object { $_ })[0]
    [pscustomobject]$r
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

    Set-Busy $true
    Show-Balloon "$Label..."
    Write-Log "--- $Label"
    Start-Background $NetshWork @{ Cmds = $cmds } {
        param($res, $ctx, $err)
        Set-Busy $false
        foreach ($r in $res) { Write-Log $r.Cmd; if ($r.Out) { Write-Log $r.Out } }
        $failed = @($res | Where-Object { -not $_.Ok })

        if ($err -or $failed.Count -or -not $res.Count) {
            $detail = if ($failed.Count) { $failed[0].Out } elseif ($err) { "$err" } else { 'aucune réponse de netsh' }
            Write-Log "ÉCHEC : $($ctx.Label) : $detail"
            Update-Header -Profiles
            Show-Balloon "Échec : $($ctx.Label)" 'Error'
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
        if ($script:Cfg) { Update-ProfileList $script:Cfg.List.SelectedIndex }
        Update-Header -Profiles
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
            "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$ScriptPath`" -Elevated -Minimized"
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
    # Infrastructure : réanalysée seulement si l'analyse est ancienne ou porte sur une autre carte
    # (certains serveurs DHCP ignorent une seconde demande envoyée quelques secondes après la première)
    if ($s.InfraFor -ne $script:Target -or -not $s.InfraAt -or ((Get-Date) - $s.InfraAt).TotalSeconds -gt 60) { Start-Infra }
    $nic = Get-NicByName $script:Target
    $idx = 0; $own = @(); $ownMac = ''
    if ($nic) {
        try { $idx = $nic.GetIPProperties().GetIPv4Properties().Index } catch {}
        $own = @(Get-LiveIPv4 $nic | ForEach-Object { $_.Ip })
        $ownMac = ($nic.GetPhysicalAddress().GetAddressBytes() | ForEach-Object { '{0:X2}' -f $_ }) -join '-'
    }
    $s.Btn.Enabled = $false; $s.Btn.Text = 'Scan en cours...'; $s.List.Items.Clear()
    $s.Bar.Value = 0; $s.Bar.Visible = $true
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
        # 0-90 % : pings ; 90-99 % : MAC, noms et fabricants ; 100 % : terminé
        $s.Bar.Value = if ($y.Phase -eq 'names') { 95 } elseif ($y.Total) { [int][math]::Min(90, 90 * $y.Done / $y.Total) } else { 0 }
        $s.Status.Text = if ($y.Phase -eq 'names') {
            "Recherche des adresses MAC, des fabricants et des noms... ($($y.Found) trouvé(s))"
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
        $s.Btn.Enabled = $true; $s.Btn.Text = 'Scanner'
        $s.Bar.Value = 100; $s.Bar.Value = 99; $s.Bar.Value = 100   # astuce : saute l'animation de Windows, la barre est pleine tout de suite
        $byIp = @{}
        foreach ($d in $res) { if ($d) { $byIp[$d.Ip] = $d } }
        # Une ligne par adresse de la plage, dans l'ordre ; celles sans réponse en gris
        $s.List.BeginUpdate()
        foreach ($h in $ctx.Hosts) {
            $it = New-Object Windows.Forms.ListViewItem($h)
            $d = $byIp[$h]
            $it.Tag = ''   # nom « de base » ; les rôles (DHCP, passerelle, DNS) sont ajoutés devant
            if ($d) {
                $name = $d.Name
                if ($ctx.Own -contains $h) { $name = ('(ce PC) ' + $name).Trim() }
                $it.Tag = $name
                foreach ($v in $d.Mac, $d.Ping, $d.Vendor, $name) { [void]$it.SubItems.Add("$v") }
            } else {
                foreach ($v in '', '-', '', '') { [void]$it.SubItems.Add($v) }
                $it.ForeColor = [Drawing.Color]::Silver
            }
            [void]$s.List.Items.Add($it)
        }
        $s.List.EndUpdate()
        Update-ScanRoles
        $sec = [math]::Round(((Get-Date) - $ctx.Start).TotalSeconds)
        $s.Status.ForeColor = [Drawing.Color]::ForestGreen
        $s.Status.Text = "✓ Terminé : $($byIp.Count) équipement(s) trouvé(s) sur $($ctx.Hosts.Count) adresse(s) en $sec s. Double-clic = copier l'IP."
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
        Update-SettingsInfo
    } @{}
}

function Copy-ScanIp {
    $s = $script:Scan
    if (-not $s.List.SelectedItems.Count) { return }
    $ip = $s.List.SelectedItems[0].Text
    [Windows.Forms.Clipboard]::SetText($ip)
    $s.Status.Text = "IP copiée : $ip"
}

# ---------------------------------------------------------------- infrastructure réseau

# Ce que Windows sait déjà de la carte (aucune requête réseau)
function Get-AdapterNetInfo($Nic) {
    $info = @{ Ip = ''; Mac = [byte[]](0, 0, 0, 0, 0, 0); Dhcp = $false; DhcpServers = @(); Gateways = @(); Dns = @(); Suffix = '' }
    if (-not $Nic) { return $info }
    $pr = $Nic.GetIPProperties()
    $ipv4 = { param($list) @($list | Where-Object { "$($_.AddressFamily)" -eq 'InterNetwork' -and "$_" -ne '0.0.0.0' } | ForEach-Object { "$_" }) }
    if ("$($Nic.OperationalStatus)" -eq 'Up') { $info.Ip = @(Get-LiveIPv4 $Nic | ForEach-Object { $_.Ip })[0] }
    $info.Mac = $Nic.GetPhysicalAddress().GetAddressBytes()
    try { $info.Dhcp = $pr.GetIPv4Properties().IsDhcpEnabled } catch {}
    $info.DhcpServers = & $ipv4 $pr.DhcpServerAddresses
    $info.Gateways = & $ipv4 @($pr.GatewayAddresses | ForEach-Object { $_.Address })
    $info.Dns = & $ipv4 $pr.DnsAddresses
    $info.Suffix = "$($pr.DnsSuffix)"
    $info
}

# Texte de la ligne + infobulle de détail (sur le texte et sur le ⓘ, affiché seulement s'il y a un détail)
function Set-InfraRow([string]$Key, [string]$Text, $Color, [string]$Tip = '') {
    $s = $script:Scan
    $l = $s.Infra[$Key]; $i = $s.InfraIcon[$Key]
    $l.Text = $Text; $l.ForeColor = $Color
    $s.Tip.SetToolTip($l, $Tip); $s.Tip.SetToolTip($i, $Tip)
    $i.Visible = [bool]$Tip
}

function Start-Infra {
    $s = $script:Scan
    if (-not $s -or $s.Form.IsDisposed) { return }
    $info = Get-AdapterNetInfo (Get-NicByName $script:Target)
    $s.InfraSeq++
    $s.InfraFor = $script:Target
    $s.InfraAt = Get-Date
    foreach ($k in 'Dhcp', 'Gw', 'Dns', 'Domain') { Set-InfraRow $k 'analyse en cours...' ([Drawing.Color]::DimGray) }
    $s.FwBtn.Visible = $false
    $s.InfraBar.Visible = $true
    $s.Roles = @{}
    Write-Log "Infrastructure réseau : analyse de $($script:Target)"
    $args2 = @{ Ip = $info.Ip; Mac = $info.Mac; Gateways = $info.Gateways; Dns = $info.Dns; Suffix = $info.Suffix; RuleName = $DhcpRuleName }
    Start-Background $InfraWork $args2 {
        param($res, $ctx, $err)
        $s = $script:Scan
        if (-not $s -or $s.Form.IsDisposed -or $ctx.Seq -ne $s.InfraSeq) { return }   # fenêtre fermée ou analyse plus récente
        $s.InfraBar.Visible = $false
        $r = @($res)[-1]
        if ($err -or -not $r) {
            Set-InfraRow 'Dhcp' "erreur d'analyse : $err" ([Drawing.Color]::Firebrick)
            foreach ($k in 'Gw', 'Dns', 'Domain') { Set-InfraRow $k '' ([Drawing.Color]::DimGray) }
            return
        }
        Update-InfraPanel $r $ctx.Info
    } @{ Seq = $s.InfraSeq; Info = $info }
}

function Update-InfraPanel($R, $Info) {
    $s = $script:Scan
    $green = [Drawing.Color]::ForestGreen; $orange = [Drawing.Color]::DarkOrange; $red = [Drawing.Color]::Firebrick; $grey = [Drawing.Color]::DimGray
    $offers = @($R.Offers)
    $known = @($Info.DhcpServers)

    $card = $script:Target

    # Durée lisible : « 1 heure », « 30 minutes », « 8 jours »
    $duration = {
        param($sec)
        if ($sec -ge 86400) { $n = [math]::Round($sec / 86400, 1); "$n jour$(if ($n -ge 2) { 's' })" }
        elseif ($sec -ge 3600) { $n = [math]::Round($sec / 3600, 1); "$n heure$(if ($n -ge 2) { 's' })" }
        elseif ($sec -gt 0) { $n = [math]::Round($sec / 60); "$n minute$(if ($n -ge 2) { 's' })" }
        else { 'non indiquée' }
    }
    # Ce qu'un serveur DHCP donnerait à ce PC
    $offerDetail = {
        param($o)
        $mask = if ($o.Mask) { "$($o.Mask) (/$(ConvertTo-Prefix $o.Mask))" } else { 'non indiqué' }
        "   Adresse IP : $($o.Offered)`n   Masque : $mask`n" +
        "   Passerelle : $(if (@($o.Routers).Count) { $o.Routers -join ', ' } else { 'aucune' })`n" +
        "   Serveur DNS : $(if (@($o.Dns).Count) { $o.Dns -join ', ' } else { 'aucun' })`n" +
        "   Durée du bail : $(& $duration $o.Lease)"
    }
    $dhcpIntro = "Un serveur DHCP distribue automatiquement les adresses IP aux appareils réglés en « automatique ».`n" +
                 "L'outil lui a demandé une adresse sans l'accepter : la configuration du PC n'a pas changé.`n`n"
    $leaseNote = "`n`nBail = durée pendant laquelle l'adresse reste réservée à l'appareil avant d'être renouvelée."

    # --- Serveur DHCP
    if (-not $Info.Ip) {
        Set-InfraRow 'Dhcp' 'carte non connectée : rien à analyser' $grey `
            "La carte « $card » n'a pas d'adresse IP (câble débranché ou réseau absent) : impossible d'interroger le réseau."
    } elseif ($offers.Count -gt 1) {
        $tip = $dhcpIntro + "⚠ Plusieurs serveurs DHCP répondent sur le même réseau. Ils se contredisent : chaque appareil reçoit son adresse " +
               "de l'un ou de l'autre, au hasard. Cause fréquente : une box ou un routeur branché par erreur.`n"
        foreach ($o in $offers) { $tip += "`nServeur $($o.Server) donnerait à ce PC :`n" + (& $offerDetail $o) + "`n" }
        Set-InfraRow 'Dhcp' ("⚠ $($offers.Count) serveurs DHCP répondent : " + (($offers | ForEach-Object { $_.Server }) -join ', ') + ' (conflit)') $red ($tip + $leaseNote)
    } elseif ($offers.Count -eq 1) {
        $o = $offers[0]
        Set-InfraRow 'Dhcp' "$($o.Server) répond : il donnerait l'adresse $($o.Offered) à ce PC" $green `
            ($dhcpIntro + "Serveur $($o.Server) donnerait à ce PC :`n" + (& $offerDetail $o) + $leaseNote)
    } else {
        $noDhcp = "Les appareils réglés en « automatique » n'obtiendront pas d'adresse : ils prendront une adresse de secours en 169.254.x.x. " +
                  "Il faut leur donner une IP fixe."
        $fw = if ($R.Blocked) { "`n`nLe pare-feu Windows bloque peut-être les réponses : le bouton « Autoriser la détection DHCP » permet de le vérifier." } else { '' }
        if ($R.ProbeError) {
            Set-InfraRow 'Dhcp' 'interrogation impossible' $red ($dhcpIntro + "Erreur : $($R.ProbeError)")
        } elseif ($Info.Dhcp -and $known.Count) {
            Set-InfraRow 'Dhcp' "$($known -join ', ') n'a pas répondu à la demande" $red `
                ($dhcpIntro + "Windows indique que la carte « $card » a reçu son adresse de $($known -join ', '), mais ce serveur n'a pas répondu en 3 secondes. " +
                 "Il est peut-être arrêté ou lent : les appareils risquent de ne plus obtenir d'adresse.$fw")
        } else {
            Set-InfraRow 'Dhcp' "aucun serveur DHCP n'a répondu" $red ($dhcpIntro + "Aucune réponse en 3 secondes. $noDhcp$fw")
        }
        $s.FwBtn.Visible = [bool]$R.Blocked
    }

    # --- Passerelle et DNS : ✓ répond / ✗ ne répond pas, et d'où vient l'adresse (expliqué dans l'infobulle)
    $line = {
        param($list, [bool]$fem)
        (@($list) | ForEach-Object {
            $state = if ($_.Ok) { '✓ répond' } else { '✗ ne répond pas' }
            $src = if ($_.Source -eq 'DHCP') { 'donné' + $(if ($fem) { 'e' }) + ' par le DHCP' } else { 'réglé' + $(if ($fem) { 'e' }) + ' sur ce PC' }
            "$($_.Ip) $state ($src)"
        }) -join '   ·   '
    }
    $srcTip = {
        param($x, [bool]$fem)
        if ($x.Source -eq 'DHCP') { 'adresse donnée par le serveur DHCP (celle que recevraient les appareils en « automatique »)' }
        else { "adresse réglée dans la configuration de la carte « $card » de ce PC" }
    }
    $gws = @($R.Gateways); $dns = @($R.Dns)
    $gwIntro = "Passerelle = le routeur par lequel les appareils sortent du réseau local (vers Internet ou d'autres réseaux).`n"
    if ($gws.Count) {
        $tip = $gwIntro
        foreach ($x in $gws) {
            $st = if ($x.Ok) { "répond au ping en $($x.Ms) ms" } else { 'ne répond pas au ping : éteinte, absente, ou elle bloque le ping' }
            $tip += "`n• $($x.Ip) : $st.`n   Origine : $(& $srcTip $x $true)."
        }
        Set-InfraRow 'Gw' (& $line $gws $true) $(if (@($gws | Where-Object { -not $_.Ok }).Count) { $red } else { $green }) $tip
    } else {
        Set-InfraRow 'Gw' 'aucune' $grey ($gwIntro + "`nAucune passerelle n'est réglée sur ce PC ni donnée par un DHCP. " +
            "C'est normal sur un réseau d'automates isolé : les équipements ne communiquent qu'entre eux.")
    }
    $dnsIntro = "Serveur DNS = traduit les noms (ex. www.google.fr) en adresses IP. L'outil lui a envoyé une question de test.`n"
    if ($dns.Count) {
        $tip = $dnsIntro
        foreach ($x in $dns) {
            $st = if ($x.Ok) { 'a répondu à la question de test' } else { "n'a pas répondu : ce n'est pas (ou plus) un serveur DNS, ou il est injoignable" }
            $tip += "`n• $($x.Ip) : $st.`n   Origine : $(& $srcTip $x $false)."
        }
        Set-InfraRow 'Dns' (& $line $dns $false) $(if (@($dns | Where-Object { -not $_.Ok }).Count) { $red } else { $green }) $tip
    } else {
        Set-InfraRow 'Dns' 'aucun' $grey ($dnsIntro + "`nAucun serveur DNS n'est réglé sur ce PC ni donné par un DHCP : " +
            "les appareils ne pourront joindre les autres que par leur adresse IP. Normal sur un réseau d'automates isolé.")
    }
    $domTip = "Domaine = nom du réseau, souvent celui de l'entreprise (ex. entreprise.local), donné par le DHCP ou réglé sur la carte.`n" +
              "Les appareils l'ajoutent aux noms courts (« serveur » devient « serveur.entreprise.local »)."
    if ($R.Domain) { Set-InfraRow 'Domain' $R.Domain ([Drawing.Color]::Black) $domTip }
    else { Set-InfraRow 'Domain' 'aucun' $grey ($domTip + "`n`n« aucun » est normal sur un petit réseau ou un réseau d'automates.") }

    # --- Rôles affichés dans la colonne Nom de la liste
    $roles = @{}
    $add = { param($ip, $tag) if (-not $roles.ContainsKey($ip)) { $roles[$ip] = @() }; if ($roles[$ip] -notcontains $tag) { $roles[$ip] += $tag } }
    foreach ($o in $offers) { & $add $o.Server '[DHCP]' }
    if (-not $offers.Count) { foreach ($k in $known) { & $add $k '[DHCP]' } }
    foreach ($x in $gws) { & $add $x.Ip '[Passerelle]' }
    foreach ($x in $dns) { & $add $x.Ip '[DNS]' }
    $s.Roles = $roles
    Update-ScanRoles
    Write-Log ("Infrastructure : DHCP=" + (($offers | ForEach-Object { $_.Server }) -join ',') + " passerelles=" + (($gws | ForEach-Object { $_.Ip }) -join ',') + " dns=" + (($dns | ForEach-Object { $_.Ip }) -join ',') + " bloqué=$($R.Blocked) erreur=$($R.ProbeError)")
}

# Colonne Nom = rôles + nom de base (conservé dans Tag)
function Update-ScanRoles {
    $s = $script:Scan
    if (-not $s -or $s.Form.IsDisposed -or -not $s.List.Items.Count) { return }
    foreach ($it in $s.List.Items) {
        $tags = $s.Roles[$it.Text]
        $it.SubItems[4].Text = ((@($tags) -join ' ') + ' ' + "$($it.Tag)").Trim()
    }
}

# Autorise les réponses DHCP vers PowerShell (sur demande, après confirmation) :
# supprime les règles « Windows PowerShell » qui bloquent tout le trafic entrant (créées quand on refuse
# l'alerte du pare-feu) et ajoute une règle limitée : entrant, UDP, port local 68, depuis le port 67.
function Enable-DhcpFirewall {
    $exe = (Get-Process -Id $PID).Path
    $blocks = @(Get-NetFirewallApplicationFilter | Where-Object { $_.Program -like '*\powershell.exe' } | Get-NetFirewallRule |
        Where-Object { "$($_.Direction)" -eq 'Inbound' -and "$($_.Action)" -eq 'Block' -and "$($_.PolicyStoreSourceType)" -eq 'Local' })
    $txt = "Modifier le pare-feu Windows pour permettre la détection des serveurs DHCP ?`n`n"
    if ($blocks.Count) { $txt += "• Suppression de $($blocks.Count) règle(s) « $($blocks[0].DisplayName) » qui bloquent tout le trafic entrant vers PowerShell.`n" }
    $txt += "• Ajout de la règle « $DhcpRuleName » : entrant, UDP, port local 68, depuis le port 67, uniquement pour $exe."
    $ans = [Windows.Forms.MessageBox]::Show($txt, $AppName, 'YesNo', 'Question')
    if ($ans -ne 'Yes') { return }
    try {
        foreach ($b in $blocks) { Remove-NetFirewallRule -Name $b.Name -ErrorAction Stop; Write-Log "Pare-feu : règle supprimée « $($b.DisplayName) » ($($b.Name))" }
        if (-not (Get-NetFirewallRule -DisplayName $DhcpRuleName -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -DisplayName $DhcpRuleName -Direction Inbound -Action Allow -Protocol UDP -LocalPort 68 -RemotePort 67 -Program $exe -Profile Any -ErrorAction Stop | Out-Null
            Write-Log "Pare-feu : règle ajoutée « $DhcpRuleName »"
        }
    } catch {
        Write-Log "Pare-feu : échec : $_"
        Show-Message "Impossible de modifier le pare-feu :`n`n$_" 'Error'
        return
    }
    Start-Infra
}

# ================================================================ icônes et profil actif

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

# ================================================================ fenêtre principale

# En-tête (toujours visible) : carte réseau, profil à appliquer, adresse actuelle
function Update-Header([switch]$Profiles) {
    $h = $script:Hdr
    if (-not $h) { return }
    $nic = Get-NicByName $script:Target
    if ($script:Busy) {
        $h.State.Text = '⏳ Application en cours...'; $h.State.ForeColor = [Drawing.Color]::DimGray
    } else {
        $mode = ''
        if ($nic) { $mode = if ((Get-AdapterRegConfig $nic).Dhcp) { '   ·   automatique (DHCP)' } else { '   ·   IP fixe' } }
        $h.State.Text = (Get-AdapterState $nic) + $mode; $h.State.ForeColor = [Drawing.Color]::Black
    }
    $h.Apply.Enabled = -not $script:Busy

    if ($Profiles) {
        # Liste des profils : présélectionne celui qui correspond à la config actuelle de la carte
        $list = @(Get-Profiles)
        $script:HdrProfiles = $list
        $active = Get-ActiveProfile $nic $list
        $pc = $h.Profile
        $pc.BeginUpdate(); $pc.Items.Clear()
        $script:HdrOffset = 0
        if (-not $list.Count) {
            [void]$pc.Items.Add('Aucun profil : voir l''onglet Profils')
        } elseif (-not $active) {
            [void]$pc.Items.Add('Choisir un profil...')
            $script:HdrOffset = 1
        }
        foreach ($p in $list) { [void]$pc.Items.Add((Format-ProfileChoice $p)) }
        $sel = 0
        if ($active) { for ($k = 0; $k -lt $list.Count; $k++) { if ($list[$k].name -eq $active.name) { $sel = $k } } }
        $pc.SelectedIndex = $sel
        $pc.EndUpdate()
        $pc.Enabled = $list.Count -gt 0
    }
    Update-QuickAddresses
}

# Barre d'état en bas de la fenêtre (remplace les notifications de l'ancienne icône)
function Show-Balloon([string]$Text, [string]$Icon = 'Info') {
    if (-not $script:StatusLbl) { return }
    $t = ($Text -replace "`r?`n", '  —  ').Trim()
    switch ($Icon) {
        'Warning' { $script:StatusLbl.ForeColor = [Drawing.Color]::Firebrick; if ($t -notmatch '^[✗⚠]') { $t = '⚠ ' + $t } }
        'Error'   { $script:StatusLbl.ForeColor = [Drawing.Color]::Firebrick }
        default   { $script:StatusLbl.ForeColor = [Drawing.Color]::ForestGreen }
    }
    $script:StatusLbl.Text = "$(Get-Date -Format 'HH:mm')   $t"
}

# Application en cours : logo estompé et en-tête « en cours »
function Set-Busy([bool]$Busy) {
    $script:Busy = $Busy
    if ($script:Main) { $script:Main.Icon = if ($Busy) { $script:BusyWinIcon } else { $script:WinIcon } }
    Update-Header
}

function Invoke-HeaderProfile {
    $i = $script:Hdr.Profile.SelectedIndex - $script:HdrOffset
    $list = @($script:HdrProfiles)
    if ($i -lt 0 -or $i -ge $list.Count) { Show-Message 'Choisis un profil dans la liste.' 'Warning'; return }
    Invoke-Profile $list[$i]
}

# ---------------------------------------------------------------- onglet Profils

function Build-ProfilesTab($Page) {
    $f = $Page
    $c = @{ Form = $script:Main }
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
        Update-Header -Profiles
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
    $c.SaveBtn = Add-Button $f 'Enregistrer' $x1 306 225 {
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
        Update-Header -Profiles
        $c.Status.Text = $(if ($isNew) { "Profil créé : $($p.name)" } else { "Profil modifié : $($p.name)" })
    }

    $c.Status = Add-Label $f "Les profils s'appliquent depuis le haut de la fenêtre.   Fichier : $ProfilesFile" 12 350 720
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

    Clear-ProfileForm
    Update-ProfileList
}

# ---------------------------------------------------------------- onglet IP rapide

function Build-QuickTab($Page) {
    $q = @{ Form = $script:Main }
    $script:QuickUi = $q

    $g = New-Object Windows.Forms.GroupBox
    $g.Text = 'Appliquer une adresse sur la carte choisie en haut'; $g.Location = New-Object Drawing.Point(12, 12); $g.Size = New-Object Drawing.Size(400, 262)
    $Page.Controls.Add($g)
    $x0 = 14; $x1 = 135; $w = 245; $y = 26; $dy = 30
    [void](Add-Label $g 'Adresse IP' $x0 $y 115);    $q.Ip = Add-TextBox $g $x1 $y $w 'ex : 192.168.1.50'; $y += $dy
    [void](Add-Label $g 'Masque' $x0 $y 115);        $q.Mask = Add-TextBox $g $x1 $y $w '255.255.255.0 ou 24'; $y += $dy
    [void](Add-Label $g 'Passerelle' $x0 $y 115);    $q.Gw = Add-TextBox $g $x1 $y $w 'optionnel'; $y += $dy
    [void](Add-Label $g 'Tester (ping)' $x0 $y 115); $q.Ping = Add-TextBox $g $x1 $y $w 'optionnel'; $y += $dy
    $q.Add = New-Object Windows.Forms.CheckBox
    $q.Add.Text = "Ajouter à l'adresse actuelle (garder l'existante)"
    $q.Add.Location = New-Object Drawing.Point($x0, $y); $q.Add.AutoSize = $true
    $g.Controls.Add($q.Add); $y += $dy
    [void](Add-Label $g 'Enregistrer sous' $x0 $y 115); $q.Save = Add-TextBox $g $x1 $y $w 'nom de profil, optionnel'; $y += $dy + 6
    $q.Mask.Text = '255.255.255.0'

    $q.Add.add_CheckedChanged({
        $q = $script:QuickUi
        $q.Gw.Enabled = -not $q.Add.Checked
        $q.Save.Enabled = -not $q.Add.Checked
    })

    $q.Btn = Add-Button $g 'Appliquer' $x1 $y $w {
        $q = $script:QuickUi
        $adapter = $script:Target; $ip = $q.Ip.Text.Trim(); $mask = ConvertTo-Mask $q.Mask.Text
        $ping = $q.Ping.Text.Trim()
        if (-not $adapter)          { Show-Message 'Choisis une carte réseau en haut de la fenêtre.' 'Warning'; return }
        if (-not (Test-IPv4 $ip))   { Show-Message 'Adresse IP invalide.' 'Warning'; return }
        if (-not (Test-IPv4 $mask)) { Show-Message 'Masque invalide (ex : 255.255.255.0 ou 24).' 'Warning'; return }
        if ($ping -and $ping -notmatch '^[A-Za-z0-9.\-]+$') { Show-Message 'Cible ping invalide.' 'Warning'; return }

        $extra = @{
            SaveAs = ''
            OnOk   = {
                param($x)
                if ($x.SaveAs) {
                    $list = [Collections.ArrayList]@(Get-Profiles)
                    $idx = -1
                    for ($k = 0; $k -lt $list.Count; $k++) { if ($list[$k].name -eq $x.SaveAs) { $idx = $k } }
                    if ($idx -ge 0) { $list[$idx] = $x.Profile } else { [void]$list.Add($x.Profile) }
                    Save-Profiles $list
                    Update-ProfileList
                }
                $q = $script:QuickUi
                foreach ($t in $q.Ip, $q.Gw, $q.Ping, $q.Save) { $t.Text = '' }
                $q.Add.Checked = $false
                $q.Btn.Enabled = $true; $q.Btn.Text = 'Appliquer'
            }
            OnFail = { param($x) $script:QuickUi.Btn.Enabled = $true; $script:QuickUi.Btn.Text = 'Appliquer' }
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

    # Adresses actuelles de la carte, avec retrait d'une adresse quand il y en a plusieurs
    $g2 = New-Object Windows.Forms.GroupBox
    $g2.Text = 'Adresses de la carte'; $g2.Location = New-Object Drawing.Point(426, 12); $g2.Size = New-Object Drawing.Size(306, 262)
    $Page.Controls.Add($g2)
    $q.Addr = New-Object Windows.Forms.ListBox
    $q.Addr.Location = New-Object Drawing.Point(14, 26); $q.Addr.Size = New-Object Drawing.Size(278, 150); $q.Addr.IntegralHeight = $false
    $g2.Controls.Add($q.Addr)
    $q.RemoveBtn = Add-Button $g2 "Retirer l'adresse sélectionnée" 14 184 278 {
        $q = $script:QuickUi
        $ip = "$($q.Addr.SelectedItem)" -replace '/.*$', ''
        if (-not $ip) { Show-Message 'Sélectionne une adresse dans la liste.' 'Warning'; return }
        $ans = [Windows.Forms.MessageBox]::Show("Retirer l'adresse $ip de la carte « $($script:Target) » ?", $AppName, 'YesNo', 'Question')
        if ($ans -eq 'Yes') { Remove-ExtraIp $script:Target $ip }
    }
    $q.AddrNote = Add-Label $g2 '' 14 216 278
    $q.AddrNote.Height = 40; $q.AddrNote.ForeColor = [Drawing.Color]::DimGray
}

function Update-QuickAddresses {
    $q = $script:QuickUi
    if (-not $q -or -not $q.Addr) { return }
    $nic = Get-NicByName $script:Target
    $q.Addr.BeginUpdate(); $q.Addr.Items.Clear()
    $static = $false
    if ($nic) {
        $c = Get-AdapterRegConfig $nic
        $static = -not $c.Dhcp
        if ($static) { foreach ($a in $c.Addresses) { [void]$q.Addr.Items.Add("$($a.Ip)/$(ConvertTo-Prefix $a.Mask)") } }
        else { foreach ($a in Get-LiveIPv4 $nic) { [void]$q.Addr.Items.Add("$($a.Ip)/$($a.Prefix)") } }
    }
    $q.Addr.EndUpdate()
    $q.RemoveBtn.Enabled = $static -and $q.Addr.Items.Count -gt 1 -and -not $script:Busy
    $q.AddrNote.Text = if (-not $nic) { 'Carte introuvable.' }
                       elseif (-not $static) { 'Carte en DHCP : adresse donnée automatiquement, rien à retirer.' }
                       elseif ($q.Addr.Items.Count -le 1) { 'Une seule adresse : on ne peut retirer que les adresses en plus.' }
                       else { 'Sélectionne une adresse en plus puis « Retirer ».' }
}

# ---------------------------------------------------------------- onglet Découverte réseau

function Build-DiscoveryTab($Page) {
    $f = $Page
    $s = @{ Form = $script:Main; InfraSeq = 0; Roles = @{}; InfraFor = '' }
    $script:Scan = $s
    [void](Add-Label $f 'Scanner de' 12 12 75);  $s.From = Add-TextBox $f 90 12 130 'ex : 192.168.1.1'
    [void](Add-Label $f 'à' 228 12 15);  $s.To = Add-TextBox $f 246 12 130 'ex : 192.168.1.254'
    $s.Btn = Add-Button $f 'Scanner' 590 10 142 { Start-Scan }

    # Cadre « Infrastructure réseau » : serveur(s) DHCP, passerelle, DNS, domaine
    $g = New-Object Windows.Forms.GroupBox
    $g.Text = 'Infrastructure réseau'; $g.Location = New-Object Drawing.Point(12, 46); $g.Size = New-Object Drawing.Size(720, 124)
    $f.Controls.Add($g)
    $s.Infra = @{}; $s.InfraIcon = @{}
    # Infobulles : explications détaillées au survol de la ligne ou du ⓘ
    $s.Tip = New-Object Windows.Forms.ToolTip
    $s.Tip.AutoPopDelay = 30000; $s.Tip.InitialDelay = 200; $s.Tip.ReshowDelay = 100
    $y = 22
    foreach ($row in @(@('Dhcp', 'Serveur DHCP'), @('Gw', 'Passerelle'), @('Dns', 'Serveur DNS'), @('Domain', 'Domaine'))) {
        [void](Add-Label $g $row[1] 12 $y 100)
        $v = Add-Label $g '' 115 $y 442
        $v.AutoEllipsis = $true
        $s.Infra[$row[0]] = $v
        $i = Add-Label $g 'ⓘ' 560 ($y - 1) 18
        $i.ForeColor = [Drawing.Color]::SteelBlue; $i.Cursor = [Windows.Forms.Cursors]::Help; $i.Visible = $false
        $i.Font = New-Object Drawing.Font('Segoe UI', 10)
        $s.InfraIcon[$row[0]] = $i
        $y += 24
    }
    [void](Add-Button $g 'Actualiser' 590 18 118 { Start-Infra })
    $s.FwBtn = Add-Button $g "Autoriser la`ndétection DHCP" 590 52 118 { Enable-DhcpFirewall }
    $s.FwBtn.Height = 44; $s.FwBtn.Visible = $false
    # Barre animée pendant l'analyse de l'infrastructure
    $s.InfraBar = New-Object Windows.Forms.ProgressBar
    $s.InfraBar.Location = New-Object Drawing.Point(590, 104); $s.InfraBar.Size = New-Object Drawing.Size(118, 10)
    $s.InfraBar.Style = 'Marquee'; $s.InfraBar.MarqueeAnimationSpeed = 30; $s.InfraBar.Visible = $false
    $g.Controls.Add($s.InfraBar)
    foreach ($k in 'Dhcp', 'Gw', 'Dns', 'Domain') { $s.Infra[$k].Text = '-'; $s.Infra[$k].ForeColor = [Drawing.Color]::DimGray }

    $s.List = New-Object Windows.Forms.ListView
    $s.List.Location = New-Object Drawing.Point(12, 180); $s.List.Size = New-Object Drawing.Size(720, 316)
    $s.List.View = 'Details'; $s.List.FullRowSelect = $true; $s.List.GridLines = $true; $s.List.MultiSelect = $false
    foreach ($col in @(@('Adresse IP', 105), @('Adresse MAC', 125), @('Ping', 70), @('Fabricant', 195), @('Nom', 200))) {
        [void]$s.List.Columns.Add($col[0], $col[1])
    }
    $f.Controls.Add($s.List)
    $s.List.add_DoubleClick({ Copy-ScanIp })

    # Barre de progression du scan (remplie selon le nombre d'adresses testées)
    $s.Bar = New-Object Windows.Forms.ProgressBar
    $s.Bar.Location = New-Object Drawing.Point(12, 504); $s.Bar.Size = New-Object Drawing.Size(569, 12)
    $s.Bar.Minimum = 0; $s.Bar.Maximum = 100; $s.Bar.Visible = $false
    $f.Controls.Add($s.Bar)
    $s.Status = Add-Label $f 'Indique la plage à scanner, puis clique sur Scanner.' 12 518 569
    $s.Status.ForeColor = [Drawing.Color]::DimGray
    [void](Add-Button $f "Copier l'IP" 590 506 142 { Copy-ScanIp })

    $r = Get-AdapterRange $script:Target
    $s.From.Text = $r[0]; $s.To.Text = $r[1]
}

# ---------------------------------------------------------------- onglet Paramètres

function Build-SettingsTab($Page) {
    $p = @{}
    $script:SetUi = $p
    $g = New-Object Windows.Forms.GroupBox
    $g.Text = 'Lancement'; $g.Location = New-Object Drawing.Point(12, 12); $g.Size = New-Object Drawing.Size(720, 112)
    $Page.Controls.Add($g)
    $p.Auto = New-Object Windows.Forms.CheckBox
    $p.Auto.Text = "Démarrer avec Windows (la fenêtre s'ouvre réduite dans la barre des tâches)"
    $p.Auto.Location = New-Object Drawing.Point(14, 26); $p.Auto.AutoSize = $true
    $p.Auto.Checked = $script:Autostart
    $g.Controls.Add($p.Auto)
    $p.Auto.add_CheckedChanged({
        $p = $script:SetUi
        if ($p.Auto.Checked -eq $script:Autostart) { return }
        try {
            Set-Autostart $p.Auto.Checked
            $script:Autostart = Test-Autostart
            Show-Balloon $(if ($script:Autostart) { 'Démarrage avec Windows activé.' } else { 'Démarrage avec Windows désactivé.' })
        } catch {
            Write-Log "Erreur démarrage auto : $_"
            Show-Message "Impossible de modifier le démarrage automatique :`n$_" 'Error'
            $p.Auto.Checked = $script:Autostart
        }
    })
    [void](Add-Button $g 'Créer les raccourcis (Bureau et menu Démarrer)' 14 58 330 {
        try {
            $made = New-AppShortcuts
            Show-Balloon "Raccourcis créés : $($made -join ' et ')."
        } catch {
            Write-Log "Raccourcis : échec : $_"
            Show-Message "Impossible de créer les raccourcis :`n`n$_" 'Error'
        }
    })
    $note = Add-Label $g "Ils lancent l'application avec son logo ; ensuite, clic droit sur l'icône de la barre des tâches > Épingler." 352 62 360
    $note.Height = 40; $note.ForeColor = [Drawing.Color]::DimGray

    $g2 = New-Object Windows.Forms.GroupBox
    $g2.Text = 'Fichiers'; $g2.Location = New-Object Drawing.Point(12, 136); $g2.Size = New-Object Drawing.Size(720, 112)
    $Page.Controls.Add($g2)
    [void](Add-Button $g2 'Ouvrir le journal' 14 26 200 { if (Test-Path $LogFile) { Start-Process notepad.exe $LogFile } })
    [void](Add-Button $g2 'Ouvrir le dossier des profils' 224 26 200 { Start-Process explorer.exe $AppDir })
    [void](Add-Button $g2 'Mettre à jour la liste des fabricants' 14 66 260 { Update-VendorList })
    $p.Vendor = Add-Label $g2 '' 284 70 420
    $p.Vendor.ForeColor = [Drawing.Color]::DimGray
    Update-SettingsInfo

    $info = Add-Label $Page ("Profils : $ProfilesFile`nJournal : $LogFile`nScript : $ScriptPath") 12 262 720
    $info.Height = 60; $info.ForeColor = [Drawing.Color]::DimGray
}

function Update-SettingsInfo {
    $p = $script:SetUi
    if (-not $p) { return }
    $vf = Get-Item $VendorFile -ErrorAction SilentlyContinue
    $p.Vendor.Text = if ($vf) { "Liste du $($vf.LastWriteTime.ToString('dd/MM/yyyy')) (mise à jour possible une fois par semaine)." }
                     else { "Liste absente : la colonne Fabricant de la découverte restera vide." }
}

# ---------------------------------------------------------------- raccourcis et icône .ico

# Logo recadré sur le dessin, à la taille voulue ; $Opacity < 1 = version estompée
function New-LogoBitmap([int]$Size = 32, [float]$Opacity = 1.0) {
    $file = Join-Path (Split-Path $ScriptPath) 'logo.png'
    if (-not (Test-Path $file)) { return $null }
    $src = New-Object Drawing.Bitmap($file)
    try {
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
        $bmp = New-Object Drawing.Bitmap($Size, $Size)
        $g = [Drawing.Graphics]::FromImage($bmp)
        $g.InterpolationMode = 'HighQualityBicubic'; $g.SmoothingMode = 'AntiAlias'; $g.PixelOffsetMode = 'HighQuality'
        $attr = New-Object Drawing.Imaging.ImageAttributes
        $cm = New-Object Drawing.Imaging.ColorMatrix
        $cm.Matrix33 = $Opacity
        $attr.SetColorMatrix($cm)
        $g.DrawImage($src, (New-Object Drawing.Rectangle(0, 0, $Size, $Size)), [float]($cx - $side / 2), [float]($cy - $side / 2), [float]$side, [float]$side, [Drawing.GraphicsUnit]::Pixel, $attr)
        $g.Dispose()
        return $bmp
    } finally { $src.Dispose() }
}

function New-LogoIcon([float]$Opacity = 1.0, [int]$Size = 32) {
    try {
        $bmp = New-LogoBitmap $Size $Opacity
        if (-not $bmp) { return $null }
        return [Drawing.Icon]::FromHandle($bmp.GetHicon())
    } catch {
        Write-Log "Logo illisible : $_"
        return $null
    }
}

# Fichier .ico multi-tailles (16 à 256 px, images PNG) pour les raccourcis
function Save-AppIco([string]$Path) {
    $sizes = 16, 24, 32, 48, 64, 256
    $pngs = foreach ($sz in $sizes) {
        $b = New-LogoBitmap $sz
        if (-not $b) { throw 'logo.png introuvable' }
        $ms = New-Object IO.MemoryStream
        $b.Save($ms, [Drawing.Imaging.ImageFormat]::Png); $b.Dispose()
        , $ms.ToArray()
    }
    $fs = [IO.File]::Create($Path)
    $w = New-Object IO.BinaryWriter($fs)
    try {
        $w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count)
        $offset = 6 + 16 * $sizes.Count
        for ($i = 0; $i -lt $sizes.Count; $i++) {
            $sz = $sizes[$i]; $len = $pngs[$i].Length
            $w.Write([byte]$(if ($sz -ge 256) { 0 } else { $sz })); $w.Write([byte]$(if ($sz -ge 256) { 0 } else { $sz }))
            $w.Write([byte]0); $w.Write([byte]0); $w.Write([uint16]1); $w.Write([uint16]32)
            $w.Write([uint32]$len); $w.Write([uint32]$offset)
            $offset += $len
        }
        foreach ($png in $pngs) { $w.Write([byte[]]$png) }
    } finally { $w.Close() }
}

# Raccourcis Bureau + menu Démarrer : lancent le script sans fenêtre console, avec le logo
function New-AppShortcuts {
    $ico = Join-Path $AppDir 'IPTrayManager.ico'
    Save-AppIco $ico
    $sh = New-Object -ComObject WScript.Shell
    $made = @()
    foreach ($place in @(@('Bureau', [Environment]::GetFolderPath('Desktop')), @('menu Démarrer', [Environment]::GetFolderPath('Programs')))) {
        $lnk = $sh.CreateShortcut((Join-Path $place[1] "$AppName.lnk"))
        $lnk.TargetPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $lnk.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$ScriptPath`""
        $lnk.WorkingDirectory = Split-Path $ScriptPath
        $lnk.IconLocation = "$ico,0"
        $lnk.WindowStyle = 7   # réduit : pas de fenêtre console visible au lancement
        $lnk.Description = 'Profils IP et découverte réseau'
        $lnk.Save()
        $made += $place[0]
        Write-Log "Raccourci créé : $($lnk.FullName)"
    }
    $made
}

# ---------------------------------------------------------------- construction de la fenêtre

function Build-MainWindow {
    $m = New-Object Windows.Forms.Form
    $m.Text = $AppName; $m.Font = $UiFont; $m.Icon = $script:WinIcon
    $m.ClientSize = New-Object Drawing.Size(780, 712)
    $m.FormBorderStyle = 'FixedSingle'; $m.MaximizeBox = $false; $m.StartPosition = 'CenterScreen'
    $script:Main = $m

    # --- En-tête
    $h = @{}
    $script:Hdr = $h
    $hg = New-Object Windows.Forms.GroupBox
    $hg.Text = 'Carte réseau et profil'; $hg.Location = New-Object Drawing.Point(12, 8); $hg.Size = New-Object Drawing.Size(756, 84)
    $m.Controls.Add($hg)
    [void](Add-Label $hg 'Carte réseau' 14 22 104)
    $h.Adapter = New-AdapterCombo $hg 122 22 190
    $h.Adapter.add_SelectedIndexChanged({ Set-TargetAdapter "$($script:Hdr.Adapter.SelectedItem)" })
    [void](Add-Label $hg 'Profil' 328 22 45)
    $h.Profile = New-Object Windows.Forms.ComboBox
    $h.Profile.Location = New-Object Drawing.Point(376, 22); $h.Profile.Width = 240; $h.Profile.DropDownStyle = 'DropDownList'
    $hg.Controls.Add($h.Profile)
    $h.Apply = Add-Button $hg 'Appliquer le profil' 626 20 118 { Invoke-HeaderProfile }
    [void](Add-Label $hg 'Adresse actuelle' 14 52 104)
    $h.State = Add-Label $hg '' 122 52 622
    $h.State.Font = New-Object Drawing.Font($UiFont, [Drawing.FontStyle]::Bold)

    # --- Onglets
    $tabs = New-Object Windows.Forms.TabControl
    $tabs.Location = New-Object Drawing.Point(12, 100); $tabs.Size = New-Object Drawing.Size(756, 578)
    $m.Controls.Add($tabs)
    $script:Tabs = $tabs
    $pages = @{}
    foreach ($t in @(@('Profils', 'Profils'), @('Quick', 'IP rapide'), @('Disco', 'Découverte réseau'), @('Settings', 'Paramètres'))) {
        $pg = New-Object Windows.Forms.TabPage($t[1])
        $pg.UseVisualStyleBackColor = $true
        [void]$tabs.TabPages.Add($pg)
        $pages[$t[0]] = $pg
    }
    $script:Pages = $pages
    Build-ProfilesTab $pages.Profils
    Build-QuickTab $pages.Quick
    Build-DiscoveryTab $pages.Disco
    Build-SettingsTab $pages.Settings

    # Touche Entrée = bouton principal de l'onglet ; la découverte s'analyse à la première ouverture de l'onglet
    $tabs.add_SelectedIndexChanged({
        $pg = $script:Tabs.SelectedTab
        $script:Main.AcceptButton = if ($pg -eq $script:Pages.Profils) { $script:Cfg.SaveBtn }
                                    elseif ($pg -eq $script:Pages.Quick) { $script:QuickUi.Btn }
                                    elseif ($pg -eq $script:Pages.Disco) { $script:Scan.Btn }
                                    else { $null }
        if ($pg -eq $script:Pages.Disco -and $script:Scan.InfraFor -ne $script:Target) { Start-Infra }
    })
    $m.AcceptButton = $script:Cfg.SaveBtn

    # --- Barre d'état
    $ss = New-Object Windows.Forms.StatusStrip
    $script:StatusLbl = New-Object Windows.Forms.ToolStripStatusLabel
    $script:StatusLbl.Spring = $true; $script:StatusLbl.TextAlign = 'MiddleLeft'
    $script:StatusLbl.Text = 'Prêt.'
    [void]$ss.Items.Add($script:StatusLbl)
    $m.Controls.Add($ss)

    # Rafraîchit l'adresse affichée (câble branché/débranché, changement fait ailleurs)
    $script:Refresh = New-Object Windows.Forms.Timer
    $script:Refresh.Interval = 3000
    $script:Refresh.add_Tick({ if (-not $script:Busy -and $script:Main.WindowState -ne 'Minimized') { Update-Header } })
    $script:Refresh.Start()

    Update-Header -Profiles
    $m
}

# ================================================================ démarrage

$script:WinIcon     = New-LogoIcon 1.0 64
$script:BusyWinIcon = New-LogoIcon 0.4 64
if (-not $script:WinIcon)     { $script:WinIcon     = New-AppIcon ([Drawing.Color]::FromArgb(40, 120, 220)) }
if (-not $script:BusyWinIcon) { $script:BusyWinIcon = New-AppIcon ([Drawing.Color]::FromArgb(230, 140, 30)) }
$script:Autostart      = Test-Autostart
$script:Busy           = $false
$script:Profiles       = @()
$script:Target         = Get-TargetAdapter
$script:VendorCache    = @{}      # fabricants.txt en mémoire (chargé au premier scan)
$script:VendorUpdating = $false
$script:HdrProfiles    = @()
$script:HdrOffset      = 0

$main = Build-MainWindow
if ($Minimized) { $main.WindowState = 'Minimized' }
Write-Log 'Fenêtre prête'
[Windows.Forms.Application]::Run($main)
Write-Log 'Arrêt'
