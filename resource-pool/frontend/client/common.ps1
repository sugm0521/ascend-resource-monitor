$ErrorActionPreference = 'Stop'

function Read-JsonFile([string]$Path) {
    Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
}

function Write-JsonFile($Value, [string]$Path) {
    $Value | ConvertTo-Json -Depth 16 | Set-Content -LiteralPath $Path -Encoding UTF8
}

function Get-FreeClientPorts([int]$PreferredWebPort = 0) {
    $reserved=@()
    try {
        foreach ($index in 0..2) {
            $port=if($index -eq 0 -and $PreferredWebPort -ge 1024 -and $PreferredWebPort -le 65535){$PreferredWebPort}else{0}
            $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,$port)
            $listener.ExclusiveAddressUse=$true
            try {$listener.Start()} catch {
                $listener.Stop()
                if (-not $port) {throw}
                $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
                $listener.ExclusiveAddressUse=$true
                $listener.Start()
            }
            $reserved+=,$listener
        }
        foreach($listener in $reserved){[int]$listener.LocalEndpoint.Port}
    } finally {foreach($listener in $reserved){$listener.Stop()}}
}

function Get-ClientWebPortStatePath($Config) {
    $service=([string]$Config.host).ToLowerInvariant()+':'+[int]$Config.ssh_port+':'+[int]$Config.remote_port
    $hash=[Security.Cryptography.SHA256]::Create()
    try {$id=-join($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($service))|ForEach-Object {$_.ToString('x2')})} finally {$hash.Dispose()}
    return Join-Path $env:LOCALAPPDATA "AscendMonitor\connections\$id.json"
}

function Get-PreferredClientWebPort($Config) {
    $path=Get-ClientWebPortStatePath $Config
    if (Test-Path -LiteralPath $path) {
        try {
            $port=[int](Read-JsonFile $path).web_port
            if ($port -ge 1024 -and $port -le 65535) {return $port}
        } catch { }
    }
    return [int]$Config.local_port
}

function Save-ClientWebPort($Config) {
    $path=Get-ClientWebPortStatePath $Config
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $path)|Out-Null
    Write-JsonFile @{web_port=[int]$Config.local_port} $path
}

function Open-JoinApplication([string]$ServiceHost, [int]$WebPort, [switch]$NoBrowser) {
    if ($ServiceHost -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$' -or $WebPort -lt 1 -or $WebPort -gt 65535) {return $false}
    $url="http://${ServiceHost}:$WebPort/a5-join"
    $request=[Net.HttpWebRequest]::Create($url+'/info');$request.Proxy=$null;$request.Timeout=3000;$request.AllowAutoRedirect=$false
    try {
        $response=$request.GetResponse()
        try {$reader=[IO.StreamReader]::new($response.GetResponseStream());try{$info=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()}} finally {$response.Dispose()}
        if ($info.service -ne 'resource-pool-join') {return $false}
        Write-Host "无需 SSH 权限即可申请加入资源池：$url"
        if (-not $NoBrowser) {Start-Process $url}
        return $true
    } catch {return $false}
}

function Assert-Deployment($Config) {
    if ($Config.id -cnotmatch '^[a-z][a-z0-9-]{0,27}$') { throw 'Invalid deployment ID.' }
    if ($Config.executor_id -notmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,39}$' -or $Config.executor_id -in @('.', '..')) { throw 'Invalid executor ID.' }
    if ($Config.storage_root -notmatch '^/[A-Za-z0-9_./-]+$' -or $Config.storage_root -eq '/' -or ($Config.storage_root -split '/') -contains '..') { throw 'Invalid data directory.' }
    if (@($Config.nodes).Count -lt 1 -or @($Config.nodes).Count -gt 32) { throw 'Provide 1 to 32 nodes.' }
    foreach ($node in $Config.nodes) {
        if ($node.name -notmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,39}$') { throw 'Invalid node name.' }
        if ($node.host -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$') { throw 'Invalid SSH host.' }
        if ($node.ssh_user -notmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,39}$') { throw 'Invalid SSH user.' }
        $ip = $null
        if (-not [Net.IPAddress]::TryParse($node.monitor_ip, [ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork') { throw 'Monitoring address must be IPv4.' }
        foreach ($port in @($node.ssh_port, $node.node_port, $node.npu_port, $node.process_port)) {
            if ([int]$port -lt 1 -or [int]$port -gt 65535) { throw 'Invalid port.' }
        }
    }
    if ($Config.central_node -notin @($Config.nodes.name)) { throw 'Select a central node.' }
    foreach ($port in @($Config.grafana_port, $Config.prometheus_port, $Config.local_port)) {
        if ([int]$port -lt 1024 -or [int]$port -gt 65535) { throw 'Invalid panel port.' }
    }
}

function Assert-Client($Config) {
    if ($Config.key_target_host -and $Config.key_target_host -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$') { throw 'Invalid backend target host.' }
    if ($Config.id -cnotmatch '^[a-z][a-z0-9-]{0,27}$' -or $Config.dashboard_uid -cnotmatch '^[a-z][a-z0-9-]{0,39}$') { throw 'Invalid dashboard ID.' }
    if (-not (Get-AccessContact $Config)) { throw 'Missing contact.' }
    if ($Config.host -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$' -or $Config.ssh_user -notmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,39}$') { throw 'Invalid SSH target.' }
    foreach ($port in @($Config.ssh_port, $Config.remote_port, $Config.key_remote_port, $Config.local_port, $Config.key_local_port, $Config.bridge_port)) {
        if ([int]$port -lt 1 -or [int]$port -gt 65535) { throw 'Invalid client port.' }
    }
}

function Get-AccessContact($Config) {
    $value = [string]$Config.access_info.contact
    if (-not $value.Trim()) { throw '部署配置缺少申请联系人 access_info.contact，请联系安装包提供者。' }
    return $value.Trim()
}

function Show-ClientAccessHelp($Config) {
    $contact = Get-AccessContact $Config
    Write-Host "申请加入资源池：联系 $contact，提供工号、姓名和 .pub 公钥。"
    Write-Host '首次使用只需服务 IP、网页端口和自己的 SSH 密钥；其他连接信息自动获取。'
    Write-Host "服务端口：网页 $($Config.remote_port)，公钥接口 $($Config.key_remote_port)（由部署者配置）。"
}

function Initialize-ClientConnection($Config, [string]$Path, [switch]$Change) {
    if ($Config.connection_confirmed -eq $true -and -not $Change) { return }
    $targetHost = Read-Host "管理节点地址 [$($Config.host)]"
    $targetPort = Read-Host "管理节点 SSH 端口 [$($Config.ssh_port)]"
    if ($targetHost.Trim()) { $Config.host = $targetHost.Trim() }
    if ($targetPort.Trim()) {
        if ($targetPort -notmatch '^\d{1,5}$') { throw 'SSH 端口必须是1到65535的整数。' }
        $Config.ssh_port = [int]$targetPort
    }
    Assert-Client $Config
    $Config | Add-Member -NotePropertyName connection_confirmed -NotePropertyValue $true -Force
    Write-JsonFile $Config $Path
}

function Write-AccessFailurePage($Config, [string]$Message) {
    $contact = [Net.WebUtility]::HtmlEncode((Get-AccessContact $Config))
    $detail = [Net.WebUtility]::HtmlEncode($Message)
    $target = [Net.WebUtility]::HtmlEncode("$($Config.host):$($Config.ssh_port)")
    $folder = Join-Path $env:LOCALAPPDATA "AscendMonitor\$($Config.id)"
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    $path = Join-Path $folder 'access-help.html'
    $html = '<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>资源池连接</title><style>body{background:#181b1f;color:#eee;font:16px system-ui;padding:48px}main{max-width:640px;margin:auto;padding:28px;background:#22252b;border-radius:12px}p{line-height:1.8}strong{color:#8abaff}</style><main><h1>资源池连接未完成</h1><p>'+ $detail +'</p><p>管理节点：'+ $target +'</p><p>如需申请加入此资源池，请联系 <strong>'+ $contact +'</strong>，提供工号、姓名和 SSH 公钥（.pub 文件）。</p><p>授权完成后重新打开客户端。私钥及口令保留在自己电脑上。</p></main></html>'
    [IO.File]::WriteAllText($path, $html, [Text.UTF8Encoding]::new($false))
    return $path
}

function Assert-SharedUrl([string]$Value) {
    $uri=$null
    if ($Value -match '[\s\\"<>]' -or -not [Uri]::TryCreate($Value,[UriKind]::Absolute,[ref]$uri) -or $uri.Scheme -ne 'https' -or -not $uri.Host -or $uri.UserInfo -or $uri.Port -lt 1 -or $uri.Port -gt 65535) {
        throw 'Shared URL must be an HTTPS address without embedded credentials.'
    }
}

function Get-ClientDashboardUrl($Config) {
    $path = "/d/$($Config.dashboard_uid)"
    # A verified HTTPS shortcut can name the same dashboard's canonical slug.
    # Retain the independent SSH fallback if that optional URL is invalid.
    if ($Config.shared_url) {
        try {
            Assert-SharedUrl ([string]$Config.shared_url)
            $shared = [Uri]([string]$Config.shared_url)
            if ($shared.AbsolutePath -ceq $path -or $shared.AbsolutePath.StartsWith($path + '/', [StringComparison]::Ordinal)) {
                $path = $shared.AbsolutePath + $shared.Query
            }
        } catch { }
    }
    return "http://127.0.0.1:$($Config.local_port)$path"
}

function Get-SshOptions($Node, [string]$IdentityFile, [switch]$Scp) {
    $result = @('-o', 'ConnectTimeout=15', '-o', 'StrictHostKeyChecking=accept-new', '-o', 'ServerAliveInterval=30', '-o', 'ServerAliveCountMax=3')
    if ($Scp) { $result += @('-P', [string]$Node.ssh_port) } else { $result += @('-p', [string]$Node.ssh_port) }
    if ($IdentityFile) {
        if (-not (Test-Path -LiteralPath $IdentityFile -PathType Leaf)) { throw 'Selected identity file does not exist.' }
        $result += @('-i', $IdentityFile)
    }
    return $result
}

function Test-ClientDashboard([string]$Api, [string]$Uid, [bool]$Anonymous) {
    $response = $null
    $reader = $null
    try {
        $request = [Net.HttpWebRequest]::Create($Api)
        $request.Proxy = $null
        $request.Timeout = 1500
        $request.ReadWriteTimeout = 1500
        $response = $request.GetResponse()
        $reader = [IO.StreamReader]::new($response.GetResponseStream())
        $value = $reader.ReadToEnd() | ConvertFrom-Json
        return $value.dashboard.uid -eq $Uid
    } catch {
        return (-not $Anonymous -and $_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 401)
    } finally {
        if ($reader) { $reader.Dispose() }
        if ($response) { $response.Dispose() }
    }
}

function Invoke-ClientIdentityUpdate([string]$Path, [scriptblock]$Action) {
    $hash=[Security.Cryptography.SHA256]::Create()
    try {$id=-join($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes([IO.Path]::GetFullPath($Path).ToLowerInvariant()))|ForEach-Object {$_.ToString('x2')})} finally {$hash.Dispose()}
    $mutex=[Threading.Mutex]::new($false, ('Local\AscendMonitor-Identity-'+$id));$held=$false
    try {
        try {$held=$mutex.WaitOne(5000)} catch [Threading.AbandonedMutexException] {$held=$true}
        if (-not $held) {throw '当前密钥选择正在更新，请稍后重试。'}
        & $Action
    } finally {if($held){$mutex.ReleaseMutex()};$mutex.Dispose()}
}

function Save-ClientIdentity([string]$Path, [string]$Identity) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    Invoke-ClientIdentityUpdate $Path {
        $temporary = $Path + '.' + [guid]::NewGuid().ToString('N')
        try {
            [IO.File]::WriteAllText($temporary, $Identity)
            if ([IO.File]::Exists($Path)) {
                [IO.File]::Replace($temporary, $Path, [NullString]::Value)
            } else {
                [IO.File]::Move($temporary, $Path)
            }
        } finally { [IO.File]::Delete($temporary) }
    }
}

function Clear-ClientIdentity([string]$Path, [string]$Identity) {
    Invoke-ClientIdentityUpdate $Path {
        # An older window must not clear a newer window's selected key.
        if ([IO.File]::Exists($Path) -and [string]::Equals([IO.File]::ReadAllText($Path).Trim(), $Identity, [StringComparison]::OrdinalIgnoreCase)) {
            [IO.File]::Delete($Path)
        }
    }
}

function New-ClientPackage($Config, [string]$Destination, [string]$Templates, [string]$SharedUrl) {
    Assert-Deployment $Config
    if ($SharedUrl) { Assert-SharedUrl $SharedUrl }
    $node = @($Config.nodes | Where-Object name -eq $Config.central_node)[0]
    $client = [ordered]@{ id=$Config.id; title=$Config.title; host=$node.host; ssh_user=$node.ssh_user; ssh_port=[int]$node.ssh_port; remote_port=[int]$Config.grafana_port; local_port=[int]$Config.local_port; dashboard_uid=$Config.id; anonymous_viewer=[bool]$Config.anonymous_viewer }
    if ($SharedUrl) { $client.shared_url=$SharedUrl }
    $folder = Join-Path $Destination ('client-' + $Config.id)
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    foreach ($name in @('common.ps1','open-monitor.ps1','Open-Monitor.cmd')) {
        Copy-Item -LiteralPath (Join-Path $Templates $name) -Destination $folder -Force
    }
    if ($SharedUrl) {
        foreach ($name in @('open-web.ps1','Open-Web.cmd')) { Copy-Item -LiteralPath (Join-Path $Templates $name) -Destination $folder -Force }
    }
    $guide="推荐：双击 Open-Monitor.cmd，通过 SSH 隧道打开监控，保持窗口运行。需要 VPN/网络和 SSH 登录权限。"
    $guide+="`r`n首次打开时输入自己的 SSH 私钥文件路径，连接成功后客户端会为当前 Windows 用户记住路径。可输入 .pub 路径，客户端会查找同名私钥。"
    $guide+="`r`n更换密钥时，关闭当前隧道，再运行 Open-Monitor.cmd -IdentityFile `"<新密钥路径>`"。"
    if ($SharedUrl) { $guide+="`r`n可选：Open-Web.cmd 直接打开 HTTPS 网页。若代理、端口或证书策略阻止访问，请使用 Open-Monitor.cmd。" }
    Set-Content -LiteralPath (Join-Path $folder '使用说明.txt') -Value $guide -Encoding UTF8
    Write-JsonFile $client (Join-Path $folder 'client.json')
    $zip = Join-Path $Destination ('client-' + $Config.id + '.zip')
    Compress-Archive -Path (Join-Path $folder '*') -DestinationPath $zip -Force
    return $zip
}
