[CmdletBinding(PositionalBinding=$false)]
param([string]$ConfigPath, [Parameter(Position=0)][string]$IdentityFile,
      [switch]$ChangeIdentity, [switch]$ChangeConnection, [switch]$ValidateOnly, [switch]$NoBrowser,
      [switch]$BridgeOnly, [string]$SourceUrl, [string]$ReadyFile, [switch]$NoRemember, [switch]$RememberApplication,
      [Parameter(ValueFromRemainingArguments=$true)][string[]]$IdentityPathParts)
$ErrorActionPreference = 'Stop'
if (-not $ConfigPath) {$ConfigPath=Join-Path $PSScriptRoot 'client.json'}
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'key-bridge-common.ps1')
. (Join-Path $PSScriptRoot 'connection-history.ps1')
. (Join-Path $PSScriptRoot 'join-bridge.ps1')
$IdentityFile = Join-KeyPathArguments $IdentityFile $IdentityPathParts
Add-Type -Path (Join-Path $PSScriptRoot 'BridgeHttp.cs')
$config = Read-JsonFile $ConfigPath
if(-not $BridgeOnly -and -not $ValidateOnly -and -not $ChangeIdentity -and (-not $IdentityFile -or $ChangeConnection)){
    $selected=Select-ConnectionRecord $ConfigPath -Choose:$ChangeConnection
    $config=Read-JsonFile $ConfigPath
    if($selected){if(-not $IdentityFile){$IdentityFile=$selected};$config=Read-JsonFile $ConfigPath;$ChangeConnection=$false}
}
if ($config.deployment_configured -ne $true -or $ChangeConnection) {
    $IdentityFile = & (Join-Path $PSScriptRoot 'Configure-Client.ps1') -ConfigPath $ConfigPath -IdentityFile $IdentityFile -NoRemember:$NoRemember -ReturnIdentity -AllowPending -NoBrowser:$NoBrowser
    $config=Read-JsonFile $ConfigPath
}
if (-not $BridgeOnly -and -not $ValidateOnly -and $config.auto_local_ports) {
    $preferredPort=Get-PreferredClientWebPort $config
    $ports=@(Get-FreeClientPorts -PreferredWebPort $preferredPort)
    if ($preferredPort -ge 1024 -and $ports[0] -ne $preferredPort) {
        Write-Host "原本地网页端口 $preferredPort 已占用，已改用 $($ports[0])；浏览器可能需要重新允许桌面通知。"
    }
    $config.local_port=$ports[0];$config.key_local_port=$ports[1];$config.bridge_port=$ports[2]
    Write-JsonFile $config $ConfigPath
}
Assert-Client $config
foreach ($port in @($config.bridge_port, $config.key_local_port)) { if ([int]$port -lt 1024 -or [int]$port -gt 65535) { throw 'Invalid local bridge port.' } }
if (@($config.bridge_port, $config.key_local_port, $config.local_port | Select-Object -Unique).Count -ne 3) { throw 'Local ports must be different.' }
if ($ValidateOnly) { Write-Output 'Web client configuration and HTTP bridge valid'; exit 0 }
if (-not $BridgeOnly) { Initialize-ClientConnection $config $ConfigPath }
Show-ClientAccessHelp $config
$script:token = $null; $script:tunnel = $null; $script:logoutRequested = $false; $namespace = 'ssh-key-admin@a5.local'
$script:api = if ($SourceUrl) { $SourceUrl } else { "http://127.0.0.1:$($config.key_local_port)" }
if ($SourceUrl -and -not $BridgeOnly) { throw 'SourceUrl is for an explicitly selected local bridge run only.' }
if ($SourceUrl -and $SourceUrl -notmatch '^http://127\.0\.0\.1:\d{2,5}$') { throw 'Test source must be loopback.' }
$saved = Join-Path $env:LOCALAPPDATA "AscendMonitor\$($config.id)\ssh-identity.txt"
$listener = $null
$origin = "http://127.0.0.1:$($config.local_port)"
$nonceBytes = New-Object byte[] 32; $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($nonceBytes); $rng.Dispose()
$bridgeSecret = -join ($nonceBytes | ForEach-Object { $_.ToString('x2') })

function Open-WebTunnel {
    $keyTarget=if($config.key_target_host){[string]$config.key_target_host}else{'127.0.0.1'}
    foreach ($port in @($config.local_port, $config.key_local_port)) {
        $probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, [int]$port)
        try { $probe.Start() } catch { throw "本地端口 $port 已占用，请先关闭旧工具。本程序不会接管已有隧道。" } finally { $probe.Stop() }
    }
    $directory = Join-Path $env:LOCALAPPDATA "AscendMonitor\$($config.id)\logs"
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    $log = Join-Path $directory 'web-tunnel.log'; $script:tunnelLog = $log; [IO.File]::WriteAllText($log, '')
    $values = @('-F','none','-E',$log,'-i',$script:identity,'-p',[string]$config.ssh_port,
        '-o','IdentitiesOnly=yes','-o','PreferredAuthentications=publickey','-o','StrictHostKeyChecking=yes',
        '-o',('UserKnownHostsFile='+(Join-Path $PSScriptRoot 'known_hosts')),'-o','GlobalKnownHostsFile=none',
        '-o','ConnectTimeout=12','-o','ServerAliveInterval=30','-o','ServerAliveCountMax=3','-o','ExitOnForwardFailure=yes','-N','-T',
        '-L',"127.0.0.1:$($config.local_port):127.0.0.1:$($config.remote_port)",
        '-L',"127.0.0.1:$($config.key_local_port):${keyTarget}:$($config.key_remote_port)","$($config.ssh_user)@$($config.host)")
    Write-Host '正在建立 SSH 隧道；若私钥有口令，请在当前窗口输入。'
    $script:tunnel = Start-Process -FilePath (Get-Command ssh.exe).Source -ArgumentList (($values|ForEach-Object {Quote-Argument $_}) -join ' ') -PassThru -NoNewWindow
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($script:tunnel.HasExited) { throw "SSH 连接失败，请核对网络、密钥授权与口令。日志：$log" }
        $ready = @([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | Where-Object {$_.Port -eq $config.key_local_port -and $_.Address.Equals([Net.IPAddress]::Loopback)}).Count -gt 0
        if ($ready) {
            $req = [Net.HttpWebRequest]::Create($script:api+'/healthz'); $req.Proxy=$null; $req.Timeout=2500
            try { $res=$req.GetResponse(); $reader=[IO.StreamReader]::new($res.GetResponseStream()); $health=$reader.ReadToEnd()|ConvertFrom-Json; $reader.Dispose(); $res.Dispose(); if ($health.role -ne 'source') {throw 'wrong backend'} } catch { throw "SSH 已连接，但公钥接口未就绪。请联系管理员。日志：$log" }
            return
        }
        Start-Sleep -Milliseconds 150
    }
    throw 'SSH 等待超时，请检查密钥口令是否已输入。'
}
function Handle-Bridge($request) {
    if($request.Path -cin @('/api/node-state','/api/node-probe','/api/node-prepare','/api/node-apply')){return Handle-NodeRequest $request}
    switch ($request.Path) {
        {$_ -in '/api/join-list','/api/join-approve','/api/join-reject'} {
            if (-not $script:token) {throw '请先登录。'}
            $value=$request.Body|ConvertFrom-Json
            $portal="http://127.0.0.1:$($config.local_port)"
            if ($request.Path -eq '/api/join-list') {
                return Request-Console '/a5-join/admin/list' @{session=$script:token;page=[int]$value.page} $portal
            }
            if ($value.id -cnotmatch '^[a-f0-9]{32}$') {throw '申请编号无效。'}
            if ($request.Path -eq '/api/join-reject') {
                return Request-Console '/a5-join/admin/reject' @{session=$script:token;id=$value.id;expected=$value.expected} $portal
            }
            $prepared=Request-Console '/a5-join/admin/prepare' @{session=$script:token;id=$value.id;expected=$value.expected} $portal
            if ($prepared.status -eq 'approved') {return $prepared}
            $review=@{session=$script:token;id=$value.id;claim=$prepared.claim}
            try {
                $existing=@($prepared.state.entries|Where-Object {$_.fingerprint -ceq $prepared.fingerprint})
                if (-not $existing.Count) {
                    Submit-PublicKey @{owner=$prepared.owner;public_key=$prepared.public_key;node_ids=@($prepared.node_ids);expires_at=$null}|Out-Null
                }
                $deadline=[DateTime]::UtcNow.AddSeconds(12)
                do {
                    try {return Request-Console '/a5-join/admin/finish' $review $portal} catch {
                        if ([DateTime]::UtcNow -ge $deadline) {throw}
                        Start-Sleep -Milliseconds 500
                    }
                } while ($true)
            } catch {
                try {Request-Console '/a5-join/admin/release' $review $portal|Out-Null} catch { }
                throw
            }
        }
        '/api/status' {
            if ($request.Body -cne '{}') { throw 'invalid_request' }
            $state = $null
            if ($script:token) { $state = Request-Console '/client/state' @{session=$script:token} }
            return @{protocol=3;authenticated=[bool]$script:token;fingerprint=$script:fingerprint;key_name=[IO.Path]::GetFileName($script:identity);state=$state;contact=(Get-AccessContact $config);application_url=(Get-LocalApplicationUrl)}
        }
        '/api/login' {
            if ($request.Body -cne '{}') { throw 'invalid_request' }
            $challenge = Request-Console '/client/challenge' @{purpose='login';fingerprint=$script:fingerprint}
            $reply = Request-Console '/client/login' (Sign-Challenge $challenge 'login')
            $script:token = $reply.session
            return @{authenticated=$true;state=(Request-Console '/client/state' @{session=$script:token})}
        }
        '/api/logout' {
            if ($request.Body -cne '{}') { throw 'invalid_request' }
            if ($script:token) {Request-Console '/client/logout' @{session=$script:token}|Out-Null}
            $script:token=$null
            $script:logoutRequested=$true
            return @{authenticated=$false;login_record_cleared=$true;connection_record_retained=$true;client_closing=$true}
        }
        '/api/queue-ticket' {
            if (-not $script:token) { throw '请先登录。' }
            $value = $request.Body | ConvertFrom-Json
            if ((($value.PSObject.Properties.Name|Sort-Object) -join ',') -cne 'browser_nonce,origin' -or $value.origin -cne $origin -or $value.browser_nonce -cnotmatch '^[a-f0-9]{32}$') {throw '当前浏览器登录请求无效。'}
            return Request-Console '/client/queue-ticket' @{session=$script:token;browser_nonce=$value.browser_nonce;origin=$value.origin}
        }
        '/api/remove-key' {
            if (-not $script:token) {throw '请先登录。'}
            $value=$request.Body|ConvertFrom-Json
            if ((($value.PSObject.Properties.Name|Sort-Object) -join ',') -cne 'fingerprint,rule_id') {throw '删除请求格式无效。'}
            $intent=@{rule_id=[string]$value.rule_id;fingerprint=[string]$value.fingerprint}
            $encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($intent|ConvertTo-Json -Compress)))
            $challenge=Request-Console '/client/challenge' @{purpose='remove-key';session=$script:token;intent_b64=$encoded}
            $proof=Sign-Challenge $challenge 'remove-key' $encoded
            $message=$challenge.message|ConvertFrom-Json
            return Request-Console '/client/publish' @{session=$script:token;document=@{version=[long]$message.base_version+1;entries=@($challenge.candidate_entries);authorization=$proof}}
        }
        '/api/add-key' {
            if (-not $script:token) { throw '请先登录。' }
            $value = $request.Body | ConvertFrom-Json
            $fields=($value.PSObject.Properties.Name|Sort-Object)-join ','
            if($fields -cnotin @('expires_at,node_ids,owner,public_key','expires_at,node_ids,owner,public_key,scope')){throw 'invalid_request'}
            if($fields.EndsWith(',scope') -and $value.scope -cne 'cluster'){throw '公钥范围仅支持明确的资源池范围。'}
            if (-not ($value.owner -is [string]) -or -not $value.owner.Trim() -or -not ($value.public_key -is [string]) -or $value.public_key.Contains('PRIVATE KEY')) {throw '请只提交人员信息与 .pub 公钥。'}
            if (-not ($value.node_ids -is [array]) -or $value.node_ids.Count -lt 1) {throw '请选择宿主机。'}
            $expiry = $null
            if ($null -ne $value.expires_at) {if ($value.expires_at -isnot [long] -and $value.expires_at -isnot [int]) {throw '到期时间格式无效。'}; $expiry=[long]$value.expires_at}
            return Submit-PublicKey @{owner=$value.owner.Trim();public_key=$value.public_key.Trim();node_ids=@($value.node_ids);expires_at=$expiry}
        }
        default { throw 'unsupported_operation' }
    }
}
try {
    Get-Command ssh.exe, ssh-keygen.exe -ErrorAction Stop|Out-Null
    if (-not $IdentityFile -and -not $ChangeIdentity -and (Test-Path -LiteralPath $saved)) {$IdentityFile=(Get-Content -LiteralPath $saved -Raw -Encoding UTF8).Trim()}
    if (-not $IdentityFile) {$IdentityFile=Read-Host '首次使用，请输入已有 SSH 私钥或同名 .pub 文件的路径'}
    $script:identity=Resolve-Key $IdentityFile
    # Keep an explicit selection even when SSH is not authorized yet and the application page opens.
    if (-not $NoRemember) {Save-ClientIdentity $saved $script:identity}
    Save-ConnectionRecord $config $script:identity (Join-Path $PSScriptRoot 'known_hosts')
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,[int]$config.bridge_port); $listener.Start(8)
    $script:waitingForApplication=[bool]$config.pending_discovery
    if (-not $BridgeOnly -and -not $script:waitingForApplication) {
        try {Open-WebTunnel} catch {
            $logText=if($script:tunnelLog -and (Test-Path -LiteralPath $script:tunnelLog)){Get-Content -LiteralPath $script:tunnelLog -Raw}else{''}
            Stop-Tunnel
            if($logText -notmatch 'Permission denied'){throw}
            $script:waitingForApplication=$true
        }
    }
    if (-not $BridgeOnly -and $config.auto_local_ports) {Save-ClientWebPort $config}
    $url=$origin+'/a5-key/open#a5_bridge='+$bridgeSecret+'&helper='+$config.bridge_port
    if($script:waitingForApplication){$url=Get-LocalApplicationUrl;Write-Host '申请通过后会自动重连；请保持当前窗口打开。'}
    Write-ClientReady $url $(if($script:waitingForApplication){'application'}else{'connected'})
    Write-Host "请在网页中登录和管理公钥。保持当前窗口打开，Ctrl+C 结束本次连接。"
    if (-not $NoBrowser) {Start-Process $url}
    while (-not $script:logoutRequested) {
        if ($script:tunnel -and $script:tunnel.HasExited) {throw 'SSH 连接已断开，请重新打开工具。'}
        if (-not $listener.Pending()) {Start-Sleep -Milliseconds 80;continue}
        $connection=$listener.AcceptTcpClient(); $responseOrigin=''
        try {
            $request=[A5BridgeHttp]::Read($connection)
            if($request.Path.StartsWith('/a5-join') -or $request.Path.StartsWith('/a5-client/')){Serve-ApplicationRequest $connection $request;continue}
            if ($request.Headers['Host'] -cne "127.0.0.1:$($config.bridge_port)" -or $request.Headers['Origin'] -cne $origin) {[A5BridgeHttp]::Reply($connection,403,'{"error":"untrusted_origin"}','');continue}
            $responseOrigin=$origin
            if ($request.Path -notin @('/api/status','/api/login','/api/logout','/api/add-key','/api/remove-key','/api/queue-ticket','/api/join-list','/api/join-approve','/api/join-reject','/api/node-state','/api/node-probe','/api/node-prepare','/api/node-apply')) {[A5BridgeHttp]::Reply($connection,404,'{"error":"unsupported_operation"}',$origin);continue}
            if ($request.Method -ceq 'OPTIONS') {[A5BridgeHttp]::Reply($connection,200,'{}',$origin);continue}
            if ($request.Method -cne 'POST' -or $request.Headers['Content-Type'] -notmatch '^application/json(;.*)?$' -or -not [A5BridgeHttp]::EqualSecret($bridgeSecret,$request.Headers['X-A5-Client'])) {[A5BridgeHttp]::Reply($connection,403,'{"error":"request_not_authorized"}',$origin);continue}
            $result=Handle-Bridge $request
            [A5BridgeHttp]::Reply($connection,200,($result|ConvertTo-Json -Depth 32 -Compress),$origin)
        } catch {
            try {[A5BridgeHttp]::Reply($connection,400,(@{error=$_.Exception.Message;contact=(Get-AccessContact $config)}|ConvertTo-Json -Compress),$responseOrigin)} catch { }
        } finally {$connection.Dispose()}
    }
} catch {
    $message = $_.Exception.Message
    if ($script:tunnelLog -and (Test-Path -LiteralPath $script:tunnelLog)) {
        $logText = Get-Content -LiteralPath $script:tunnelLog -Raw -ErrorAction SilentlyContinue
        if ($logText -match 'Permission denied \(publickey\)') { $message = '当前密钥未通过管理节点的 SSH 公钥认证。' }
    }
    Write-Host $message -ForegroundColor Red
    if (-not $BridgeOnly) {
        $helpPage = Write-AccessFailurePage $config $message
        $joinOpened=Open-JoinApplication ([string]$config.host) ([int]$config.remote_port) -NoBrowser:$NoBrowser
        if (-not $NoBrowser -and -not $joinOpened) { Start-Process $helpPage }
        Write-Host "申请指引：$helpPage"
    }
    exit 1
}
finally {
    if ($listener) {$listener.Stop()}
    if ($script:token) {try {Request-Console '/client/logout' @{session=$script:token}|Out-Null} catch { }}
    Stop-Tunnel
    if ($ReadyFile -and (Test-Path -LiteralPath $ReadyFile)) {Remove-Item -LiteralPath $ReadyFile -Force}
}
