function Quote-Argument([string]$Value) {
    if ($Value.Contains('"') -or $Value.Contains("`r") -or $Value.Contains("`n")) { throw '参数含不支持的字符。' }
    return '"' + $Value + '"'
}

function Request-Console([string]$Path, $Value, [string]$BaseUrl = $script:api) {
    $request = [Net.HttpWebRequest]::Create($BaseUrl + $Path)
    $request.Proxy = $null; $request.Timeout = 12000; $request.ReadWriteTimeout = 12000
    if($Path -ceq '/client/node-probe'){$request.Timeout=180000;$request.ReadWriteTimeout=180000}
    elseif($Path -ceq '/client/node-state' -or $Path -ceq '/a5-nodes/status'){$request.Timeout=30000;$request.ReadWriteTimeout=30000}
    $request.Method = 'POST'; $request.ContentType = 'application/json; charset=utf-8'
    $bytes = [Text.Encoding]::UTF8.GetBytes(($Value | ConvertTo-Json -Depth 30 -Compress))
    $request.ContentLength = $bytes.Length
    try { $stream = $request.GetRequestStream() } catch [Net.WebException] { throw '服务连接失败，请检查 VPN、网络和服务状态后重试。' }
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
    $response = $null
    try { $response = $request.GetResponse() }
    catch [Net.WebException] {
        if (-not $_.Exception.Response) { throw '服务连接失败，请检查 VPN、网络和服务状态后重试。' }
        $response = $_.Exception.Response
    }
    try {
        $reader = [IO.StreamReader]::new($response.GetResponseStream(), [Text.Encoding]::UTF8)
        try { $body = $reader.ReadToEnd() } finally { $reader.Dispose() }
        try { $result = $body | ConvertFrom-Json -ErrorAction Stop } catch {
            $status = [int]$response.StatusCode
            if ($status -ge 500) { throw ("申请或登录服务暂时不可用（HTTP {0}），服务未返回有效错误信息，请联系部署方查看日志后重试。" -f $status) }
            throw ("服务返回了无效响应（HTTP {0}），请确认服务地址、网页端口和服务状态。" -f $status)
        }
        if ([int]$response.StatusCode -notin @(200,202)) {
            switch ([string]$result.error) {
                'contact_required' { $script:token = $null; throw ('此公钥未授权或权限已撤销。申请加入资源池请联系 '+(Get-AccessContact $config)+'，提供工号、姓名和 .pub 公钥。') }
                'public_key_admin_required' { throw '当前为普通用户，没有公钥管理权限。' }
                'public_key_already_registered' { throw '此公钥已在名单中，无需重复添加。' }
                'login_expired' { $script:token = $null; throw '登录已过期，请重新登录。' }
                'login_required' { $script:token = $null; throw '请先登录。' }
                'signature_invalid' { throw '签名校验失败，请确认选择的私钥与同名 .pub 文件配对。' }
                'source_has_pending_update' { throw '上一版名单尚待后端确认，请稍后刷新再提交。' }
                'source_version_conflict' { throw '名单版本已经更新，请刷新后重新添加。' }
                'node_membership_change_in_progress_retry' { throw '节点正在变更，请待完成后刷新重试添加公钥。' }
                'expiry_must_be_future' { throw '临时公钥的到期时间必须晚于现在。' }
                'last_administrator_is_protected' { throw '不能删除最后一位有效管理员。' }
                'machine_key_is_protected' { throw '机器互登公钥不能在此处删除。' }
                'public_key_changed_refresh_first' { throw '名单已更新，请刷新后重新操作。' }
                default {
                    $detail=if($result.error){[string]$result.error}elseif($result.message){[string]$result.message}else{'服务未返回错误说明'}
                    throw ("请求未完成：{0}（HTTP {1}）" -f $detail, [int]$response.StatusCode)
                }
            }
        }
        return $result
    } finally { $response.Dispose() }
}

function Normalize-KeyPath([string]$Path) {
    # Explorer/pasted text may contain outer quotes or directional formatting marks.
    $edge = [char[]]@(0xFEFF,0x200E,0x200F,0x202A,0x202B,0x202C,0x202D,0x202E,0x2066,0x2067,0x2068,0x2069)
    $value = $Path.Trim().Trim($edge).Trim()
    if ($value.Length -ge 2) {
        $first = [int][char]$value[0]; $last = [int][char]$value[$value.Length-1]
        if (($first -eq 34 -and $last -eq 34) -or ($first -eq 39 -and $last -eq 39) -or ($first -eq 0x201C -and $last -eq 0x201D) -or ($first -eq 0x2018 -and $last -eq 0x2019)) {
            $value = $value.Substring(1,$value.Length-2).Trim().Trim($edge).Trim()
        }
    }
    if (-not $value) { throw '请填写 SSH 私钥或同名 .pub 文件的完整路径。' }
    return [Environment]::ExpandEnvironmentVariables($value)
}

function Join-KeyPathArguments([string]$IdentityFile, [string[]]$Parts) {
    if ($Parts.Count) {
        # An unquoted path with spaces arrives as multiple positional arguments.
        $IdentityFile = (@($IdentityFile) + $Parts | Where-Object { $_ -ne '' }) -join ' '
    }
    if ($IdentityFile) { return Normalize-KeyPath $IdentityFile }
    return $IdentityFile
}

function Resolve-Key([string]$Path) {
    $value = Normalize-KeyPath $Path
    if ($value.StartsWith('~\') -or $value.StartsWith('~/')) { $value = Join-Path $env:USERPROFILE $value.Substring(2) }
    if ($value.EndsWith('.pub', [StringComparison]::OrdinalIgnoreCase)) { $value = $value.Substring(0, $value.Length - 4) }
    if (-not (Test-Path -LiteralPath $value -PathType Leaf)) { throw '请选择已有 SSH 私钥，或与私钥同名的 .pub 文件。' }
    $value = (Get-Item -LiteralPath $value).FullName
    if (-not (Test-Path -LiteralPath ($value + '.pub') -PathType Leaf)) { throw '缺少同名 .pub 公钥文件，请先用 ssh-keygen -y 从原私钥导出公钥。' }
    $lines = @(& ssh-keygen.exe -l -E sha256 -f ($value + '.pub') 2>$null)
    if ($LASTEXITCODE -ne 0 -or $lines.Count -ne 1 -or $lines[0] -notmatch '(SHA256:[A-Za-z0-9+/]+)') { throw '公钥文件无效，必须只包含一把公钥。' }
    $script:fingerprint = $Matches[1]
    return $value
}

function Stop-Tunnel {
    if ($script:tunnel) {
        try { if (-not $script:tunnel.HasExited) { $script:tunnel.Kill(); $script:tunnel.WaitForExit(3000) | Out-Null } } catch { }
        $script:tunnel.Dispose(); $script:tunnel = $null
    }
}

function Sign-Challenge($Challenge, [string]$Purpose, [string]$Intent = '') {
    $message = [string]$Challenge.message
    $value = $message | ConvertFrom-Json
    if ($value.namespace -cne $namespace -or $value.purpose -cne $Purpose -or $value.fingerprint -cne $script:fingerprint -or $value.intent_b64 -cne $Intent -or [long]$value.expires_at -le [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) {
        throw '待签名请求与本次操作不一致，已停止。请重新登录后重试。'
    }
    $folder = Join-Path ([IO.Path]::GetTempPath()) ('a5-key-sign-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $folder | Out-Null
    $file = Join-Path $folder 'message'
    try {
        [IO.File]::WriteAllText($file, $message, [Text.UTF8Encoding]::new($false))
        # Invoke the key locally. No private key or passphrase is sent to the server.
        $signArgs = @('-Y', 'sign', '-n', $namespace, '-f', $script:identity, $file)
        $signer = Start-Process -FilePath (Get-Command ssh-keygen.exe).Source -ArgumentList (($signArgs | ForEach-Object { Quote-Argument $_ }) -join ' ') -Wait -PassThru -NoNewWindow
        try { if ($signer.ExitCode -ne 0) { throw 'SSH 签名未完成，请检查密钥格式及私钥口令。' } } finally { $signer.Dispose() }
        return @{message = $message; signature = [IO.File]::ReadAllText($file + '.sig')}
    } finally {
        foreach ($name in @($file, ($file + '.sig'))) { if (Test-Path -LiteralPath $name) { Remove-Item -LiteralPath $name -Force } }
        Remove-Item -LiteralPath $folder -Force
    }
}

function Submit-PublicKey($Intent) {
    # This UI's add-user/approval operation explicitly grants this resource pool.
    # The marker is signed; older clients without it retain limited target scope.
    $Intent=@{owner=$Intent.owner;public_key=$Intent.public_key;node_ids=@($Intent.node_ids);expires_at=$Intent.expires_at;scope='cluster'}
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($Intent | ConvertTo-Json -Depth 8 -Compress)))
    $challenge = Request-Console '/client/challenge' @{purpose = 'add-key'; session = $script:token; intent_b64 = $encoded}
    $auth = Sign-Challenge $challenge 'add-key' $encoded
    $message = $challenge.message | ConvertFrom-Json
    $document = @{version = [long]$message.base_version + 1; entries = @($challenge.candidate_entries); authorization = $auth}
    return Request-Console '/client/publish' @{session = $script:token; document = $document}
}

function Get-NodeGatewayIdentity {
    $request=[Net.HttpWebRequest]::Create($script:api+'/healthz')
    $request.Proxy=$null;$request.Timeout=5000;$request.ReadWriteTimeout=5000;$request.AllowAutoRedirect=$false
    $response=$request.GetResponse()
    try{
        if([int]$response.StatusCode -ne 200){throw '当前资源池公钥网关不可用。'}
        $reader=[IO.StreamReader]::new($response.GetResponseStream(),[Text.Encoding]::UTF8)
        try{$health=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()}
        if($health.role -cne 'source' -or $health.instance_id -isnot [string] -or -not $health.instance_id){throw '当前连接未提供有效的资源池身份。'}
        return [string]$health.instance_id
    }finally{$response.Dispose()}
}

function Sign-NodePlan($Prepared) {
    $message=[string]$Prepared.message
    $value=$message|ConvertFrom-Json
    if ($Prepared.fingerprint -cne $script:fingerprint -or $value.namespace -cne $namespace -or $value.purpose -cne 'backend-command' -or $value.version -ne 1 -or
        (($value.arguments.PSObject.Properties.Name|Sort-Object)-join ',') -cne 'action,command,plan' -or ($value.inputs|ConvertTo-Json -Compress) -cne '{}' -or
        $value.instance_id -isnot [string] -or -not $Prepared.bound_instance_id -or $value.instance_id -cne $Prepared.bound_instance_id -or
        $value.arguments.command -cne 'node-lifecycle' -or $value.arguments.action -cne 'apply' -or
        [long]$value.expires_at -le [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -or
        $value.arguments.plan.action -cnotin @('add','retire','recover') -or
        ($value.arguments.plan|ConvertTo-Json -Depth 30 -Compress) -cne ($Prepared.plan|ConvertTo-Json -Depth 30 -Compress)) {
        throw '节点签名计划与本次操作不一致，请刷新后重新准备。'
    }
    if((Get-NodeGatewayIdentity) -cne $Prepared.bound_instance_id){throw '资源池连接身份已经变化，已停止签名，请重新准备节点计划。'}
    $folder=Join-Path ([IO.Path]::GetTempPath()) ('rp-node-sign-'+[Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $folder|Out-Null
    $file=Join-Path $folder 'message'
    try {
        [IO.File]::WriteAllText($file,$message,[Text.UTF8Encoding]::new($false))
        $signArgs=@('-Y','sign','-n',$namespace,'-f',$script:identity,$file)
        $signer=Start-Process -FilePath (Get-Command ssh-keygen.exe).Source -ArgumentList (($signArgs|ForEach-Object{Quote-Argument $_})-join ' ') -Wait -PassThru -NoNewWindow
        try {if($signer.ExitCode -ne 0){throw '节点计划签名未完成。'}}finally{$signer.Dispose()}
        return @{request=$value;fingerprint=$script:fingerprint;signature=[IO.File]::ReadAllText($file+'.sig')}
    } finally {
        foreach($path in @($file,($file+'.sig'))){if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force}}
        Remove-Item -LiteralPath $folder -Force
    }
}

function Assert-NodeFields($Value,[string[]]$Allowed,[string[]]$Required=@()) {
    if($null -eq $Value -or $Value -is [string]){throw '节点请求必须为对象。'}
    $names=@($Value.PSObject.Properties.Name)
    foreach($name in $names){if($name -cnotin $Allowed){throw '节点请求包含不支持的字段。'}}
    foreach($name in $Required){if($name -cnotin $names){throw '节点请求缺少必要字段。'}}
}

function Get-NodeConnection($Value) {
    if($null -eq $Value){return $null}
    Assert-NodeFields $Value @('password')
    if($Value.password -isnot [string] -or $Value.password.Length -gt 4096){throw '一次性SSH凭据格式无效。'}
    return @{password=[string]$Value.password}
}

function Handle-NodeRequest($Request) {
    if(-not $script:token){throw '请先使用管理员公钥登录。'}
    $value=$Request.Body|ConvertFrom-Json
    switch($Request.Path){
        '/api/node-state' {
            if($Request.Body -cne '{}'){throw '节点查询请求格式无效。'}
            $state=Request-Console '/client/node-state' @{session=$script:token}
            $directory=Request-Console '/a5-nodes/status' @{session=$script:token} "http://127.0.0.1:$($config.local_port)"
            $state|Add-Member -NotePropertyName directory -NotePropertyValue $directory -Force
            $state|Add-Member -NotePropertyName client_features -NotePropertyValue @('node-recovery-v1') -Force
            return $state
        }
        '/api/node-probe' {
            Assert-NodeFields $value @('target','connection') @('target')
            Assert-NodeFields $value.target @('host','ssh_port','host_key_fingerprint') @('host','ssh_port')
            $body=@{session=$script:token;target=$value.target}
            if($value.connection){$body.connection=Get-NodeConnection $value.connection}
            return Request-Console '/client/node-probe' $body
        }
        '/api/node-prepare' {
            Assert-NodeFields $value @('change') @('change')
            Assert-NodeFields $value.change @('action','request_id','node_id','name','target','probe_id','cards_per_node','operation_id','all_pool_rule_ids') @('action','request_id','node_id')
            if($value.change.action -cnotin @('add','retire','retry','recover')){throw '节点操作无效。'}
            if($value.change.action -ceq 'recover'){
                Assert-NodeFields $value.change @('action','request_id','node_id') @('action','request_id','node_id')
            }
            $instanceId=Get-NodeGatewayIdentity
            $prepared=Request-Console '/client/node-prepare' @{session=$script:token;change=$value.change}
            $prepared|Add-Member -NotePropertyName bound_instance_id -NotePropertyValue $instanceId -Force
            $plan=$prepared.plan
            if($plan.node.node_id -cne $value.change.node_id -or ($value.change.action -cne 'retry' -and $plan.action -cne $value.change.action)){
                throw '服务返回的节点计划与目标不一致。'
            }
            if($value.change.action -ceq 'add' -and ($plan.node.name -cne $value.change.name -or $plan.node.target.host -cne $value.change.target.host -or
                [int]$plan.node.target.ssh_port -ne [int]$value.change.target.ssh_port -or $plan.node.target.host_key_fingerprint -cne $value.change.target.host_key_fingerprint)){
                throw '服务返回的SSH目标与本次预检不一致。'
            }
            $script:nodePrepared=$prepared
            $script:nodeApprovalId=[Guid]::NewGuid().ToString('N')
            return @{approval_id=$script:nodeApprovalId;plan=$plan}
        }
        '/api/node-apply' {
            Assert-NodeFields $value @('approval_id','connection') @('approval_id')
            if(-not $script:nodePrepared -or $value.approval_id -cne $script:nodeApprovalId){throw '节点计划已经过期，请重新准备。'}
            $prepared=$script:nodePrepared;$script:nodePrepared=$null;$script:nodeApprovalId=$null
            $authorization=Sign-NodePlan $prepared
            $body=@{session=$script:token;authorization=$authorization}
            if($value.connection){$body.connection=Get-NodeConnection $value.connection}
            return Request-Console '/client/node-apply' $body
        }
        default {throw 'unsupported_operation'}
    }
}
