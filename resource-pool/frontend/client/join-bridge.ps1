function Get-LocalApplicationUrl {
    return "http://127.0.0.1:$($config.bridge_port)/a5-join#a5_client=$bridgeSecret"
}

function Write-ClientReady([string]$Url, [string]$Phase) {
    if($ReadyFile){[IO.File]::WriteAllText($ReadyFile,(@{url=$Url;phase=$Phase;origin=$origin;bridge_port=$config.bridge_port;secret=$bridgeSecret;pid=$PID}|ConvertTo-Json),[Text.UTF8Encoding]::new($false))}
}

function Connect-AfterApplication {
    # Approval is only a hint to retry: both SSH and signed application login must succeed.
    if($config.pending_discovery){
        $ports=@($config.local_port,$config.key_local_port,$config.bridge_port)
        & (Join-Path $PSScriptRoot 'Configure-Client.ps1') -ConfigPath $ConfigPath -ManagementHost $config.host -WebPort $config.remote_port -SshPort $config.ssh_port -SshUser $config.ssh_user -IdentityFile $script:identity -NoBrowser -NoRemember:$NoRemember|Out-Null
        $script:config=Read-JsonFile $ConfigPath
        $config.local_port=$ports[0];$config.key_local_port=$ports[1];$config.bridge_port=$ports[2]
        Write-JsonFile $config $ConfigPath
    }
    if($script:tunnel -and $script:tunnel.HasExited){Stop-Tunnel}
    if(-not $script:tunnel -and -not $BridgeOnly){
        try {Open-WebTunnel} catch {Stop-Tunnel;throw}
    }
    $challenge=Request-Console '/client/challenge' @{purpose='login';fingerprint=$script:fingerprint}
    $reply=Request-Console '/client/login' (Sign-Challenge $challenge 'login')
    $script:token=$reply.session
    $state=Request-Console '/client/state' @{session=$script:token}
    if(-not $state.profile){throw '公钥身份尚未就绪，请稍后重试。'}
    if(-not $NoRemember){Save-ConnectionRecord $config $script:identity (Join-Path $PSScriptRoot 'known_hosts')}
    if($config.auto_local_ports){Save-ClientWebPort $config}
    $script:waitingForApplication=$false
    $url=$origin+'/a5-key/open#a5_bridge='+$bridgeSecret+'&helper='+$config.bridge_port
    Write-ClientReady $url 'connected'
    return @{ready=$true;url=$url}
}

function Handle-ApplicationRequest($Request) {
    switch($Request.Path){
        '/a5-client/context' {
            return @{public_key=([IO.File]::ReadAllText($script:identity+'.pub').Trim());fingerprint=$script:fingerprint;receipt=(Read-ApplicationReceipt)}
        }
        '/a5-client/reconnect' {
            if($Request.Body -cne '{}'){throw 'invalid_request'}
            try{return Connect-AfterApplication}catch{return @{ready=$false;error=$_.Exception.Message;message='尚未完成连接或公钥验证，请稍后重试；如持续失败，请联系部署方核对 SSH 同步。'}}
        }
        '/a5-join/info' {
            $req=[Net.HttpWebRequest]::Create("http://$($config.host):$($config.remote_port)/a5-join/info")
            $req.Proxy=$null;$req.Timeout=5000;$req.AllowAutoRedirect=$false
            $response=$req.GetResponse()
            try{$reader=[IO.StreamReader]::new($response.GetResponseStream());try{return ($reader.ReadToEnd()|ConvertFrom-Json)}finally{$reader.Dispose()}}finally{$response.Dispose()}
        }
        {$_ -in '/a5-join/submit','/a5-join/update','/a5-join/status'} {
            $value=$Request.Body|ConvertFrom-Json
            if($Request.Path -ne '/a5-join/status'){
                # An application launched for a selected key must not silently register another key.
                $current=([IO.File]::ReadAllText($script:identity+'.pub').Trim() -split '\s+')
                $provided=([string]$value.public_key).Trim() -split '\s+'
                if($provided.Count -lt 2 -or ($provided[0..1] -join ' ') -cne ($current[0..1] -join ' ')){throw '申请公钥与客户端选择的密钥不一致，请使用“更换登录密钥”后再申请。'}
            }
            $result=Request-Console $Request.Path $value "http://$($config.host):$($config.remote_port)"
            if($Request.Path -eq '/a5-join/submit'){
                try{Save-ApplicationReceipt @{id=$result.id;token=$result.token}}catch{
                    # Submission already succeeded; never report a local disk failure as a failed application.
                    $result|Add-Member -NotePropertyName persistence_warning -NotePropertyValue '申请已提交，但本机未能保存查询记录，请保持当前窗口打开。' -Force
                }
            }
            return $result
        }
        default {throw 'unsupported_operation'}
    }
}

function Serve-ApplicationRequest($Connection,$Request) {
    $localOrigin="http://127.0.0.1:$($config.bridge_port)"
    if($Request.Headers['Host'] -cne "127.0.0.1:$($config.bridge_port)"){throw 'untrusted_host'}
    if($Request.Method -ceq 'GET' -and $Request.Path -in '/a5-join','/a5-join/app.js'){
        $file=if($Request.Path -eq '/a5-join'){'join_request.html'}else{'join_request.js'}
        $type=if($file.EndsWith('.html')){'text/html; charset=utf-8'}else{'application/javascript; charset=utf-8'}
        [A5BridgeHttp]::ReplyContent($Connection,200,[IO.File]::ReadAllText((Join-Path $PSScriptRoot $file)),'',$type)
        return
    }
    if(-not [A5BridgeHttp]::EqualSecret($bridgeSecret,$Request.Headers['X-A5-Client'])){throw 'request_not_authorized'}
    if($Request.Headers['Origin'] -and $Request.Headers['Origin'] -cne $localOrigin){throw 'untrusted_origin'}
    if($Request.Method -cne 'POST' -or $Request.Headers['Content-Type'] -notmatch '^application/json(;.*)?$'){throw 'invalid_request'}
    $result=Handle-ApplicationRequest $Request
    [A5BridgeHttp]::Reply($Connection,200,($result|ConvertTo-Json -Depth 32 -Compress),'')
}
