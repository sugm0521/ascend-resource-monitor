[CmdletBinding(PositionalBinding=$false)]
param([string]$ManagementHost,[int]$WebPort=3100,[Parameter(Position=0)][string]$IdentityFile,
 [string]$ConfigPath,[switch]$NonInteractive,
 [switch]$NoRemember,[switch]$ReturnIdentity,[switch]$Manual,[switch]$AllowPending,[switch]$NoBrowser,[switch]$DesktopMode,
 [int]$SshPort=22,[string]$SshUser='root',[string]$KnownHostsFile,[string]$ProfilePath,
 [Parameter(ValueFromRemainingArguments=$true)][string[]]$IdentityPathParts)
$ErrorActionPreference='Stop'
if (-not $ConfigPath) {$ConfigPath=Join-Path $PSScriptRoot 'client.json'}
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'key-bridge-common.ps1')
. (Join-Path $PSScriptRoot 'connection-history.ps1')
$IdentityFile = Join-KeyPathArguments $IdentityFile $IdentityPathParts
if($ProfilePath) {
 $profile=Read-JsonFile $ProfilePath
 $ManagementHost=[string]$profile.host;$WebPort=[int]$profile.web_port
 $SshPort=[int]$profile.ssh_port;$SshUser=[string]$profile.ssh_user
 if(-not $KnownHostsFile){$candidate=Join-Path (Split-Path -Parent $ProfilePath) 'known_hosts';if(Test-Path -LiteralPath $candidate){$KnownHostsFile=$candidate}}
}
if(-not $ManagementHost){
 if($NonInteractive){throw 'ManagementHost is required.'}
 $ManagementHost=(Read-Host '服务 IP 或域名').Trim()
 $answer=Read-Host "网页端口 [$WebPort]";if($answer.Trim()){$WebPort=[int]$answer}
}
if($ManagementHost -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$' -or $SshUser -notmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,39}$'){throw 'Invalid SSH target.'}
foreach($port in @($WebPort,$SshPort)){if($port -lt 1 -or $port -gt 65535){throw 'Invalid service port.'}}
if(-not $IdentityFile){
 if($NonInteractive){throw 'IdentityFile is required.'}
 $IdentityFile=Read-Host '自己的 SSH 私钥或同名 .pub 文件路径'
}
$identity=Resolve-Key $IdentityFile
$hostLookup=if($SshPort -eq 22){$ManagementHost}else{"[$ManagementHost]:$SshPort"}
$trusted=@()
$candidates=@($KnownHostsFile,(Join-Path (Split-Path -Parent $ConfigPath) 'known_hosts'),(Join-Path $env:USERPROFILE '.ssh\known_hosts'))
foreach($candidate in $candidates){
 if($candidate -and (Test-Path -LiteralPath $candidate)){
  $trusted=@(& ssh-keygen.exe -F $hostLookup -f $candidate 2>$null|Where-Object {$_ -and -not $_.StartsWith('#')})
  if($trusted.Count){break}
 }
}
$temp=Join-Path ([IO.Path]::GetTempPath()) ('pool-discovery-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp|Out-Null
$hosts=Join-Path $temp 'known_hosts';$log=Join-Path $temp 'ssh.log';$bootstrap=$null
try {
 if(-not $trusted.Count){
  if($NonInteractive){throw 'The SSH host identity must be verified before unattended connection.'}
  # Windows PowerShell 5 treats the ordinary SSH banner on stderr as an error.
  $previousPreference=$ErrorActionPreference
  try {
   $ErrorActionPreference='Continue'
   $trusted=@(& ssh-keyscan.exe -T 5 -p $SshPort -t ed25519,ecdsa,rsa $ManagementHost 2>$null|Where-Object {$_ -and -not $_.StartsWith('#')})
  } finally {$ErrorActionPreference=$previousPreference}
  if(-not $trusted.Count){throw '无法获取 SSH 主机公钥，请检查 IP、SSH 服务和网络。'}
  [IO.File]::WriteAllLines($hosts,$trusted,[Text.Encoding]::ASCII)
  & ssh-keygen.exe -lf $hosts | ForEach-Object {Write-Host $_}
  if((Read-Host '首次连接：与服务器所有者核对以上指纹后，输入 YES 确认') -cne 'YES'){throw '未确认服务器身份。'}
 } else {[IO.File]::WriteAllLines($hosts,$trusted,[Text.Encoding]::ASCII)}
 $ports=@(Get-FreeClientPorts);$probePort=$ports[0]
 $values=@('-F','none','-E',$log,'-i',$identity,'-p',[string]$SshPort,
  '-o','IdentitiesOnly=yes','-o','PreferredAuthentications=publickey','-o','StrictHostKeyChecking=yes',
  '-o',('UserKnownHostsFile='+$hosts),'-o','GlobalKnownHostsFile=none','-o','ConnectTimeout=12',
  '-o','ExitOnForwardFailure=yes','-N','-T','-L',"127.0.0.1:${probePort}:127.0.0.1:$WebPort","${SshUser}@${ManagementHost}")
 if($NonInteractive -and -not $DesktopMode){$values=@('-o','BatchMode=yes')+$values}
 Write-Host '正在连接并自动获取资源池配置；若密钥有口令，请输入口令。'
 $bootstrap=Start-Process -FilePath (Get-Command ssh.exe).Source -ArgumentList (($values|ForEach-Object {Quote-Argument $_}) -join ' ') -PassThru -NoNewWindow
 $deadline=[DateTime]::UtcNow.AddSeconds(45);$metadata=$null
 while([DateTime]::UtcNow -lt $deadline){
  if($bootstrap.HasExited){throw 'SSH 连接失败，请检查自己的密钥是否具有该入口的 SSH 权限。'}
  $request=[Net.HttpWebRequest]::Create("http://127.0.0.1:$probePort/a5-key/connection.json")
  $request.Proxy=$null;$request.Timeout=1500;$request.ReadWriteTimeout=1500;$request.AllowAutoRedirect=$false
  $request.AutomaticDecompression=[Net.DecompressionMethods]::GZip -bor [Net.DecompressionMethods]::Deflate
  try {
   $response=$request.GetResponse()
   try {$reader=[IO.StreamReader]::new($response.GetResponseStream());try{$metadata=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()}}finally{$response.Dispose()}
   break
  } catch [Net.WebException] {
   if($_.Exception.Response){$code=[int]$_.Exception.Response.StatusCode;$_.Exception.Response.Dispose();throw "网页未提供可用的客户端自动配置接口（HTTP $code），请服务部署者更新网页服务。"}
  }
  Start-Sleep -Milliseconds 200
 }
 if(-not $metadata){throw '无法读取服务配置，请检查网页端口和服务状态。'}
 if($metadata.version -ne 1 -or $metadata.service -cne 'resource-pool-client'){throw '该网页不是兼容的资源池自动配置接口。'}
 $cfg=Read-JsonFile $ConfigPath
 $hash=[Security.Cryptography.SHA256]::Create()
 try{$bytes=$hash.ComputeHash([Text.Encoding]::UTF8.GetBytes("${ManagementHost}:${SshPort}:${WebPort}"));$cfg.id='pool-'+(-join($bytes[0..5]|ForEach-Object {$_.ToString('x2')}))}finally{$hash.Dispose()}
 $cfg.title=[string]$metadata.title;$cfg.host=$ManagementHost;$cfg.ssh_port=$SshPort;$cfg.ssh_user=$SshUser
 $cfg.remote_port=$WebPort;$cfg.key_remote_port=[int]$metadata.key_api_port;$cfg.dashboard_uid=[string]$metadata.dashboard_uid
 $cfg.access_info=[pscustomobject]@{contact=[string]$metadata.contact}
 $cfg|Add-Member -NotePropertyName key_target_host -NotePropertyValue ([string]$metadata.key_target_host) -Force
 if(-not $cfg.key_target_host){throw 'Missing gateway target.'}
 $cfg.local_port=$ports[0];$cfg.key_local_port=$ports[1];$cfg.bridge_port=$ports[2]
 $cfg.connection_confirmed=$true
 $cfg|Add-Member -NotePropertyName deployment_configured -NotePropertyValue $true -Force
 $cfg|Add-Member -NotePropertyName auto_local_ports -NotePropertyValue $true -Force
 $cfg|Add-Member -NotePropertyName pending_discovery -NotePropertyValue $false -Force
 Assert-Client $cfg
 [IO.File]::WriteAllLines((Join-Path (Split-Path -Parent $ConfigPath) 'known_hosts'),$trusted,[Text.Encoding]::ASCII)
 Write-JsonFile $cfg $ConfigPath
 if(-not $NoRemember){Save-ClientIdentity (Join-Path $env:LOCALAPPDATA "AscendMonitor\$($cfg.id)\ssh-identity.txt") $identity}
 Save-ConnectionRecord $cfg $identity (Join-Path (Split-Path -Parent $ConfigPath) 'known_hosts')
 Write-Host '连接配置已自动获取，下次可直接打开资源池。'
 if($ReturnIdentity){Write-Output $identity}
} catch {
 if($AllowPending -and (Test-Path -LiteralPath $log) -and (Get-Content -LiteralPath $log -Raw) -match 'Permission denied') {
  $cfg=Read-JsonFile $ConfigPath
  $hash=[Security.Cryptography.SHA256]::Create()
  try{$bytes=$hash.ComputeHash([Text.Encoding]::UTF8.GetBytes("${ManagementHost}:${SshPort}:${WebPort}"));$cfg.id='pool-'+(-join($bytes[0..5]|ForEach-Object {$_.ToString('x2')}))}finally{$hash.Dispose()}
  $cfg.host=$ManagementHost;$cfg.remote_port=$WebPort;$cfg.ssh_port=$SshPort;$cfg.ssh_user=$SshUser
  $cfg.connection_confirmed=$true;$cfg.deployment_configured=$true
  $cfg|Add-Member -NotePropertyName pending_discovery -NotePropertyValue $true -Force
  $cfg|Add-Member -NotePropertyName auto_local_ports -NotePropertyValue $true -Force
  [IO.File]::WriteAllLines((Join-Path (Split-Path -Parent $ConfigPath) 'known_hosts'),$trusted,[Text.Encoding]::ASCII)
  Write-JsonFile $cfg $ConfigPath
  if(-not $NoRemember){Save-ClientIdentity (Join-Path $env:LOCALAPPDATA "AscendMonitor\$($cfg.id)\ssh-identity.txt") $identity}
  Save-ConnectionRecord $cfg $identity (Join-Path (Split-Path -Parent $ConfigPath) 'known_hosts')
  Write-Host '当前密钥尚无 SSH 权限，连接信息已保留。将打开申请页，审批后自动重试登录。'
  if($ReturnIdentity){Write-Output $identity}
  return
 }
 if(-not $NoBrowser){Open-JoinApplication $ManagementHost $WebPort -NoBrowser:$NonInteractive|Out-Null}
 throw
} finally {
 if($bootstrap){try{if(-not $bootstrap.HasExited){$bootstrap.Kill();$bootstrap.WaitForExit(3000)|Out-Null}}finally{$bootstrap.Dispose()}}
 foreach($p in @($hosts,$log)){if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force}}
 Remove-Item -LiteralPath $temp -Force
}
