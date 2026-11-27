function Get-ConnectionRecordPath($Config) {
    return Join-Path $env:LOCALAPPDATA "AscendMonitor\profiles\$($Config.id).json"
}

function Save-ConnectionRecord($Config, [string]$Identity, [string]$HostsPath) {
    if ($NoRemember) {return}
    $path=Get-ConnectionRecordPath $Config
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $path)|Out-Null
    $record=@{config=$Config;identity=$Identity;last_used=[DateTime]::UtcNow.ToString('o');known_hosts=@()}
    if (Test-Path -LiteralPath $HostsPath) {$record.known_hosts=@([IO.File]::ReadAllLines($HostsPath))}
    Write-JsonFile $record $path
}

function Select-ConnectionRecord([string]$Path, [switch]$Choose) {
    $directory=Join-Path $env:LOCALAPPDATA 'AscendMonitor\profiles'
    if (-not (Test-Path -LiteralPath $directory)) {return $null}
    while ($true) {
        $records=@(Get-ChildItem -LiteralPath $directory -Filter '*.json'|ForEach-Object {
            try {$r=Read-JsonFile $_.FullName;if($r.config.id -cmatch '^pool-[a-f0-9]{12}$'){$r}}catch{}
        }|Sort-Object last_used -Descending)
        if (-not $records.Count) {return $null}
        if ($records.Count -eq 1 -and -not $Choose) {$selected=$records[0]} else {
            Write-Host '已保存的资源池连接：'
            for($i=0;$i -lt $records.Count;$i++) {Write-Host ("{0}. {1}:{2} · {3}" -f ($i+1),$records[$i].config.host,$records[$i].config.remote_port,[IO.Path]::GetFileName($records[$i].identity))}
            $answer=(Read-Host '输入编号连接，N 新建，D编号 清除连接记录（不删除密钥文件）').Trim()
            if ($answer -ieq 'N') {
                $current=Read-JsonFile $Path;$current.deployment_configured=$false;$current.host='';Write-JsonFile $current $Path
                return $null
            }
            if ($answer -match '^[dD](\d+)$') {
                $n=[int]$Matches[1]-1
                if($n -ge 0 -and $n -lt $records.Count) {
                    $item=$records[$n];Remove-Item -LiteralPath (Get-ConnectionRecordPath $item.config) -Force
                    $identityPath=Join-Path $env:LOCALAPPDATA "AscendMonitor\$($item.config.id)\ssh-identity.txt"
                    Clear-ClientIdentity $identityPath $item.identity
                    $receipts=Join-Path $env:LOCALAPPDATA "AscendMonitor\$($item.config.id)\applications"
                    if(Test-Path -LiteralPath $receipts){Get-ChildItem -LiteralPath $receipts -Filter '*.txt'|Remove-Item -Force}
                    # Forget the selected package config too; never delete actual SSH keys.
                    $current=Read-JsonFile $Path
                    if($current.id -ceq $item.config.id){$current.deployment_configured=$false;$current.host='';Write-JsonFile $current $Path}
                }
                continue
            }
            $n=0
            if(-not [int]::TryParse($answer,[ref]$n) -or $n -lt 1 -or $n -gt $records.Count){continue}
            $selected=$records[$n-1]
        }
        Write-JsonFile $selected.config $Path
        [IO.File]::WriteAllLines((Join-Path (Split-Path -Parent $Path) 'known_hosts'),[string[]]$selected.known_hosts,[Text.Encoding]::ASCII)
        return $selected.identity
    }
}

function Get-ApplicationReceiptPath {
    $hash=[Security.Cryptography.SHA256]::Create()
    try{$id=-join($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($script:fingerprint))|ForEach-Object{$_.ToString('x2')})}finally{$hash.Dispose()}
    return Join-Path $env:LOCALAPPDATA "AscendMonitor\$($config.id)\applications\$($id.Substring(0,32)).txt"
}

function Save-ApplicationReceipt($Receipt) {
    $script:memoryReceipt=$Receipt
    if($NoRemember -and -not $RememberApplication){return}
    $path=Get-ApplicationReceiptPath
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $path)|Out-Null
    # Windows DPAPI binds the query credential to this Windows user, not the ZIP.
    Add-Type -AssemblyName System.Security
    $bytes=[Text.Encoding]::UTF8.GetBytes(($Receipt|ConvertTo-Json -Compress))
    $protected=[Security.Cryptography.ProtectedData]::Protect($bytes,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
    [IO.File]::WriteAllText($path,[Convert]::ToBase64String($protected))
}

function Read-ApplicationReceipt {
    if($script:memoryReceipt){return $script:memoryReceipt}
    if($NoRemember -and -not $RememberApplication){return $null}
    $path=Get-ApplicationReceiptPath
    if(Test-Path -LiteralPath $path){
        try {
            Add-Type -AssemblyName System.Security
            $bytes=[Convert]::FromBase64String([IO.File]::ReadAllText($path))
            $plain=[Security.Cryptography.ProtectedData]::Unprotect($bytes,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
            return ([Text.Encoding]::UTF8.GetString($plain)|ConvertFrom-Json)
        } catch {Write-Host '原申请查询记录无法读取，可在原申请页面查看或重新选择连接。'}
    }
    return $null
}
