param([string]$ManagementHost,[int]$WebPort,[string]$IdentityFile,[string]$ReadyFile)
$ErrorActionPreference='Stop'
try {
    & (Join-Path $PSScriptRoot 'Configure-Client.ps1') -ManagementHost $ManagementHost -WebPort $WebPort -IdentityFile $IdentityFile -NonInteractive -DesktopMode -AllowPending -NoBrowser -NoRemember | Out-Null
    & (Join-Path $PSScriptRoot 'start-web-client.ps1') -IdentityFile $IdentityFile -NoBrowser -NoRemember -RememberApplication -ReadyFile $ReadyFile
} catch {
    [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'desktop-error.txt'),$_.Exception.Message,[Text.UTF8Encoding]::new($false))
    exit 1
}
