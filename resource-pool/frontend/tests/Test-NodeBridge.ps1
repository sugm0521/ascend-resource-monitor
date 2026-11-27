$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../client/key-bridge-common.ps1')
$script:passed=0
function Expect-Rejected([scriptblock]$Action,[string]$Name){
    $rejected=$false
    try{& $Action|Out-Null}catch{$rejected=$true}
    if(-not $rejected){throw ('Expected rejection: '+$Name)}
    $script:passed++
}
$script:token=$null
Expect-Rejected {Handle-NodeRequest ([pscustomobject]@{Path='/api/node-state';Body='{}'})} 'no inherited login'
$script:token='synthetic-session'
Expect-Rejected {Handle-NodeRequest ([pscustomobject]@{Path='/api/node-state';Body='{"session":"spoof"}'})} 'browser cannot override session'
Expect-Rejected {Handle-NodeRequest ([pscustomobject]@{Path='/api/node-probe';Body='{"target":{"host":"example.invalid","ssh_port":22,"command":"arbitrary"}}'})} 'target command rejected'
Expect-Rejected {Get-NodeConnection ([pscustomobject]@{password='synthetic';private_key='forbidden'})} 'private key upload rejected'
Expect-Rejected {Handle-NodeRequest ([pscustomobject]@{Path='/api/node-apply';Body='{"approval_id":"unknown","authorization":{}}'})} 'browser authorization rejected'
$script:fingerprint='SHA256:synthetic'
$namespace='ssh-key-admin@a5.local'
$plan=[pscustomobject]@{action='add';node=[pscustomobject]@{node_id='node-test'}}
$request=[pscustomobject]@{version=1;namespace=$namespace;purpose='login';instance_id='test-cluster';inputs=[pscustomobject]@{};expires_at=([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()+300);arguments=[pscustomobject]@{command='node-lifecycle';action='apply';plan=$plan}}
$prepared=[pscustomobject]@{message=($request|ConvertTo-Json -Depth 10 -Compress);fingerprint=$script:fingerprint;plan=$plan;bound_instance_id='test-cluster'}
Expect-Rejected {Sign-NodePlan $prepared} 'other signing purpose rejected before key access'
$request.purpose='backend-command'
$prepared.message=$request|ConvertTo-Json -Depth 10 -Compress
$prepared.plan=[pscustomobject]@{action='retire';node=[pscustomobject]@{node_id='node-test'}}
Expect-Rejected {Sign-NodePlan $prepared} 'changed prepared plan rejected before key access'
$prepared.plan=$plan
$request.arguments|Add-Member -NotePropertyName arbitrary -NotePropertyValue 'forbidden'
$prepared.message=$request|ConvertTo-Json -Depth 10 -Compress
Expect-Rejected {Sign-NodePlan $prepared} 'extra backend arguments rejected'
$request.arguments.PSObject.Properties.Remove('arbitrary')
$request.inputs=[pscustomobject]@{extra='forbidden'}
$prepared.message=$request|ConvertTo-Json -Depth 10 -Compress
Expect-Rejected {Sign-NodePlan $prepared} 'backend input payload rejected'
$request.inputs=[pscustomobject]@{}
$request.instance_id='other-cluster'
$prepared.message=$request|ConvertTo-Json -Depth 10 -Compress
Expect-Rejected {Sign-NodePlan $prepared} 'plan from another pool rejected'
$request.instance_id='test-cluster'
$prepared.message=$request|ConvertTo-Json -Depth 10 -Compress
function Get-NodeGatewayIdentity {return 'changed-cluster'}
Expect-Rejected {Sign-NodePlan $prepared} 'gateway changed after prepare rejected'
$script:capturedScope=$null
function Request-Console([string]$Path,$Value,[string]$BaseUrl){
    if($Path -ceq '/client/challenge'){
        $script:capturedScope=([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Value.intent_b64))|ConvertFrom-Json).scope
        return @{message='{"base_version":1}';candidate_entries=@()}
    }
    if($Path -ceq '/client/publish'){return @{version=2}}
    throw 'Unexpected mocked request'
}
function Sign-Challenge($Challenge,[string]$Purpose,[string]$Intent){return @{message='synthetic';signature='synthetic'}}
Submit-PublicKey @{owner='s00000001 Test';public_key='ssh-ed25519 synthetic';node_ids=@('node-test');expires_at=$null}|Out-Null
if($script:capturedScope -cne 'cluster'){throw 'Full-pool marker was not included in the signed intent'}
$script:passed++
@{passed=$script:passed;real_signing_executed=$false;scope='strict RPC and signing-context rejection'}|ConvertTo-Json -Compress
