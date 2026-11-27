$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../client/key-bridge-common.ps1')
$script:passed=0
function Check-Rejected([scriptblock]$Action,[string]$Name){
    $rejected=$false
    try{& $Action|Out-Null}catch{$rejected=$true}
    if(-not $rejected){throw ('Expected rejection: '+$Name)}
    $script:passed++
}
$script:token='test-session';$script:fingerprint='SHA256:test-admin';$namespace='ssh-key-admin@a5.local'
function Get-NodeGatewayIdentity {return 'test-cluster'}
function Request-Console([string]$Path,$Value,[string]$BaseUrl){
    if($Path -ceq '/client/node-state'){return [pscustomobject]@{nodes=@();operations=@()}}
    if($Path -ceq '/a5-nodes/status'){return [pscustomobject]@{nodes=@()}}
    if($Path -ceq '/client/node-prepare'){
        return [pscustomobject]@{message='prepared';fingerprint=$script:fingerprint;plan=[pscustomobject]@{action='recover';node=[pscustomobject]@{node_id=$Value.change.node_id}}}
    }
    throw 'Unexpected mocked request'
}
$state=Handle-NodeRequest ([pscustomobject]@{Path='/api/node-state';Body='{}'})
if('node-recovery-v1' -cnotin $state.client_features){throw 'Recovery capability missing'}
$script:passed++
$prepared=Handle-NodeRequest ([pscustomobject]@{Path='/api/node-prepare';Body='{"change":{"action":"recover","request_id":"recover-001","node_id":"node-test"}}'})
if($prepared.plan.action -cne 'recover' -or -not $prepared.approval_id){throw 'Recovery plan not cached normally'}
$script:passed++
Check-Rejected {Handle-NodeRequest ([pscustomobject]@{Path='/api/node-prepare';Body='{"change":{"action":"recover","request_id":"recover-002","node_id":"node-test","target":{"host":"other"}}}'})} 'recovery cannot redirect SSH target'
Check-Rejected {Handle-NodeRequest ([pscustomobject]@{Path='/api/node-prepare';Body='{"change":{"action":"recover","request_id":"recover-002","node_id":"node-test","all_pool_rule_ids":["new-right"]}}'})} 'recovery cannot change key scope'
Check-Rejected {Handle-NodeRequest ([pscustomobject]@{Path='/api/node-prepare';Body='{"change":{"action":"shell","request_id":"recover-002","node_id":"node-test"}}'})} 'arbitrary action rejected'
$plan=[pscustomobject]@{action='recover';node=[pscustomobject]@{node_id='node-test'}}
$request=[pscustomobject]@{version=1;namespace=$namespace;purpose='backend-command';instance_id='test-cluster';inputs=[pscustomobject]@{};expires_at=([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()+300);arguments=[pscustomobject]@{command='node-lifecycle';action='apply';plan=$plan}}
$prepared=[pscustomobject]@{message=($request|ConvertTo-Json -Depth 10 -Compress);fingerprint=$script:fingerprint;plan=$plan;bound_instance_id='test-cluster'}
function Get-NodeGatewayIdentity {throw 'SIGNATURE_CONTEXT_VALIDATED'}
$validated=$false
try{Sign-NodePlan $prepared|Out-Null}catch{if($_.Exception.Message -ceq 'SIGNATURE_CONTEXT_VALIDATED'){$validated=$true}else{throw}}
if(-not $validated){throw 'Recovery did not reach current-cluster check'}
$script:passed++
$request.purpose='login';$prepared.message=$request|ConvertTo-Json -Depth 10 -Compress
Check-Rejected {Sign-NodePlan $prepared} 'recovery retains signing purpose boundary'
$request.purpose='backend-command';$request.instance_id='other-cluster';$prepared.message=$request|ConvertTo-Json -Depth 10 -Compress
Check-Rejected {Sign-NodePlan $prepared} 'recovery retains cluster boundary'
$script:token=$null
Check-Rejected {Handle-NodeRequest ([pscustomobject]@{Path='/api/node-prepare';Body='{"change":{"action":"recover","request_id":"recover-003","node_id":"node-test"}}'})} 'no inherited recovery login'
@{passed=$script:passed;real_signing_executed=$false;scope='strict recovery schema and existing signing context'}|ConvertTo-Json -Compress
