/* Node management extends the existing signed key session and dashboard. */
'use strict';
window.ResourcePoolNodeUi = function ({host, rpc, state, report}) {
  const overlay=document.createElement('div');overlay.id='a5-node-overlay';overlay.hidden=true;
  overlay.innerHTML='<section class="a5-key-dialog" role="dialog" aria-modal="true" aria-labelledby="a5-node-title"><div class="a5-key-row a5-node-heading"><h2 id="a5-node-title">服务器管理</h2><button type="button" data-node-close>返回资源池</button></div></section>';
  const section = document.createElement('div'); section.id='a5-node-management';
  section.innerHTML=`
    <p>纳管、预约目录、公钥同步与实际采集分别核实。退管不会停止用户作业；有未结束预约时拒绝退管。</p>
    <button type="button" data-node="refresh">刷新节点与采集状态</button><span data-node="refresh-status" role="status"></span><p data-node="notice" role="status"></p>
    <button type="button" data-node="recover">恢复资源池</button><p data-node="recovery-note" role="status"></p>
    <div data-node="recovery" hidden><h3>本次资源池恢复</h3><p data-node="recovery-summary" role="status"></p><div class="a5-key-scroll"><table><thead><tr><th>服务器 / SSH入口</th><th>恢复状态</th><th>说明</th></tr></thead><tbody data-node="recovery-rows"></tbody></table></div></div>
    <h3>纳管中的机器</h3><div class="a5-key-scroll"><table><thead><tr><th>节点 / SSH入口</th><th>纳管 / 公钥</th><th>采集与展示</th><th>预约 / 操作</th></tr></thead><tbody data-node="rows"></tbody></table></div>
    <details data-node="retired" hidden><summary data-node="retired-title">已退管机器（0）</summary><p>仅保留历史记录，不在当前预约与采集范围内。</p><div class="a5-key-scroll"><table><thead><tr><th>节点 / SSH入口</th><th>纳管 / 公钥</th><th>采集与展示</th><th>记录</th></tr></thead><tbody data-node="retired-rows"></tbody></table></div></details>
    <details data-node="add-panel"><summary>新增服务器 · 预检并部署</summary><form data-node="form" autocomplete="off">
    <input data-node="id" type="hidden"><label>显示名称<input data-node="name" type="text" required pattern="[A-Za-z0-9_-]{1,40}" maxlength="40"></label>
    <div class="a5-key-fields"><label>服务器 IP / 域名<input data-node="host" type="text" required maxlength="253"></label><label>SSH端口<input data-node="port" type="number" min="1" max="65535" value="22" required></label></div>
    <p>通过 root 接入。优先使用管理端已配置的运维密钥；无免密权限时可仅为本次预检/部署输入一次性密码。密码不写配置、不保存到浏览器。</p>
    <label>一次性 root 密码（可留空）<input data-node="password" type="password" autocomplete="new-password" maxlength="4096"></label>
    <button type="button" data-node="scan">读取SSH主机指纹</button><pre data-node="fingerprints"></pre>
    <label>与可信来源核对后的指纹<input data-node="fingerprint" type="text" placeholder="SHA256:…" required></label>
    <label><input data-node="trusted" type="checkbox"> 已通过服务器所有者或可信记录核对该指纹</label>
    <p><button type="button" data-node="probe">确认身份并预检</button> <span data-node="probe-result" role="status" aria-live="polite"></span></p>
    <label>每台预约卡数<select data-node="cards"><option value="8">8卡</option><option value="16">16卡</option></select></label>
    <p>新服务器自动同步主节点的资源池白名单，无需选择访问人员。禁用或已过期的授权不会生效；机器互登公钥由后端维护。</p>
    <button type="submit" data-node="prepare" class="primary">查看部署计划</button><p data-node="prepare-result" role="status" aria-live="polite"></p></form></details>
    <div data-node="plan" hidden><h3>核对操作计划</h3><pre data-node="plan-text"></pre><p>仅部署本资源池所属服务。缺少采集依赖时显示具体缺项，不会把纳管成功显示为硬件采集成功。</p><label>本次执行 root 密码（已有免密或已在本窗口填写时可留空）<input data-node="apply-password" type="password" autocomplete="new-password" maxlength="4096"></label><button type="button" data-node="apply" class="primary">本机签名并执行</button><button type="button" data-node="cancel-plan">取消本次计划</button></div>
    <div data-node="progress" hidden><h3>本次执行进度</h3><p>只显示本次窗口提交的操作；关闭窗口清空展示，后台任务仍会继续执行。</p><div data-node="operations" aria-live="polite"></div></div>`;
  overlay.querySelector('.a5-key-dialog').append(section);host.append(overlay);
  const q = name => section.querySelector('[data-node="'+name+'"]');
  const closeButton=overlay.querySelector('[data-node-close]');
  let data=null, probe=null, prepared=null, working=false, timer=null, disposed=false, opener=null, viewGeneration=0, workingGeneration=-1, actionSerial=0, interactionVersion=0, refreshInFlight=false, inputVersion=0, chosenNode=null;
  const viewOperationIds=new Set();
  const recoveryRows=new Map();
  let recoveryRunning=false;
  function resetRecovery(){recoveryRows.clear();recoveryRunning=false;q('recovery-rows').replaceChildren();q('recovery').hidden=true;q('recovery-note').textContent='';q('recovery-summary').textContent='';q('recover').dataset.policyDisabled='false';q('recover').disabled=false;}
  function resetProgress(){viewOperationIds.clear();q('operations').replaceChildren();q('progress').hidden=true;}
  function resetView(){resetProgress();resetRecovery();q('retired').open=false;q('add-panel').open=false;prepared=null;probe=null;chosenNode=null;q('plan').hidden=true;q('password').value='';q('apply-password').value='';q('probe-result').textContent='';q('probe').textContent='确认身份并预检';q('probe').removeAttribute('aria-busy');q('prepare-result').textContent='';q('prepare').textContent='查看部署计划';q('prepare').removeAttribute('aria-busy');q('notice').textContent='';q('refresh-status').textContent='';}
  function close(){viewGeneration++;overlay.hidden=true;resetView();if(opener?.isConnected)opener.focus();}
  closeButton.onclick=close;
  function onKeyDown(event){if(event.key==='Escape'&&!overlay.hidden){event.preventDefault();close();}}
  document.addEventListener('keydown',onKeyDown);
  const nonce = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), x=>x.toString(16).padStart(2,'0')).join('');
  const target = () => ({host:q('host').value.trim(),ssh_port:Number(q('port').value),host_key_fingerprint:q('fingerprint').value.trim()});
  const connection = () => q('password').value ? {password:q('password').value} : null;
  function notice(text) {if(!disposed)q('notice').textContent=text||'';}
  const currentView = generation => !disposed&&!overlay.hidden&&generation===viewGeneration&&state()?.profile?.role==='key_admin';
  const activeAction = () => working&&workingGeneration===viewGeneration;
  async function act(fn, {onError}={}) {
    if(disposed)return;
    if(activeAction()){notice('正在处理上一项操作，请等待其完成。');return;}
    const generation=viewGeneration, serial=++actionSerial;
    working=true;workingGeneration=generation;interactionVersion++;
    section.querySelectorAll('button').forEach(b=>b.disabled=true);
    try {await fn();} catch(error){if(currentView(generation)){if(onError)onError(error);notice(error.message);report(error.message);}}
    finally {if(serial===actionSerial){working=false;if(!disposed)section.querySelectorAll('button').forEach(b=>b.disabled=b.dataset.policyDisabled==='true');}}
  }
  function clearPlan(){prepared=null;q('plan').hidden=true;q('prepare-result').textContent='';resetProgress();}
  function invalidate(){inputVersion++;probe=null;chosenNode=null;clearPlan();q('probe-result').textContent='';}
  for(const key of ['host','port','fingerprint','trusted'])q(key).addEventListener('input',invalidate);
  for(const key of ['id','name','cards'])q(key).addEventListener('input',()=>{inputVersion++;clearPlan();});
  function validateTarget(){const t=target();if(!t.host)throw new Error('请填写服务器 IP / 域名。');if(!Number.isInteger(t.ssh_port)||t.ssh_port<1||t.ssh_port>65535)throw new Error('SSH端口应为1到65535之间的整数。');return t;}
  const endpointKey=t=>t?.host?String(t.host).trim().toLowerCase().replace(/\.$/,'')+':'+Number(t.ssh_port||22):'';
  function nodeForTarget(t){
    const key=endpointKey(t),fingerprint=probe?.machine?.machine_fingerprint||probe?.machine_fingerprint;
    const matches=(data?.nodes||[]).filter(n=>endpointKey(n.target)===key);
    if(matches.some(n=>(n.lifecycle||n.state)!=='retired'))throw new Error('该 IP 和 SSH 端口已在资源池中纳管，无需重复新增。');
    const operations=Array.isArray(data?.operations)?data.operations:Object.values(data?.operations||{});
    const lastRetirement=n=>Math.max(0,...operations.filter(o=>o.plan?.action==='retire'&&o.plan?.node?.node_id===(n.node_id||n.id)&&o.status==='succeeded').map(o=>o.created_at||0));
    const previous=matches.filter(n=>fingerprint&&n.machine_fingerprint===fingerprint).sort((a,b)=>(b.generation||1)-(a.generation||1)||lastRetirement(b)-lastRetirement(a))[0];
    if(previous){q('id').value=previous.node_id||previous.id;return q('id').value;}
    const signature=key+'|'+(fingerprint||'');
    if(!chosenNode||chosenNode.signature!==signature)chosenNode={signature,id:'node-'+nonce().slice(0,24)};
    q('id').value=chosenNode.id;return chosenNode.id;
  }
  function planError(error){
    const message=error.message||String(error);
    const messages={node_id_already_used:'节点记录已变化，请刷新节点列表后按同一 IP 和 SSH 端口重新预检。',node_probe_expired:'预检已过期，请重新点击确认身份并预检。',node_name_already_exists:'这个显示名称已被正在纳管的服务器使用，请换一个名称。',node_plan_state_changed_prepare_again:'节点状态已变化，请刷新后重新生成计划。',machine_already_managed:'该服务器已经纳管，请使用现有服务器记录。',target_already_owned_or_requires_migration:'服务器尚有纳管归属，请先确认原退管流程已完成。'};
    return new Error(Object.entries(messages).find(([code])=>message.includes(code))?.[1]||message);
  }
  function cell(row,text){const td=document.createElement('td');td.textContent=text;row.append(td);return td;}
  function samples(name){return data?.directory?.monitoring?.samples?.filter(x=>x.metric?.node===name)||[];}
  function draw({updateForm=true}={}) {
    const directory=data?.directory; q('rows').replaceChildren();q('retired-rows').replaceChildren();
    const backend = Array.isArray(data?.nodes)?data.nodes:[];
    const rows = directory?.nodes || backend;
    const retiredIds=new Set(rows.filter(node=>node.state==='retired'||backend.some(remote=>(remote.node_id||remote.id)===(node.node_id||node.id)&&remote.lifecycle==='retired')).map(node=>node.node_id||node.id));
    q('retired').hidden=retiredIds.size===0;q('retired-title').textContent='已退管机器（'+retiredIds.size+'）';
    const currentRows=rows.filter(node=>!retiredIds.has(node.node_id||node.id));
    if(updateForm){
    if(currentRows.length){q('cards').value=String(currentRows[0].cards_per_node||8);q('cards').disabled=true;}
    }
    for(const node of rows) {
      const id=node.node_id||node.id, remote=backend.find(x=>(x.node_id||x.id)===id)||{};
      const retired=retiredIds.has(id);
      const row=document.createElement('tr'), endpoint=node.target||remote.target||{};
      cell(row,(node.name||id)+'\n'+(endpoint.host?endpoint.host+':'+endpoint.ssh_port:'预约目录占位，未配置SSH目标'));
      const sync=(state()?.sync||[]).find(x=>x.node_id===id);
      const execution=remote.execution||{};
      const keyExecution=execution.applied&&(execution.ssh_authorization_applied||execution.pam_gate_applied)?'登录限制已生效':execution.ssh_key_sync?.mode==='managed'?'仅同步公钥（未启用登录限制）':execution.ssh_key_sync?.mode==='off'||execution.ssh_key_sync?.status==='disabled'?'独立公钥同步关闭；登录限制未确认':'未确认';
      cell(row,(remote.status||remote.lifecycle||node.state||'未知')+'\n公钥名单：'+(sync?(sync.online?'节点在线，请核对版本收据':'节点离线'):'未取得同步收据')+'\nSSH公钥执行：'+keyExecution);
      const collection=node.collection||remote.collection||{};
      const observed=samples(node.name||id);
      const processSample=observed.find(x=>x.metric.__name__==='ascend_process_inventory_success');
      const checks=[['node','系统'],['npu','NPU'],['processes','进程']].map(([job,label])=>{
        const sample=observed.find(x=>x.metric.__name__==='up'&&x.metric.job===job);
        return {label,ready:!!sample&&Number(sample.value?.[1])===1,text:label+(!sample?'等待首次采样':Number(sample.value?.[1])===1?'可达':'采集失败')};
      });
      const inventory=!!processSample&&Number(processSample.value?.[1])===1;
      const healthy=checks.every(x=>x.ready)&&inventory;
      let text=(healthy?'实时采集正常':'实时采集尚未完整可用')+'\n'+checks.map(x=>x.text).join('、')+'；NPU进程清单'+(inventory?'有效':'尚无有效清单');
      if(directory?.monitoring?.status==='unavailable')text='实时采集无法核实：'+directory.monitoring.reason;
      if(collection.reason)text+='\n上次安装检测：'+collection.reason;
      if(retired)text=collection.reason||'已退管，保留历史监控';
      const td=cell(row,text);
      if(!retired){
        const link=document.createElement('a');link.textContent='查看原监控与进程图表';link.href=location.pathname+'?var-node='+encodeURIComponent(node.name||id);link.target='_blank';link.rel='noopener';td.append(document.createElement('br'),link);
      }
      const blockers=node.blockers||[], actions=cell(row,retired?'历史记录保留':blockers.length?'未结束预约 '+blockers.length+' 条：'+blockers.map(x=>x.id).join('、'):'无已知预约阻断');
      if(!retired){
        const button=document.createElement('button');button.type='button';button.textContent='退管服务器';
        const active=currentRows.filter(x=>x.state==='active').length;
        const protectedNode=remote.is_manager||remote.manager||remote.protected||remote.manage_local_host;
        const managed=remote.lifecycle==='active'&&!!endpoint.host;
        button.disabled=!!(blockers.length||protectedNode||!managed||active<=2||node.state==='draining');
        button.dataset.policyDisabled=String(button.disabled);
        button.title=protectedNode?'管理节点不可删除':!managed?'尚未完成真实节点纳管':active<=2?'至少保留两台可预约节点':blockers.length?blockers.map(x=>x.reason||'请先结束受影响预约').join('；'):'';
        button.onclick=()=>act(async()=>{if(!confirm('核对退管 '+(node.name||id)+'？将撤销本池纳管与采集，不停止用户作业。'))return;await prepare({action:'retire',request_id:nonce(),node_id:id});});
        actions.append(document.createElement('br'),button);
      }
      q(retired?'retired-rows':'rows').append(row);
    }
    drawOperations();
    drawRecovery();
    if(updateForm&&directory?.monitoring?.status==='unavailable')notice(directory.monitoring.reason);
  }
  const operationSteps={
    add:[['ssh-preflight','核对SSH连接与机器身份'],['frontend-check','检查节点纳管与预约条件'],['register','登记节点与集群归属'],['scopes','同步主节点统一白名单'],['install','部署节点服务并检查采集组件'],['machine-whitelist','登记机器公钥并同步互登授权'],['frontend-commit','更新预约与监控目录'],['active','确认节点纳管状态']],
    retire:[['ssh-preflight','核对SSH连接与机器身份'],['frontend-drain','检查预约并暂停新预约'],['draining','标记节点退管中'],['disable','停止本池策略下发'],['retire-prepare','停止本池服务并移除本池授权'],['recovery-connection','确认独立SSH连接仍可用'],['revoke','撤销节点凭据与公钥范围'],['frontend-commit','移除预约与采集入口'],['release','释放节点唯一归属'],['retired','确认节点退管状态']]
  };
  const completedStepStatuses=new Set(['checked','registered','scopes_updated','installed','applied','active','draining','ready_to_release','revoked','released','retired']);
  const operationErrors={
    node_mesh_key_already_owned:'此机器的SSH公钥已被其他节点或人员使用，请提供独立的机器SSH身份后重试。',
    node_mesh_private_key_unusable:'节点现有SSH私钥无法用于免密互登，请核对密钥是否需要口令。',
    ssh_host_key_scan_failed:'无法读取SSH主机指纹，请检查节点SSH服务。',
    ssh_host_key_changed_or_untrusted:'SSH主机指纹与确认记录不一致，请重新核对目标。',
    ssh_authentication_or_bootstrap_failed:'SSH认证或初始化失败，请核对连接凭据和运行环境。',
    ssh_operation_timeout_reconcile_before_retry:'SSH处理超时，请先核对节点当前状态再重试。',
    ssh_client_unavailable:'管理节点缺少可用的SSH客户端，请检查部署环境。',
    target_machine_identity_changed:'节点机器身份发生变化，请重新核对目标。',
    worker_managed_key_sync_not_confirmed:'节点公钥同步尚未确认，请检查后重试。',
    independent_recovery_credential_required:'缺少独立运维凭据，请补充后重试。',
    deploy_key_is_managed_supply_independent_recovery:'当前部署密钥属于本池授权，请改用独立运维凭据。',
    manager_restarted_reconcile_before_retry:'管理服务已重启，请核对节点当前状态后重试。',
    operation_administrator_no_longer_authorized:'管理员权限已变更，后续步骤已暂停。',
    node_deployment_source_changed_prepare_again:'服务安装文件已变化，请重新准备并签名。'
  };
  function operationState(operation,action){
    const label=action==='add'?'新增服务器':action==='retire'?'退管服务器':'节点操作';
    const status=operation.status;
    if(status==='succeeded'&&!operation.error)return {kind:'success',text:label+'成功',detail:action==='add'?'节点已加入本资源池，预约与监控目录已更新。':action==='retire'?'节点已退出本资源池，历史记录保留，业务数据未删除。':'后台已确认本次操作完成。'};
    if(status==='failed')return {kind:'error',text:label+'失败',detail:'请查看未完成步骤，处理原因后可重新准备重试。'};
    if(status==='partial')return {kind:'warning',text:label+'未完成',detail:'部分步骤已完成，请先核对节点当前状态，再处理未完成步骤。'};
    if(status==='awaiting-input')return {kind:'warning',text:label+'待补充信息',detail:'任务已暂停，请核对当前状态并补充所需信息后重试。'};
    if(status==='running')return {kind:'running',text:'正在'+label,detail:'后台正在执行，请等待下方步骤更新。'};
    if(status==='pending'||status==='submitted')return {kind:'running',text:label+'等待执行',detail:'操作已提交，正在等待后台确认执行状态。'};
    return {kind:'warning',text:label+'结果待确认',detail:'尚未取得可确认的最终结果，请刷新状态或联系管理员查看后台记录。'};
  }
  function stepState(operation,name,result){
    const interrupted=['failed','partial','awaiting-input'].includes(operation.status);
    if(name===operation.current_step&&interrupted)return '未完成，需处理';
    if(result!==undefined){
      if(!result||typeof result!=='object')return '待确认';
      const status=result&&result.status;
      if(['skipped','disabled','off','not_applicable'].includes(status))return '未执行（按配置跳过）';
      if(completedStepStatuses.has(status))return '已完成';
      if(status===undefined&&['ssh-preflight','recovery-connection','disable'].includes(name))return '已完成';
      if(status==='failed'||status==='error')return '未完成，需处理';
      if(status==='running'||status==='pending')return '处理中';
      return '待确认';
    }
    if(name===operation.current_step&&operation.status==='running')return '正在处理';
    if(operation.status==='pending'||operation.status==='submitted'||operation.status==='running')return '等待执行';
    return operation.status==='succeeded'?'未提供步骤明细':'尚未执行';
  }
  function drawOperations(){
    q('operations').replaceChildren();
    const operations=Array.isArray(data?.operations)?data.operations:Object.values(data?.operations||{});
    q('progress').hidden=viewOperationIds.size===0;
    for(const id of viewOperationIds){
      const operation=operations.find(item=>(item.operation_id||item.id||item.plan?.operation_id)===id)||{operation_id:id,status:'submitted'};
      const action=operation.action||operation.plan?.action, node=operation.node||operation.plan?.node||{};
      const nodeName=node.name||node.node_id||operation.node_id||'目标节点';
      const result=operationState(operation,action), card=document.createElement('article');card.className='a5-node-operation';
      const heading=document.createElement('h4');heading.textContent=(action==='add'?'新增服务器':action==='retire'?'退管服务器':'节点操作')+' · '+nodeName;card.append(heading);
      const steps=document.createElement('ol');steps.className='a5-node-operation-steps';
      for(const [name,label] of operationSteps[action]||[]){
        const item=document.createElement('li');item.textContent=label+'：'+stepState(operation,name,operation.steps?.[name]);steps.append(item);
      }
      if(steps.children.length)card.append(steps);
      const collection=operation.steps?.install?.collection;
      if(action==='add'&&collection&&collection.status==='unavailable'){
        const hint=document.createElement('p');hint.className='a5-node-operation-note';hint.textContent='采集提示：节点服务已部署，硬件采集尚未完整可用。'+(collection.reason||'请在节点列表核对采集依赖。');card.append(hint);
      }
      const final=document.createElement('div');final.className='a5-node-operation-result a5-node-operation-'+result.kind;final.setAttribute('role','status');
      const title=document.createElement('strong');title.textContent=result.text+' · '+nodeName;
      const detail=document.createElement('p');detail.textContent=result.detail;final.append(title,detail);
      if(operation.error){const error=document.createElement('p');error.textContent='原因：'+(operationErrors[operation.error]||'后台返回异常，请联系管理员查看后台记录。');final.append(error);}
      card.append(final);
      if(['failed','partial','awaiting-input'].includes(operation.status)){
        const retry=document.createElement('button');retry.type='button';retry.textContent='重新准备重试';retry.onclick=()=>act(()=>prepare({action:'retry',request_id:nonce(),node_id:operation.node_id||operation.node?.node_id||operation.plan?.node?.node_id,operation_id:operation.operation_id||operation.id}));card.append(retry);
      }
      q('operations').append(card);
    }
  }
  function recoveryError(error){
    const code=String(error?.message||error||'');
    if(/host_key_changed|identity|another_cluster|installation.*mismatch|generation|enrollment/.test(code))return {text:'需人工检查',detail:'机器身份或纳管绑定已经变化，未自动接管或重新纳管。'};
    if(/ssh_host_key_scan_failed|ssh_operation_timeout|ssh_client_unavailable/.test(code))return {text:'SSH不可达',detail:'等待机器、网络或SSH服务恢复后重试。'};
    if(/ssh_authentication_or_bootstrap_failed/.test(code))return {text:'SSH认证失败',detail:'请检查现有运维密钥或SSH访问权限，未修改登录凭据。'};
    if(/in_progress|already_running|operation_not_retryable/.test(code))return {text:'任务正在执行',detail:'此节点已有纳管、退管或恢复任务，请等待原任务完成。'};
    if(/retired|not_active|only_managed_active/.test(code))return {text:'已跳过',detail:'节点不在当前可恢复范围内，未自动重新纳管。'};
    return {text:'服务失败',detail:'未能确认服务恢复，请检查后台恢复记录及该节点已有安装。'};
  }
  function drawRecovery(){
    if(!recoveryRows.size)return;
    const operations=Array.isArray(data?.operations)?data.operations:Object.values(data?.operations||{});
    for(const row of recoveryRows.values()){
      const op=row.operationId&&operations.find(item=>(item.operation_id||item.id)===row.operationId);
      if(op){
        if(op.status==='succeeded'){
          const result=op.result||{};
          if(result.status==='skipped'||result.status==='recovered'){
            row.done=true;row.kind='success';row.text=result.status==='skipped'?'正常，无需恢复':'已恢复';
            row.detail=result.status==='skipped'?'本池服务运行正常，未重启健康节点。':'本池服务与原名单同步已恢复。';
            if(result.dependency_status==='unavailable'||result.collection?.status==='unavailable')row.detail+='采集缺依赖：硬件或系统采集尚未完整可用，请核对节点采集组件。';
          }else{row.done=true;row.kind='warning';row.text='结果待核实';row.detail='后台尚未提供可确认的恢复结论，请刷新或检查恢复记录。';}
        }else if(['failed','partial','awaiting-input'].includes(op.status)){
          const failure=recoveryError(op.error);row.done=true;row.kind='warning';row.text=failure.text;row.detail=failure.detail;
        }else{row.text=String(op.current_step||'').startsWith('recover-services')?'恢复中':'检查中';row.detail='正在核对现有服务与纳管身份，请稍候。';}
      }
      row.statusCell.textContent=row.text;row.statusCell.className='a5-node-recovery-'+(row.kind||'running');row.detailCell.textContent=row.detail;
    }
    const rows=[...recoveryRows.values()],done=rows.filter(row=>row.done).length;
    q('recovery-summary').textContent='已完成 '+done+' / '+rows.length+' 台；正常节点跳过，SSH不可达的节点等待后重试。';
    if(done===rows.length){recoveryRunning=false;q('recover').dataset.policyDisabled='false';if(!activeAction())q('recover').disabled=false;}
  }
  q('recover').onclick=()=>{
    if(recoveryRunning||state()?.profile?.role!=='key_admin')return;
    return act(async()=>{
      const generation=viewGeneration;
      if(!Array.isArray(data?.client_features)||!data.client_features.includes('node-recovery-v1')){
        q('recovery-note').textContent='当前客户端尚不支持签名恢复，请使用本轮更新的测试客户端后重试。';return;
      }
      const backend=data?.nodes||[],directory=data?.directory?.nodes||backend;
      const nodes=directory.filter(node=>(node.state||node.lifecycle)==='active').map(node=>({...node,...backend.find(remote=>(remote.node_id||remote.id)===(node.node_id||node.id))})).filter(node=>(node.lifecycle||node.state)!=='retired');
      resetRecovery();q('recovery').hidden=false;
      if(!nodes.length){q('recovery-note').textContent='没有可恢复的在管从节点；管理节点、已退管或尚未完成纳管的节点不会自动恢复。';return;}
      recoveryRunning=true;q('recover').dataset.policyDisabled='true';q('recover').disabled=true;
      q('recovery-note').textContent='仅恢复现有从节点；管理节点跳过，已退管节点不参与恢复，不会重装或修改人员权限。关闭窗口后已提交的后台任务继续执行。';
      for(const node of nodes){
        const element=document.createElement('tr');cell(element,(node.name||node.node_id)+'\n'+(node.target?.host?node.target.host+':'+node.target.ssh_port:'未配置SSH入口'));
        const row={node,text:'等待检查',detail:'等待提交恢复检查。',done:false,statusCell:cell(element,'等待检查'),detailCell:cell(element,'等待提交恢复检查。')};
        if(node.protected||node.is_manager||node.frontend_enabled){row.done=true;row.kind='success';row.text='已跳过';row.detail='管理节点不在从节点恢复范围内。';}
        else if(!node.target?.host){row.done=true;row.kind='warning';row.text='未配置SSH入口';row.detail='这是预约目录占位，未执行节点恢复。';}
        else if(node.lifecycle!=='active'){row.done=true;row.kind='warning';row.text='已跳过';row.detail='尚未完成真实从节点纳管，请先核对原节点任务。';}
        recoveryRows.set(node.node_id||node.id,row);q('recovery-rows').append(element);
      }
      drawRecovery();
      for(const row of recoveryRows.values()){
        if(!currentView(generation))return;
        if(row.done)continue;
        row.text='检查中';row.detail='正在准备现有节点的受限恢复操作。';drawRecovery();
        try{
          const next=await rpc('node-prepare',{change:{action:'recover',request_id:nonce(),node_id:row.node.node_id||row.node.id}});
          if(!currentView(generation))return;
          const result=await rpc('node-apply',{approval_id:next.approval_id});
          if(!currentView(generation))return;
          row.operationId=result.operation_id;row.text='检查中';row.detail='已提交，正在核对节点服务。';
        }catch(error){if(!currentView(generation))return;const failure=recoveryError(error);row.done=true;row.kind='warning';row.text=failure.text;row.detail=failure.detail;}
        drawRecovery();
      }
      if(currentView(generation))await refresh();
    },{onError:()=>{q('recovery-note').textContent='暂时无法读取恢复状态，请刷新后重试；已提交的后台任务不会取消。';}});
  };
  async function refresh({background=false}={}){
    if(background&&(refreshInFlight||activeAction()))return;
    const generation=viewGeneration, version=interactionVersion;
    if(background)refreshInFlight=true;
    try {
      const next=await rpc('node-state');
      if(!currentView(generation)||version!==interactionVersion)return;
      data=next;draw({updateForm:!background});q('refresh-status').textContent='';
    } catch(error){if(background){if(currentView(generation)&&version===interactionVersion)q('refresh-status').textContent='自动刷新失败，请手动刷新：'+error.message;}else throw error;}
    finally {if(background)refreshInFlight=false;}
  }
  async function prepare(change){
    const generation=viewGeneration, version=inputVersion;
    clearPlan();
    if(change.action==='add')q('prepare-result').textContent='正在生成部署计划…';
    const next=await rpc('node-prepare',{change});
    if(!currentView(generation)||version!==inputVersion)return;
    prepared=next;
    const plan=prepared.plan;
    q('plan-text').textContent=JSON.stringify({操作:plan.action==='add'?'新增服务器':'退管服务器',服务器:plan.node?.name,SSH入口:plan.node?.target?.host+':'+plan.node?.target?.ssh_port,SSH主机指纹:plan.node?.target?.host_key_fingerprint,预约卡数:plan.node?.cards_per_node,白名单来源:'主节点统一白名单',有效公钥数量:(plan.all_pool_rule_ids||[]).length,固定密码来源数量:(plan.password_rule_ids||[]).length,动态IP平台数量:(plan.platform_ids||[]).length},null,2);
    q('plan').hidden=false;notice('请核对以上服务器及操作范围，再本机签名。');
    if(typeof q('plan').scrollIntoView==='function')q('plan').scrollIntoView({block:'nearest'});
  }
  q('scan').onclick=()=>act(async()=>{
    invalidate();const t=validateTarget();delete t.host_key_fingerprint;
    const generation=viewGeneration, version=inputVersion;
    q('fingerprints').textContent='正在读取SSH主机指纹…';
    const result=await rpc('node-probe',{target:t}).catch(error=>{if(currentView(generation)&&version===inputVersion)throw error;return null;});
    if(!currentView(generation)||version!==inputVersion)return;
    q('fingerprints').textContent=JSON.stringify(result.host_keys||result.host_key_fingerprints||result.host_key_fingerprint||result.target||result,null,2);
    const fp=result.host_key_fingerprint||result.target?.host_key_fingerprint;
    if(fp)q('fingerprint').value=fp;
    q('trusted').checked=false;notice('仅已读取网络提供的指纹；请与可信来源核对后勾选确认。');
  },{onError:error=>{q('fingerprints').textContent='读取失败：'+error.message;}});
  q('probe').onclick=()=>act(async()=>{
    const generation=viewGeneration, version=inputVersion, t=validateTarget();
    probe=null;clearPlan();
    if(!q('trusted').checked||!t.host_key_fingerprint)throw new Error('请先核对SSH主机指纹并勾选确认。');
    q('probe-result').textContent='正在预检SSH、机器归属及安装前提，请稍候…';
    q('probe').textContent='正在预检…';q('probe').setAttribute('aria-busy','true');
    try {
      const result=await rpc('node-probe',{target:t,...(connection()?{connection:connection()}:{})});
      if(!currentView(generation)||version!==inputVersion)return;
      if(!result.probe_id)throw new Error(result.error||result.message||'预检未通过，不能部署。');
      probe=result;
      q('probe-result').textContent='预检通过 · '+(probe.machine_fingerprint||probe.machine?.fingerprint||probe.machine?.machine_fingerprint||'已核对机器身份');notice('预检完成，尚未安装。');
    } catch(error){if(currentView(generation)&&version===inputVersion)throw error;}
    finally {if(currentView(generation)){q('probe').textContent='确认身份并预检';q('probe').removeAttribute('aria-busy');}}
  },{onError:error=>{q('probe-result').textContent='预检失败：'+error.message;}});
  q('form').noValidate=true;
  q('form').onsubmit=event=>{event.preventDefault();act(async()=>{
    const generation=viewGeneration,version=inputVersion;clearPlan();q('prepare-result').textContent='正在生成部署计划…';
    q('prepare').textContent='正在生成计划…';q('prepare').setAttribute('aria-busy','true');
    try {
      if(!probe?.probe_id||!q('trusted').checked)throw new Error('请先完成可信SSH预检。');
      const name=q('name').value.trim(),t=validateTarget(),cards=Number(q('cards').value);
      if(!/^[A-Za-z0-9_-]{1,40}$/.test(name))throw new Error('请填写显示名称，只能使用字母、数字、下划线或连字符。');
      if(![8,16].includes(cards))throw new Error('预约卡数尚未加载，请刷新节点列表后重试。');
      const node_id=nodeForTarget(t);
      await prepare({action:'add',request_id:nonce(),node_id,name,target:t,probe_id:probe.probe_id,cards_per_node:cards});
      if(currentView(generation))q('prepare-result').textContent=version!==inputVersion?'配置已变化，请重新查看部署计划。':prepared?'部署计划已生成，请在下方核对并签名执行。':'';
    } catch(error){if(currentView(generation)&&version===inputVersion)throw planError(error);}
    finally {if(currentView(generation)){q('prepare').textContent='查看部署计划';q('prepare').removeAttribute('aria-busy');}}
  },{onError:error=>{q('prepare-result').textContent='无法生成部署计划：'+error.message;}});};
  q('apply').onclick=()=>act(async()=>{
    if(!prepared)throw new Error('请先准备操作计划。');
    const generation=viewGeneration, action=prepared.plan?.action;
    try {
      const credentials=q('apply-password').value?{password:q('apply-password').value}:connection();
      const result=await rpc('node-apply',{approval_id:prepared.approval_id,...(credentials?{connection:credentials}:{})});
      if(disposed||overlay.hidden||generation!==viewGeneration)return;
      viewOperationIds.clear();viewOperationIds.add(result.operation_id);drawOperations();
      notice((action==='add'?'已提交新增请求':action==='retire'?'已提交退管请求':'已提交节点操作')+'，请查看本次执行进度。');prepared=null;q('plan').hidden=true;await refresh();
    } finally {if(!disposed&&generation===viewGeneration){q('password').value='';q('apply-password').value='';}}
  });
  q('cancel-plan').onclick=()=>{prepared=null;q('plan').hidden=true;q('password').value='';q('apply-password').value='';};
  q('refresh').onclick=()=>act(refresh);
  return {
    renderRole(admin){section.hidden=!admin;if(!admin){viewGeneration++;overlay.hidden=true;resetView();if(timer){clearInterval(timer);timer=null;}}else if(!timer){timer=setInterval(()=>{if(!overlay.hidden&&!document.hidden&&!activeAction())refresh({background:true});},4000);}},
    open(){if(disposed||state()?.profile?.role!=='key_admin')return;if(overlay.hidden){viewGeneration++;resetView();}opener=document.activeElement;overlay.hidden=false;overlay.querySelector('.a5-key-dialog').scrollTop=0;closeButton.focus();act(refresh);},
    close,
    dispose(){if(timer)clearInterval(timer);viewGeneration++;resetProgress();document.removeEventListener('keydown',onKeyDown);q('password').value='';q('apply-password').value='';disposed=true;overlay.remove();}
  };
};
