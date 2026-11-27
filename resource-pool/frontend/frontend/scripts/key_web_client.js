(() => {
  'use strict';
  if (document.getElementById('a5-key-nav')) return;
  const fragment = new URLSearchParams(location.hash.slice(1));
  if (/^[a-f0-9]{64}$/.test(fragment.get('a5_bridge') || '') && /^\d{4,5}$/.test(fragment.get('helper') || '')) {
    sessionStorage.setItem('a5-key-bridge', JSON.stringify({secret:fragment.get('a5_bridge'),port:Number(fragment.get('helper'))}));
    history.replaceState(null, '', location.pathname + location.search);
  }
  let bridge = null, state = null, busy = false, keyInfo = null, inlineRoot = null, inlineManage = null, closing = false, mountTimer = null;
  let pageIndex=0, inlineReview=null, inlineNodes=null, nodeUi=null;
  let requestPage=0, requestTotal=null, requestSequence=0, requestTimer=null, requestFailure='';
  const pageSize=10;
  try { bridge = JSON.parse(sessionStorage.getItem('a5-key-bridge') || 'null'); } catch (_) {}
  const css = document.createElement('link'); css.rel='stylesheet'; css.href='/a5-key/client.css'; document.head.append(css);
  const nav = document.createElement('div'); nav.id='a5-key-nav';
  nav.style.display='none';
  nav.innerHTML='<button id="a5-key-identity" type="button">SSH 密钥登录</button><button id="a5-key-manage" type="button" hidden>公钥管理</button>';
  const overlay = document.createElement('div'); overlay.id='a5-key-overlay'; overlay.hidden=true;
  overlay.innerHTML=`<section class="a5-key-dialog" role="dialog" aria-modal="true" aria-labelledby="a5-key-title">
    <div class="a5-key-row"><h2 id="a5-key-title">SSH 密钥登录</h2><button type="button" id="a5-key-close">返回资源池</button></div>
    <p id="a5-key-profile">当前未登录，请使用已授权的 SSH 密钥登录。</p>
    <p id="a5-key-contact">申请加入资源池，请联系 <strong class="a5-access-contact">部署方配置的联系人</strong>，提供工号、姓名和 SSH 公钥（.pub 文件）。</p>
    <p id="a5-key-apply-link"><a href="/a5-join">提交加入申请 / 查看申请状态</a></p>
    <p id="a5-key-info" class="a5-key-detail"></p><p id="a5-key-error" class="a5-key-error" role="status"></p>
    <div class="a5-key-row"><button type="button" id="a5-key-login" class="primary">使用本机密钥登录</button><button type="button" id="a5-key-refresh" hidden>刷新名单</button><button type="button" id="a5-key-logout" hidden>退出密钥登录</button><button type="button" id="a5-key-copy">复制联系人</button></div>
      <div id="a5-key-admin" hidden><details id="a5-key-requests"><summary>加入申请 · 待审批</summary><button type="button" id="a5-key-request-refresh">刷新申请</button><p id="a5-key-request-count"></p><div class="a5-key-scroll"><table><thead><tr><th>工号 / 姓名</th><th>公钥指纹</th><th>申请时间</th><th>操作</th></tr></thead><tbody id="a5-key-request-rows"></tbody></table></div><div class="a5-key-row"><button type="button" id="a5-key-request-prev">上一页</button><span id="a5-key-request-page"></span><button type="button" id="a5-key-request-next">下一页</button></div></details><h3>人员与公钥名单</h3><p id="a5-key-sync" class="a5-key-detail"></p><div class="a5-key-scroll"><table><thead><tr><th>人员</th><th>身份</th><th>公钥指纹</th><th>节点 SSH 授权</th><th>有效期</th><th>操作</th></tr></thead><tbody id="a5-key-entries"></tbody></table></div>
    <div id="a5-key-pagination" class="a5-key-row" role="navigation" aria-label="人员名单分页" hidden><button type="button" id="a5-key-prev">上一页</button><span id="a5-key-page-info" aria-live="polite"></span><button type="button" id="a5-key-next">下一页</button></div>
    <h3>添加公钥</h3><form id="a5-key-form"><div class="a5-key-fields"><div><label for="a5-key-owner-employee">工号</label><input id="a5-key-owner-employee" type="text" required pattern="[A-Za-z][0-9]{8}" maxlength="9" placeholder="例如 s00000001"></div>
    <div><label for="a5-key-owner-name">姓名</label><input id="a5-key-owner-name" type="text" required maxlength="60" placeholder="例如 示例姓名"></div></div>
    <label for="a5-key-public">SSH 公钥（只接受 .pub）</label><textarea id="a5-key-public" required placeholder="ssh-ed25519 AAAA…"></textarea><input id="a5-key-file" type="file" accept=".pub">
    <label><input id="a5-key-temporary" type="checkbox"> 临时公钥</label><input id="a5-key-expiry" type="datetime-local" hidden>
    <p class="a5-key-detail">未勾选临时即为永久。此处维护资源池公钥名单；SSH登录限制、每日清理和会话关闭是否启用，以后端当前策略为准。</p>
    <button type="submit" class="primary">签名并提交公钥</button></form></div></section>`;
  document.body.append(nav, overlay);
  const $ = id => document.getElementById('a5-key-'+id);
  const nodeScript=document.createElement('script');nodeScript.src='/a5-key/nodes.js';
  nodeScript.onload=()=>{nodeUi=window.ResourcePoolNodeUi({host:document.body,rpc,state:()=>state,report:error});render();};
  document.head.append(nodeScript);
  let accessContact = '';
  function contactHint() { return accessContact ? '申请加入资源池，请联系 '+accessContact+'，提供工号、姓名和 .pub 公钥。' : '正在读取资源池申请联系人。'; }
  function setContact(value) {
    if (typeof value!=='string' || !value.trim()) return;
    accessContact=value.trim();
    for (const el of overlay.querySelectorAll('.a5-access-contact')) el.textContent=accessContact;
  }
  fetch('/a5-key/access.json',{cache:'no-store'}).then(r=>{if(!r.ok)throw new Error();return r.json();}).then(x=>setContact(x.contact)).catch(()=>{});
  const show = () => {if(nodeUi)nodeUi.close();overlay.hidden=false;};
  function error(message) {
    $('error').textContent=message || '';
    const field=inlineRoot && inlineRoot.getElementById('login-error');
    if(field){field.textContent=message || '';field.hidden=!message;}
  }
  async function rpc(path, value={}) {
    if (!bridge || !/^[a-f0-9]{64}$/.test(bridge.secret) || !Number.isInteger(bridge.port) || bridge.port<1024 || bridge.port>65535) throw new Error('请先运行新版客户端启动器，再在当前网页登录。');
    let response;
    try {response=await fetch('http://127.0.0.1:'+bridge.port+'/api/'+path,{method:'POST',mode:'cors',credentials:'omit',headers:{'Content-Type':'application/json','X-A5-Client':bridge.secret},body:JSON.stringify(value)});}
    catch (_) {throw new Error('本机连接服务不可用，请检查启动器窗口是否仍然打开。');}
    const result=await response.json(); if (!response.ok) throw new Error(result.error==='unsupported_operation'?'当前启动器不支持此操作，请关闭旧客户端，重新解压并运行新版客户端。':result.error || '操作未完成'); return result;
  }
  function personnelRows(current) {
    const identities=Array.isArray(current.identities)?current.identities:[];
    const entries=Array.isArray(current.entries)?current.entries:[];
    const machineKeys=new Set(identities.filter(p=>p.role==='machine').map(p=>p.fingerprint));
    const people=new Map();
    for(const entry of entries){
      if(!entry.fingerprint||entry.rule_id.startsWith('host-root-key-')||machineKeys.has(entry.fingerprint))continue;
      if(!people.has(entry.fingerprint))people.set(entry.fingerprint,{entry,identity:identities.find(p=>p.fingerprint===entry.fingerprint)});
    }
    for(const identity of identities){
      if(!identity.fingerprint||identity.enabled===false||!['key_admin','viewer'].includes(identity.role)||machineKeys.has(identity.fingerprint))continue;
      if(!people.has(identity.fingerprint))people.set(identity.fingerprint,{entry:null,identity});
    }
    return [...people.values()];
  }
  function render() {
    const authenticated=!!(state && state.profile), admin=authenticated && state.profile.role==='key_admin';
    if(nodeUi)nodeUi.renderRole(admin);
    if(inlineNodes){inlineNodes.hidden=!admin;inlineNodes.classList.toggle('hidden',!admin);}
    if(inlineRoot && bridge) {
      const profile=authenticated ? state.profile : null;
      inlineRoot.getElementById('employee').value=profile ? (profile.employee || '') : '';
      inlineRoot.getElementById('name').value=profile ? profile.name : '';
      inlineManage.classList.toggle('hidden', !admin);
      inlineManage.hidden=!admin;
      if(inlineReview){inlineReview.classList.toggle('hidden',!admin);inlineReview.hidden=!admin;inlineReview.textContent=requestFailure?'加入审批（读取失败）':requestTotal===null?'加入审批':'加入审批（'+requestTotal+'）';inlineReview.title=requestFailure||'查看加入申请；每 30 秒自动刷新';}
    }
    $('identity').textContent=authenticated ? state.profile.name+' · '+(admin?'公钥管理员':'普通用户') : 'SSH 密钥登录';
    $('title').textContent=admin?'SSH 公钥管理':'SSH 密钥登录';
    $('profile').textContent=authenticated ? '已登录：'+state.profile.name+'（'+(state.profile.employee || state.profile.id)+'）' : '当前未登录，请使用已授权的 SSH 密钥登录。';
    $('contact').hidden=authenticated; $('login').hidden=authenticated; $('logout').hidden=!authenticated; $('refresh').hidden=!admin; $('manage').hidden=!admin; $('admin').hidden=!admin;
    $('copy').hidden=authenticated;
    $('apply-link').hidden=authenticated;
    $('info').textContent=keyInfo ? '本机密钥：'+keyInfo.key_name+' · '+keyInfo.fingerprint : '私钥由本机启动器使用，不会上传到网页或服务器。';
    if (!admin) { $('entries').replaceChildren();pageIndex=0;return; }
    const personnelEntries=personnelRows(state);
    const adminKeys=new Set((state.identities||[]).filter(p=>p.role==='key_admin'&&p.enabled!==false).map(p=>p.fingerprint));
    const activeAdmins=new Set(state.entries.filter(e=>adminKeys.has(e.fingerprint)&&e.enabled&&!e.simulation&&(!e.expires_at||e.expires_at>Date.now()/1000)).map(e=>e.fingerprint)).size;
    const pages=Math.max(1,Math.ceil(personnelEntries.length/pageSize));pageIndex=Math.min(pageIndex,pages-1);
    $('pagination').hidden=personnelEntries.length<=pageSize;
    $('page-info').textContent='第 '+(pageIndex+1)+' / '+pages+' 页 · 共 '+personnelEntries.length+' 人';
    $('prev').disabled=pageIndex===0;$('next').disabled=pageIndex>=pages-1;
    $('request-prev').disabled=requestPage===0;$('request-next').disabled=(requestPage+1)*pageSize>=requestTotal;
    const registered=personnelEntries.filter(person=>person.entry).length;
    $('sync').textContent='人员 '+personnelEntries.length+' 位 · 已登记节点 SSH 公钥 '+registered+' 把 · 名单版本 '+state.version+' · 同步状态 '+state.pull_status.status+'；'+state.sync.filter(x=>x.online).length+'/'+state.nodes.length+' 台在线'+(registered<personnelEntries.length?'。管理身份与节点 SSH 授权分别维护。':'');
    $('entries').replaceChildren();
    for (const {entry,identity} of personnelEntries.slice(pageIndex*pageSize,(pageIndex+1)*pageSize)) {
      const fingerprint=entry?entry.fingerprint:identity.fingerprint;
      const row=document.createElement('tr');
      const role=identity&&identity.role==='key_admin'?'管理员':'普通用户';
      for (const value of [identity ? identity.name+'（'+(identity.employee || identity.id)+'）' : entry.owner,role,fingerprint,entry?[...new Set(entry.targets.map(t=>t.node_id))].join(', '):'未登记节点 SSH 授权',entry?(entry.expires_at ? new Date(entry.expires_at*1000).toLocaleString() : '永久'):'—']) {const cell=document.createElement('td'); cell.textContent=value; row.append(cell);}
      if(!entry){const actions=document.createElement('td');actions.textContent=role==='管理员'?'管理身份由后端维护':'人员身份由后端维护';row.append(actions);$('entries').append(row);continue;}
      const actions=document.createElement('td'), remove=document.createElement('button');remove.type='button';remove.textContent='删除';
      remove.disabled=adminKeys.has(entry.fingerprint)&&activeAdmins<=1;
      if(remove.disabled)remove.title='保留最后一位有效管理员';
      remove.onclick=()=>{const who=identity?identity.name:entry.owner;if(!window.confirm('确认删除 '+who+' 的这把公钥？\n'+entry.fingerprint+'\n同步后将失去工具登录权限；当前不改动主机 SSH 授权或会话。'))return;action(async()=>{const result=await rpc('remove-key',{rule_id:entry.rule_id,fingerprint:entry.fingerprint});error('已提交删除，等待约 5 秒后刷新确认。版本 '+result.version);});};
      actions.append(remove);row.append(actions);
      $('entries').append(row);
    }
  }
  async function loadRequests(background=false) {
    const sequence=++requestSequence;
    let result=await rpc('join-list',{page:requestPage});
    if(sequence!==requestSequence||closing||(background&&busy))return;
    if(requestPage>0&&requestPage*pageSize>=result.total){requestPage=Math.max(0,Math.ceil(result.total/pageSize)-1);result=await rpc('join-list',{page:requestPage});}
    if(sequence!==requestSequence||closing||(background&&busy))return;
    requestTotal=result.total;requestFailure='';
    $('request-count').textContent=(requestTotal?'待处理 '+requestTotal+' 条':'暂无待审批申请。有人提交申请后，这里会显示“通过 / 拒绝”按钮。')+'（每 30 秒自动刷新）';
    $('request-page').textContent='第 '+(requestPage+1)+' / '+Math.max(1,Math.ceil(requestTotal/pageSize))+' 页';
    $('request-rows').replaceChildren();
    for(const item of result.requests){
      const row=document.createElement('tr');
      for(const value of [item.employee+' / '+item.name,item.fingerprint,new Date(item.created*1000).toLocaleString()]){const cell=document.createElement('td');cell.textContent=value;row.append(cell);}
      const cell=document.createElement('td');
      for(const [verb,label] of [['approve','通过'],['reject','拒绝']]){
        const button=document.createElement('button');button.type='button';button.textContent=item.status==='approving'?'处理中':label;button.disabled=item.status!=='pending';button.dataset.reviewPending=String(item.status==='pending');
        button.onclick=()=>{if(!window.confirm((verb==='approve'?'通过后将此公钥作为普通用户加入集群白名单；实际 SSH 授权由后端模式决定。':'确认拒绝此申请？')+'\n'+item.employee+' / '+item.name+'\n'+item.fingerprint))return;action(async()=>{await rpc('join-'+verb,{id:item.id,expected:{fingerprint:item.fingerprint,employee:item.employee,name:item.name}});await loadStatus();await loadRequests();error(verb==='approve'?'审批通过，已写入白名单。':'已拒绝申请。');});};
        cell.append(button);
      }
      row.append(cell);$('request-rows').append(row);
    }
  }
  async function pollRequests() {
    if(busy||closing||document.hidden||state?.profile?.role!=='key_admin')return;
    try {await loadRequests(true);}
    catch(e){if(closing)return;requestFailure=e.message;$('request-count').textContent='申请读取失败：'+e.message;}
    if(!closing)render();
  }
  async function action(fn) {
    if (busy || closing) return; busy=true;error('');
    for (const button of overlay.querySelectorAll('button')) button.disabled=true;
    try {await fn();} catch (e) {error(e.message);}
    finally {busy=false;if(!closing){for(const button of overlay.querySelectorAll('button')) button.disabled=button.dataset.reviewPending==='false'||button.dataset.policyDisabled==='true';render();}}
  }
  async function queueApi(path, value) {
    const response=await fetch('/a5-queue/api/'+path,{method:value===undefined?'GET':'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-A5-Queue':'queue-v1'},body:value===undefined?undefined:JSON.stringify(value)});
    const result=await response.json();if(!response.ok)throw new Error(result.message || '机时登录暂不可用');return result;
  }
  async function synchronizeQueue() {
    if(!state || !state.profile)return;
    const current=await queueApi('state');
    if(current.key_authenticated && current.key_fingerprint===state.profile.fingerprint)return;
    const challenge=await queueApi('key-challenge');
    const ticket=await rpc('queue-ticket',challenge);
    await queueApi('key-login',{ticket:ticket.ticket,browser_nonce:challenge.browser_nonce});
    window.dispatchEvent(new Event('focus'));
  }
  async function loadStatus() {const result=await rpc('status');if(result.protocol!==3)throw new Error('请更新为统一登录版客户端后重新打开。');keyInfo=result;state=result.state || null;if(!accessContact)setContact(result.contact);if(result.application_url){try{const u=new URL(result.application_url);if(u.origin==='http://127.0.0.1:'+bridge.port&&u.pathname==='/a5-join')$('apply-link').querySelector('a').href=u.href;}catch(_){}}}
  async function prefillIdentity() {
    try {
      try {await loadStatus();} catch(e) {if(!e.message.includes('登录已过期'))throw e;await loadStatus();}
      if(!state || !state.profile) {const result=await rpc('login');state=result.state;}
      if(!state || !state.profile || !/^[a-z][0-9]{8}$/.test(state.profile.employee || ''))throw new Error('此公钥尚未绑定工号和姓名。'+contactHint());
    } catch(e) {state=null;render();show();throw e;}
    render();
  }
  async function refresh() {try{await loadStatus();await synchronizeQueue();}catch(e){state=null;render();throw e;}if(state?.profile?.role==='key_admin')await loadRequests();render();}
  async function unifiedLogin() {
    await prefillIdentity();await synchronizeQueue();overlay.hidden=true;
  }
  async function unifiedLogout() {
    await queueApi('logout',{});
    await rpc('logout');
    closing=true;clearInterval(mountTimer);clearInterval(requestTimer);
    if(nodeUi){nodeUi.dispose();nodeUi=null;}
    state=null;keyInfo=null;bridge=null;
    sessionStorage.removeItem('a5-key-bridge');
    history.replaceState(null,'',location.pathname);
    // Remove all personal data even when a browser refuses script-driven close.
    document.title='已退出资源池';
    document.body.replaceChildren(document.createTextNode('已退出资源池，可以关闭此页面。'));
    window.close();
  }
  function mountInline() {
    const host=document.getElementById('a5-queue-home'), root=host && host.shadowRoot;
    if(!root || root===inlineRoot || !root.getElementById('account-form') || !bridge)return;
    inlineRoot=root;
    const form=root.getElementById('account-form');form.noValidate=true;
    for(const name of ['employee','name']) {const input=root.getElementById(name);input.readOnly=true;input.required=false;input.placeholder='公钥身份验证后自动填写';}
    form.addEventListener('submit',event=>{event.preventDefault();event.stopImmediatePropagation();action(unifiedLogin);},true);
    root.getElementById('logout').addEventListener('click',event=>{event.preventDefault();event.stopImmediatePropagation();action(unifiedLogout);},true);
    inlineManage=document.createElement('button');inlineManage.type='button';inlineManage.className='secondary hidden';inlineManage.textContent='公钥管理';inlineManage.id='key-personnel-manage';inlineManage.hidden=true;
    inlineManage.onclick=()=>{show();action(refresh);};
    root.getElementById('logout').parentElement.append(inlineManage);
    inlineReview=document.createElement('button');inlineReview.type='button';inlineReview.className='secondary hidden';inlineReview.textContent='加入审批';inlineReview.id='key-join-review';inlineReview.hidden=true;
    inlineReview.onclick=()=>{show();$('requests').open=true;action(refresh);};
    inlineManage.after(inlineReview);
    inlineNodes=document.createElement('button');inlineNodes.type='button';inlineNodes.className='secondary hidden';inlineNodes.textContent='服务器管理';inlineNodes.id='key-node-manage';inlineNodes.hidden=true;
    inlineNodes.onclick=()=>{if(nodeUi){overlay.hidden=true;nodeUi.open();}else error('节点管理组件尚未加载，请刷新页面。');};
    inlineReview.after(inlineNodes);
    const hint=document.createElement('small');hint.textContent='工号和姓名由公钥自动识别。';hint.id='key-login-hint';form.after(hint);
    render();
  }
  $('identity').onclick=()=>{show();action(refresh);}; $('manage').onclick=()=>{show();action(refresh);}; $('close').onclick=()=>{if(!busy)overlay.hidden=true;};
  $('login').onclick=()=>action(unifiedLogin).then(pollRequests);
  $('logout').onclick=()=>action(unifiedLogout); $('refresh').onclick=()=>action(refresh);
  $('prev').onclick=()=>{if(!busy && pageIndex>0){pageIndex--;render();}};
  $('next').onclick=()=>{if(!busy){pageIndex++;render();}};
    $('requests').ontoggle=()=>{if($('requests').open)action(loadRequests);};
    $('request-refresh').onclick=()=>action(loadRequests);
    $('request-prev').onclick=()=>action(async()=>{if(requestPage>0)requestPage--;await loadRequests();});
    $('request-next').onclick=()=>action(async()=>{if((requestPage+1)*pageSize<requestTotal)requestPage++;await loadRequests();});
  $('copy').onclick=()=>action(async()=>{if(!accessContact)throw new Error('申请联系人未配置，请联系安装包提供者。');await navigator.clipboard.writeText(accessContact);error('已复制联系人');});
  $('temporary').onchange=()=>{$('expiry').hidden=!$('temporary').checked;$('expiry').required=$('temporary').checked;};
  $('file').onchange=()=>action(async()=>{const file=$('file').files[0];if(!file)return;if(file.size>12000)throw new Error('公钥文件过大');const text=(await file.text()).trim();if(text.includes('PRIVATE KEY'))throw new Error('请选择 .pub 公钥，不要选择私钥');$('public').value=text;});
  $('form').onsubmit=event=>{event.preventDefault();action(async()=>{
    const publicKey=$('public').value.trim();if(publicKey.includes('PRIVATE KEY'))throw new Error('这里只接受 .pub 公钥');
    const nodes=[...new Set(state && state.nodes || [])];if(!nodes.length)throw new Error('集群节点信息尚未加载，请刷新后重试。');
    const expires=$('temporary').checked ? Math.floor(new Date($('expiry').value).getTime()/1000) : null;
    if(expires!==null && (!Number.isFinite(expires)||expires<=Date.now()/1000))throw new Error('请选择未来的到期时间');
    const employee=$('owner-employee').value.trim().toLowerCase(), name=$('owner-name').value.trim();
    if(!/^[a-z][0-9]{8}$/.test(employee))throw new Error('工号格式应为1个字母和8位数字。');
    if(!name || name.length>60)throw new Error('请填写姓名（最多60个字符）。');
    const result=await rpc('add-key',{owner:employee+' '+name,public_key:publicKey,node_ids:nodes,expires_at:expires});
    error('已提交版本 '+result.version+'，约 5 秒后刷新确认。');$('public').value='';$('file').value='';
  });};
  render();
  mountInline();mountTimer=setInterval(mountInline,500);
  requestTimer=setInterval(pollRequests,30000);
  document.addEventListener('visibilitychange',()=>{if(!document.hidden)pollRequests();});
  if (bridge) {action(unifiedLogin).then(pollRequests);}
})();
