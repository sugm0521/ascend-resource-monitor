"""Queue controls mounted in the Grafana homepage, inside an isolated shadow DOM."""
import json

QUEUE_UI_VERSION = 'queue-date-dialog-2026-11-20'

HOME_FRAGMENT = '''<style>
:host{display:block;height:100%;overflow:auto;color:#d8d9da;font:14px system-ui,sans-serif}*{box-sizing:border-box}.row{display:flex;gap:10px;align-items:end;flex-wrap:wrap}section{padding:10px 4px;border-bottom:1px solid #34383f}h3{font-size:15px;margin:0 0 10px}label{display:grid;gap:5px}input,select{background:#111217;color:#eee;border:1px solid #555b66;border-radius:4px;padding:7px;font:inherit;min-width:110px}input[type=password]{max-width:200px}button{font:inherit;border:0;border-radius:4px;padding:8px 12px;background:#316bd6;color:#fff;cursor:pointer}.secondary{background:#343f51}button:disabled{opacity:.45;cursor:not-allowed}.hidden{display:none!important}p{margin:8px 0;line-height:1.5;color:#adb9cb}.good{color:#7ed9a9}.error{color:#ff7886}.warning{color:#ffb457}.scroll{overflow:auto}table{width:100%;border-collapse:collapse}th,td{text-align:left;border-bottom:1px solid #34383f;padding:9px 7px;vertical-align:top;white-space:nowrap}th{color:#adb9cb;font-weight:500}small{color:#a4b1c4}.allowed-users{white-space:normal;max-width:320px;overflow-wrap:anywhere;line-height:1.5;margin:6px 0;color:#c6d2e0}td button{padding:6px 9px;margin:0 5px 4px 0}
.allowed-editor{white-space:normal;width:210px;margin:7px 0}.allowed-chips{display:flex;flex-wrap:wrap;gap:4px;margin-bottom:5px}.allowed-chips .allowed-chip{margin:0;padding:4px 7px;background:#343f51;font-size:12px}.allowed-input{width:100%;min-width:0;padding:6px}.allowed-results{display:grid;gap:3px;margin-top:4px}.allowed-results button{margin:0;text-align:left;background:#343f51;font-size:12px}.allowed-hint{display:block;margin-top:4px;white-space:normal;font-size:12px;color:#a4b1c4}
.usage-history summary{cursor:pointer;font-weight:600}.usage-history .scroll{margin-top:8px}
.resource-edit-nodes{display:flex;gap:8px;flex-wrap:wrap}.resource-edit-nodes label{display:flex;align-items:center}.queue-resource-editor{white-space:normal}
.task-purpose{min-width:9rem;max-width:18rem;white-space:normal;overflow-wrap:anywhere}
.standby-status{white-space:normal;min-width:200px;max-width:220px;line-height:1.45;overflow-wrap:anywhere}
.bottleneck{color:#f2d66d}
.urgent-badge{display:inline-block;padding:3px 8px;margin-right:6px;border-radius:5px;background:#a62b3d;color:#fff;font-size:12px;font-weight:700}.urgent-choice{display:flex;align-items:center;gap:6px;color:#ff9eab;font-weight:600;min-height:37px}.urgent-choice input{min-width:0;width:17px;height:17px;accent-color:#c33148}.backfill-choice{display:flex;align-items:center;gap:6px;min-height:37px;color:#d8e5f5}.backfill-choice input{min-width:0;width:17px;height:17px;accent-color:#316bd6}
.join-actions{display:flex;gap:10px;align-items:center}#avoid-toggle{background:#b9af6b;color:#24220f;border:1px solid #d1c78a;font-weight:600;padding:8px 12px}.avoid-toolbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:12px 0}.avoid-toolbar button{background:#b9af6b;color:#24220f;border:1px solid #d1c78a;font-weight:600}.avoid-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:8px;margin:10px 0}.avoid-grid button{padding:10px 8px;margin:0;background:#313b4a;font-size:14px;white-space:nowrap}.avoid-grid button.selected{background:#b9af6b;color:#24220f;font-weight:600;box-shadow:inset 0 0 0 1px #d1c78a}.avoid-panel{white-space:normal;width:100%;max-width:1100px}.avoid-row td{white-space:normal;background:#1b222c;padding:12px 14px}.avoid-panel small{font-size:13px;line-height:1.5}.meal-start{color:#ffbb65;font-weight:600}
.queue-group td{padding:12px 8px;background:#202832;color:#d4e0ed;font-weight:600}.queue-group.night td{background:#242b42;color:#d8ddff}.queue-group small{margin-left:12px;font-weight:400}.night-task{background:rgba(95,105,176,.08)}.night-badge{display:inline-block;margin-right:7px;padding:2px 6px;border-radius:4px;background:#434e80;color:#e7eaff;font-size:12px;line-height:1.3}.queue-empty td{color:#a4b1c4}
.card-grid{display:grid;gap:8px}.card-node{display:grid;grid-template-columns:85px minmax(0,1fr);gap:10px;align-items:center}.card-list{display:grid;grid-template-columns:repeat(8,minmax(0,1fr));gap:8px}.card-tile{border:1px solid #466174;border-radius:8px;padding:9px 6px;background:#1b3038;min-width:0;text-align:center;white-space:normal;overflow-wrap:anywhere}.card-tile.occupied{background:#433332;border-color:#86594e}.card-tile.buffer{background:#423b28;border-color:#8d7949}.card-tile strong,.card-tile span{display:block}.card-tile span{font-size:12px;margin-top:4px;color:#c1cbd5}@media(max-width:700px){.card-node{grid-template-columns:1fr}.card-list{grid-template-columns:repeat(4,minmax(0,1fr))}}
.card-tile.reserved-user{background:#193b32;border-color:#3f866a}.card-tile.reserved-empty{background:#1d324b;border-color:#4d729a}.card-tile.reserved-other,.card-tile.reserved-mixed{background:#492e32;border-color:#aa5960}.card-tile.unreserved-used{background:#483923;border-color:#ac8748}.card-tile.unreserved-empty{background:#26332d;border-color:#617866}.card-tile.uncertain{background:#30323a;border-color:#757b89}.card-tile .card-reservation{color:#e0e6ef}.card-tile .card-observation{color:#f0f2f6}.card-tile .card-forecast{color:#b6c7df}
.resource-modes{display:flex;gap:8px;margin:0 0 12px}.resource-modes button{background:#293240;border:1px solid #505b6b}.resource-modes button.active{background:#245cc1;border-color:#79aaff}.machine-picker-area{flex:0 0 100%;padding:10px 0}.machine-picker-head{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px}.machine-picker-head button{padding:6px 12px}.machine-picker{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;max-width:1040px}.machine-tile{display:grid;gap:8px;min-height:88px;padding:14px;background:#222a36;border:2px solid #485467;color:#c6d0df;text-align:left;transition:background .12s,border-color .12s}.machine-tile strong{font-size:18px}.machine-tile span{font-size:14px}.machine-tile.selected{background:#153e34;border-color:#61daa5;color:#d9ffed;box-shadow:0 0 12px #55cb9233}.machine-tile:focus-visible{outline:3px solid #98bdff;outline-offset:2px}@media(max-width:700px){.machine-picker{grid-template-columns:repeat(2,minmax(0,1fr))}}
#open-booking{padding:10px 16px;background:#b42b3f;font-size:15px;font-weight:600}
#open-booking:hover{background:#9e2336}
#open-booking:focus-visible{outline:2px solid #ffadb9;outline-offset:2px}
.booking-heading{display:flex;justify-content:space-between;align-items:center;gap:12px}
.booking-heading h3{margin:0}
.booking-dialog{width:min(760px,calc(100% - 24px));max-height:calc(100dvh - 24px);padding:16px;border:1px solid #485467;border-radius:10px;background:#181d26;color:#d8d9da;overflow:auto}
.booking-dialog::backdrop{background:#0b1020aa}
.booking-heading{margin-bottom:16px}
.booking-heading h3{font-size:17px}
#booking-status:empty,#message:empty{display:none}
.booking-schedule{align-items:start;column-gap:18px;margin-bottom:6px}
.booking-schedule>label{padding-top:1px}
.booking-resources{margin-bottom:10px}
.booking-dates{border:0;padding:0;margin:0;min-inline-size:0}
.booking-dates legend{padding:0;margin:0 0 5px}
.booking-date-options{display:flex;gap:6px;flex-wrap:wrap}
.booking-date{display:block;position:relative;cursor:pointer}
.booking-date input{position:absolute;inset:0;width:100%;height:100%;min-width:0;margin:0;opacity:0;cursor:pointer}
.booking-date-copy{display:block;background:#252e3e;border:1px solid #485467;border-radius:4px;padding:7px 10px}
.booking-date input:checked+.booking-date-copy{background:#245cc1;border-color:#9bbfff;color:white}
.booking-date input:focus-visible+.booking-date-copy{outline:2px solid #b5d0ff;outline-offset:2px}
.booking-date-copy small{color:inherit;font-size:inherit}
@media(max-width:520px){
 .booking-dates{width:100%}.booking-date-options{display:grid;grid-template-columns:repeat(3,minmax(0,1fr))}
 .booking-date-copy{text-align:center;padding:6px 2px}.booking-date-copy small{display:block;font-size:12px}
}
.queue-date-options{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0}
.queue-date-options button{display:inline-flex;align-items:center;gap:8px;background:#252e3e;border:1px solid #485467;padding:7px 10px}
.queue-date-options button[aria-pressed=true]{background:#245cc1;border-color:#9bbfff;color:white}
.queue-date-options button:focus-visible{outline:2px solid #b5d0ff;outline-offset:2px}
.queue-date-count{background:#10172555;padding:1px 6px;border-radius:10px;font-size:12px;font-variant-numeric:tabular-nums}
.queue-date-help{margin:0 0 8px;font-size:13px}
.queue-rules-disclosure summary{cursor:pointer;color:#adc2de;margin:8px 0}
.dated-queue table{table-layout:fixed;min-width:1020px}
.dated-queue th,.dated-queue td{white-space:normal;overflow-wrap:anywhere}
.dated-queue .task-purpose,.dated-queue .standby-status{min-width:0}
.dated-queue .allowed-editor{width:100%}
.dated-queue th:nth-child(1),.dated-queue th:nth-child(2){width:11%}
.dated-queue th:nth-child(5){width:15%}
.dated-queue th:nth-child(6),.dated-queue th:nth-child(9){width:8%}
.dated-queue th:nth-child(8){width:7%}
.dated-queue button{max-width:100%}
</style>
<section><h3>个人账号与桌面通知</h3><p id="account-status"></p>
<form id="account-form" class="row"><label>工号<input id="employee" autocomplete="username" pattern="[A-Za-z][0-9]{8}" required></label><label>姓名<input id="name" autocomplete="name" maxlength="60" required></label><button type="submit">登录</button></form>
<p id="login-error" class="error" role="alert" hidden></p>
<div class="row"><button id="logout" class="secondary hidden" type="button">退出个人账号</button><button id="enable-notifications" type="button" disabled>开启并验证桌面通知</button></div><p id="notification-status" role="status">登录后开启并验证桌面通知，才能加入队列。</p></section>
<section><h3>卡预约占用情况</h3><p id="card-capacity-hint">预约与 NPU 进程状态分开显示。</p><p>使用情况来自 NPU 进程采样；“未检出进程”不代表容器或机器已释放。预约人包含登记的共同使用人，采集或归属不明时显示待核实。</p><div id="card-grid" class="card-grid"></div></section>
<section id="booking-entry"><button type="button" id="open-booking" aria-haspopup="dialog" aria-controls="booking-dialog">申请排队</button></section>
<dialog id="booking-dialog" class="booking-dialog" aria-labelledby="booking-title">
<div class="booking-heading"><h3 id="booking-title">申请排队</h3><button type="button" id="close-booking" class="secondary">关闭</button></div>
<form id="join-form">
<div class="row booking-schedule">
  <label>预约类型<select id="kind" autofocus><option value="normal">普通任务</option><option value="night">夜间长任务</option></select></label>
  <fieldset id="booking-dates" class="booking-dates hidden" disabled>
    <legend>排队日期（北京时间）</legend>
    <div id="booking-date-options" class="booking-date-options"></div>
  </fieldset>
  <label id="start-date-label" class="hidden">预约开始日期<select id="start-date"><option value="">选择日期</option></select></label>
  <label id="start-hour-label" class="hidden">开始时间（小时）<select id="start-hour"><option value="">选择小时</option></select></label>
  <label id="start-minute-label" class="hidden">开始时间（分钟）<select id="start-minute"></select></label>
</div>
<p id="reservation-window"></p>
<div class="resource-modes" role="group" aria-label="机器选择方式">
  <button type="button" id="mode-auto" class="active" aria-pressed="true">自动分配</button>
  <button type="button" id="mode-selected" aria-pressed="false">指定机器</button>
</div>
<div class="row booking-resources">
  <label id="machine-label">机器数量<select id="machine" required></select></label>
  <div id="machine-picker-area" class="machine-picker-area hidden">
    <div class="machine-picker-head"><strong id="machine-selection-count">已选 0 台机器</strong><button id="machines-all" type="button" class="secondary">全选</button><button id="machines-clear" type="button" class="secondary">清空</button><span>点亮哪些机器，就预约哪些；再次点击取消。</span></div>
    <div id="machine-picker" class="machine-picker" role="group" aria-label="选择要预约的机器"></div>
  </div>
  <label>卡数（合计）<select id="cards" required></select></label>
  <label id="duration-hour-label">预计时长（小时）<select id="hours" required></select></label>
  <label id="duration-minute-label">分钟<select id="minutes" aria-label="预计时长（分钟）"></select></label>
  <label>占用事项（必填）<input id="purpose" type="text" required maxlength="120" placeholder="队列中可见"></label>
</div>
<div class="row">
  <label id="urgent-option" class="urgent-choice hidden"><input id="urgent" type="checkbox">紧急任务</label>
  <label id="backfill-option" class="backfill-choice hidden"><input id="backfill-enabled" type="checkbox">愿意缩短本任务，提前使用空档</label>
  <label id="backfill-min-label" class="hidden">本任务最短使用时长<select id="backfill-min"></select></label>
  <div class="join-actions"><span id="avoid-area" class="hidden"><button id="avoid-toggle" type="button" aria-expanded="false" aria-controls="avoid-form">避开时段</button></span><button id="join" type="submit" disabled>加入队列</button></div>
  <span id="message" role="status"></span>
</div>
</form>
<div id="avoid-panel-area" class="hidden"><div id="avoid-form" class="avoid-panel hidden"></div></div>
<p id="booking-notification-help" class="warning">登录并验证桌面通知后可提交申请。</p>
<p id="resource-hint"></p>
<details id="rules-disclosure" class="queue-rules-disclosure" open><summary>预约规则</summary><p id="queue-rules">普通任务最长 2 小时，分配后最多 10 分钟内点击“开始使用”，最迟须在凌晨 2 点前开始。夜间任务按排程自动开始登记，由本人设置的 agent 启动；夜间交接不检查进程，其他情况可在卡连续空闲后自动结束。每日 9 点清空普通任务登记并取消未开始的夜间预约；已开始的夜间任务保留原时间，用完后自行结束登记。实际任务不会被停止。</p></details>
</dialog>
<div id="queue-alerts" class="hidden" role="status"></div>
<section id="queue-list">
<h3>排队任务</h3>
<p id="booking-status" role="status"></p>
<div id="queue-date-options" class="queue-date-options hidden" role="group" aria-label="按日期查看队列"></div>
<p id="queue-date-help" class="queue-date-help hidden"></p>
<div class="scroll"><table><thead><tr><th>状态</th><th>工号 / 姓名</th><th>占用事项</th><th>资源需求</th><th>机器与卡号</th><th>申请时间</th><th>开始时间</th><th>占用时长</th><th>结束时间</th><th>操作</th></tr></thead><tbody id="tasks"></tbody></table></div></section>
<section class="usage-history"><details id="usage-history"><summary>最近 3 天使用记录</summary>
<button type="button" id="refresh-usage" class="secondary">刷新记录</button>
<span id="usage-status" role="status"></span>
<div class="scroll"><table><thead><tr><th>人员</th><th>机器与卡号</th><th>占用事项</th><th>开始时间</th><th>结束时间</th><th>使用时长</th></tr></thead><tbody id="usage-rows"></tbody></table></div>
</details></section>'''

HOME_JS = r'''"use strict";
(()=>{
 if(window.__a5QueueHomeLoaded)return;window.__a5QueueHomeLoaded=true;
 const fragment=__FRAGMENT__;
 let currentHost=null,dispose=null;
 function mount(host){
  const root=host.attachShadow({mode:'open'});root.innerHTML=fragment;
  const $=id=>root.getElementById(id);
  const columns=root.querySelector('thead tr').cells.length;
  let machineNodes='',state=null,polling=false,stopped=false,submitting=false,verifiedUser=null,verificationStage='',version=0,lastRefreshAt=0,composingAllowed=false,autoCheckUser=null;
  let resourceMode='auto',resourceSelection='';const selectedMachines=new Set(),resourceEditors=new Map();
  const emergencyPending=new Map(),emergencyBusy=new Set();
  async function preemptReservation(row){
   if(emergencyBusy.has(row.id))return;emergencyBusy.add(row.id);
   try{
    let request=emergencyPending.get(row.id);
    if(!request){
     const preview=await api('unified-emergency-preview',{job:row.id});
     const resources=Object.entries(preview.allocations).map(([node,cards])=>node+'：'+cards.join('、')).join('\n');
     const victims=preview.affected.map(item=>item.employee+' / '+item.name+'（'+(item.state==='active'?'使用中':'已分配待开始')+'）').join('\n')||'无，使用空闲资源';
     if(!window.confirm('将 '+row.employee+' / '+row.name+' 的预约设为紧急并立即分配：\n'+resources+'\n\n受影响预约：\n'+victims+'\n\n被抢占预约整单回到队首，保留原需求和申请时长，并通知申请人及共同使用人自行释放资源。不会停止进程或容器。仍须在领取时限内登记开始，跨午夜截短。确认执行？'))return;
     const operation=Array.from(crypto.getRandomValues(new Uint8Array(16)),n=>n.toString(16).padStart(2,'0')).join('');
     request={job:row.id,operation,revision:preview.revision,confirmed:true};emergencyPending.set(row.id,request);
    }
    const result=await api('unified-emergency',request);emergencyPending.delete(row.id);report(result.message);await refresh();
   }catch(error){if(error.status&&error.status<500)emergencyPending.delete(row.id);report(error.message+(emergencyPending.has(row.id)?'；结果待确认，再次点击将核对同一次操作。':''),true);}
   finally{emergencyBusy.delete(row.id);render();}
  }
  let failure='';const delivered=new Map(),openNotices=new Set(),alertSeen=new Set(),overdueNotices=new Map(),bottleneckStates=new Map(),allowedEditors=new Map(),avoidEditors=new Map(),backfillEditors=new Map(),extendChoices=new Map(),extending=new Set();
  const mealAvoidSlots=[24,25,26,27,35,36,37,38],initialAvoid=new Set();
  function clearAllowedEditors(){for(const editor of allowedEditors.values())clearTimeout(editor.timer);allowedEditors.clear();}
  function expandPanel(){
   const item=host.closest('.react-grid-item'),grid=item&&item.parentElement,panel=host.closest('section[data-testid]');
   if(!item||!grid||!panel||!item.contains(panel))return {update:()=>{},dispose:()=>{}};
   const originals=new Map();let baseItem=parseFloat(item.style.height)||0,baseGrid=parseFloat(grid.style.height)||0,lastItem=0,lastGrid=0,frame=0;
   function set(el,prop,value){let saved=originals.get(el);if(!saved){saved=new Map();originals.set(el,saved);}if(!saved.has(prop))saved.set(prop,[el.style.getPropertyValue(prop),el.style.getPropertyPriority(prop)]);if(el.style.getPropertyValue(prop)!==value||el.style.getPropertyPriority(prop)!=='important')el.style.setProperty(prop,value,'important');}
   set(host,'height','auto');for(let el=host;el&&el!==panel;el=el.parentElement)set(el,'overflow','visible');
   function layout(){
    frame=0;if(stopped||!item.isConnected)return;
    const height=parseFloat(item.style.height)||0,gridHeight=parseFloat(grid.style.height)||0;
    if(height&&height!==lastItem)baseItem=height;if(gridHeight&&gridHeight!==lastGrid)baseGrid=gridHeight;
    const content=host.getBoundingClientRect(),container=panel.getBoundingClientRect(),needed=Math.ceil(content.height+content.top-container.top+12);
    const expanded=Math.max(baseItem,needed),extra=Math.max(0,expanded-baseItem);lastItem=expanded;lastGrid=baseGrid+extra;
    set(item,'height',expanded+'px');set(panel,'height',expanded+'px');set(grid,'height',lastGrid+'px');
    const y=el=>{const match=(el.style.transform||'').match(/translate\(\s*[-\d.]+px\s*,\s*([-\d.]+)px\s*\)/);return match?Number(match[1]):null;};
    const top=y(item);if(top!==null)for(const sibling of grid.children){if(sibling===item||!sibling.classList.contains('react-grid-item'))continue;const position=y(sibling);if(position!==null&&position>=top+baseItem-1)set(sibling,'translate','0px '+extra+'px');}
   }
   function schedule(){if(!frame)frame=requestAnimationFrame(layout);}
   const observer=typeof ResizeObserver==='function'?new ResizeObserver(schedule):null;if(observer)observer.observe(host);window.addEventListener('resize',schedule);schedule();
   return {update:layout,dispose:()=>{if(observer)observer.disconnect();window.removeEventListener('resize',schedule);if(frame)cancelAnimationFrame(frame);for(const [el,values] of originals)for(const [prop,[value,priority]] of values){if(value)el.style.setProperty(prop,value,priority);else el.style.removeProperty(prop);}}};
  }
  const expansion=expandPanel();
  const registered=()=>!!(state&&state.user&&state.user.registered);
  const supported=()=>window.isSecureContext&&('Notification' in window);
  function createNotification(title,options){
   const context=state&&state.notification_context,raw=context&&context.pool_title||document.title.split(' - ')[0]||'资源池';
   const label=String(raw).replace(/[\r\n]/g,' ').slice(0,120);
   const employee=state&&state.user&&state.user.employee||'',name=state&&state.user&&state.user.name||'';
   const body=employee?employee+' '+name+'；'+options.body:options.body;
   return new Notification('【'+label+'】'+String(title).replace(/^(?:A5|K3\.1)\s*/,''),{...options,body});
  }

  const permission=()=>supported()?Notification.permission:'unsupported';
  const ready=()=>registered()&&verifiedUser===state.user.id&&permission()==='granted';
  function verificationSaved(user){try{return localStorage.getItem('a5-notification-verified-v1:'+user)==='1';}catch(e){return false;}}
  function saveVerification(user,valid){if(!user)return;try{const key='a5-notification-verified-v1:'+user;if(valid)localStorage.setItem(key,'1');else localStorage.removeItem(key);}catch(e){}}
  function element(tag,text){const el=document.createElement(tag);el.textContent=text;return el;}
  const bookingDialog=$('booking-dialog');
  function report(text,error=false){
   const status=$(bookingDialog.open?'message':'booking-status');
   status.textContent=text;status.className=error?'error':'good';
  }
  function gate(){
   if(permission()!=='granted'){if(registered())saveVerification(state.user.id,false);verifiedUser=null;autoCheckUser=null;}
   else if(registered()&&!verificationStage&&!failure&&verificationSaved(state.user.id))verifiedUser=state.user.id;
   $('join').disabled=!ready()||submitting||(resourceMode==='selected'&&!selectedMachines.size);
   $('booking-notification-help').hidden=ready();
   $('enable-notifications').disabled=!registered()||!!verificationStage||!supported();
   $('enable-notifications').textContent=verificationStage?'正在验证通知…':ready()?'重新验证桌面通知':'开启并验证桌面通知';
   const note=$('notification-status');note.className=ready()?'good':'error';
   note.textContent=!registered()?'登录后开启并验证桌面通知，才能加入队列。':!supported()?'当前浏览器或访问地址不支持桌面通知，请使用本机隧道或受信任的 HTTPS。':verificationStage==='permission'?'请在浏览器地址栏的通知权限提示中选择允许。':verificationStage==='delivery'?'正在发送测试桌面通知，请稍候。':ready()?'桌面通知已验证，可以预约。请保持主页打开并登录。':failure|| (permission()==='denied'?'通知已被阻止，请在浏览器站点设置中允许通知，再重新验证。':'请先点击“开启并验证桌面通知”；验证通过后才可加入队列。');
  }
  async function api(name,data){
   const response=await fetch('/a5-queue/api/'+name,{method:data===undefined?'GET':'POST',credentials:'same-origin',cache:'no-store',headers:data===undefined?{'X-A5-Queue-UI-Version':__QUEUE_UI_VERSION__}:{'Content-Type':'application/json','X-A5-Queue':'queue-v1'},body:data===undefined?undefined:JSON.stringify(data)});
   const body=await response.json();if(!response.ok){const error=new Error(body.message||'操作失败');error.status=response.status;throw error;}return body;
  }
  function invalidate(text){if(registered())saveVerification(state.user.id,false);verifiedUser=null;failure=text;gate();}
  function desktopNotificationError(){
   if(window.__resourcePoolNotificationsV1===true)invalidate('系统通知未能显示，请重新验证桌面通知。');
  }
  window.addEventListener('resource-pool-notification-error',desktopNotificationError);
  function closeNotices(){for(const n of openNotices)n.close();openNotices.clear();}
  async function requestNotificationPermission(){
   let timeout;
   try{
    await Promise.race([
     Notification.requestPermission(),
     new Promise((_,reject)=>{
      timeout=setTimeout(()=>reject(new Error('等待通知权限超时。请在地址栏的站点设置中允许通知，再重试。')),20000);
     }),
    ]);
   }finally{clearTimeout(timeout);}
  }
  function sendTestNotification(){
   return new Promise((resolve,reject)=>{
    const notice=createNotification('排队通知测试',{
     body:'收到测试通知后，可返回主页加入队列。',tag:'a5-queue-notification-check',
    });
    openNotices.add(notice);
    const finish=(error)=>{
     clearTimeout(timeout);
     notice.onshow=null;
     notice.onerror=null;
     if(!error){resolve();return;}
     reject(new Error(error));
     openNotices.delete(notice);
     notice.close();
    };
    const timeout=setTimeout(()=>finish('浏览器未确认通知已显示。请检查 Windows 通知和勿扰设置后重试。'),10000);
    notice.onshow=()=>finish();
    notice.onerror=()=>finish('浏览器发送测试通知失败，请检查浏览器和系统通知设置后重试。');
    notice.onclose=()=>openNotices.delete(notice);
    notice.onclick=()=>{finish();window.focus();notice.close();};
   });
  }
  $('enable-notifications').onclick=async()=>{
   if(!registered()||verificationStage||!supported())return;
   const user=state.user.id,check=++version;
   verificationStage=permission()==='default'?'permission':'delivery';
   verifiedUser=null;saveVerification(user,false);failure='';gate();
   try{
    if(verificationStage==='permission')await requestNotificationPermission();
    if(check!==version)return;
    if(permission()!=='granted')throw new Error('通知未开启，请在浏览器站点设置中允许通知。');
    verificationStage='delivery';gate();
    await sendTestNotification();
    if(check===version&&registered()&&state.user.id===user){verifiedUser=user;saveVerification(user,true);}
   }catch(e){if(check===version)failure=e.message;}
   finally{if(check===version){verificationStage='';gate();if(state)notify();}}
  };
  function date(value){return value?new Date(value*1000).toLocaleString('zh-CN',{timeZone:(state&&state.reservation_window&&state.reservation_window.timezone)||'Asia/Shanghai'}):'—';}
  function dateMinute(value){return value?new Intl.DateTimeFormat('zh-CN',{timeZone:(state&&state.reservation_window&&state.reservation_window.timezone)||'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).format(new Date(value*1000)):'—';}
  function avoidSummary(){const count=[...initialAvoid].filter(i=>i>=18&&i<48).length;$('avoid-toggle').textContent='避开时段 · '+count+' 段';}
  function renderAvoidGrid(container,selected){
   container.replaceChildren();const toolbar=element('div','');toolbar.className='avoid-toolbar';
   for(const [label,mode] of [['全选','all'],['全不选','none'],['仅避开饭点','meals']]){const button=element('button',label);button.type='button';if(mode==='meals')button.title='只避开午休 12:00–14:00 和晚饭 17:30–19:30，清除其他避开选择';button.onclick=()=>{selected.clear();if(mode==='meals'){for(const slot of mealAvoidSlots)selected.add(slot);}else if(mode==='all'){for(let i=18;i<48;i++)selected.add(i);}renderAvoidGrid(container,selected);expansion.update();};toolbar.append(button);}container.append(toolbar);
   container.append(element('small','北京时间 09:00–24:00，每天重复；黄色时段不开始分配，蓝灰色时段可以开始。'));
   const grid=element('div','');grid.className='avoid-grid';
   for(let i=18;i<48;i++){const time=n=>String(Math.floor(n/2)).padStart(2,'0')+':'+(n%2?'30':'00'),label=time(i)+'–'+time(i+1),b=element('button',label);b.type='button';b.className=selected.has(i)?'selected':'';b.setAttribute('aria-pressed',String(selected.has(i)));b.onclick=()=>{if(selected.has(i))selected.delete(i);else selected.add(i);b.classList.toggle('selected',selected.has(i));b.setAttribute('aria-pressed',String(selected.has(i)));avoidSummary();};grid.append(b);}container.append(grid);avoidSummary();
  }
  renderAvoidGrid($('avoid-form'),initialAvoid);
  $('avoid-toggle').onclick=()=>{$('avoid-form').classList.toggle('hidden');$('avoid-toggle').setAttribute('aria-expanded',String(!$('avoid-form').classList.contains('hidden')));expansion.update();};
  function mealStart(value){if(!value)return false;const zone=(state&&state.reservation_window&&state.reservation_window.timezone)||'Asia/Shanghai';const parts=new Intl.DateTimeFormat('en-GB',{timeZone:zone,hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).formatToParts(new Date(value*1000));const h=Number(parts.find(p=>p.type==='hour').value),m=Number(parts.find(p=>p.type==='minute').value),minute=h*60+m;return (minute>=720&&minute<840)||(minute>=1050&&minute<1170);}
  function autoMachineValue(count){return count===1?'auto':count===2?'dual':'multi:'+count;}
  function autoMachineCount(value){return value==='dual'?2:value.startsWith('multi:')?Number(value.slice(6)):1;}
  function autoMachineOptions(limit){return [1,2,4,8].filter(count=>count<=limit);}
  function cardSizes(capacity,nodeCount){
   if(nodeCount===0)return [];
   return nodeCount>1?[1,2,4,8,16].filter(n=>n<=capacity).map(n=>n*nodeCount):Array.from({length:capacity},(_,i)=>i+1);
  }
  function appendOption(select,value,text){const option=element('option',text);option.value=String(value);select.append(option);}
  function resourceFields(){
   if(!state)return;
   const nodes=(state&&state.nodes)||[],signature=JSON.stringify(nodes),machine=$('machine'),cards=$('cards'),manual=resourceMode==='selected';
   if(signature!==machineNodes){const selected=machine.value;machine.replaceChildren();for(const count of autoMachineOptions(nodes.length))appendOption(machine,autoMachineValue(count),'任意 '+count+' 台机器');if([...machine.options].some(o=>o.value===selected))machine.value=selected;for(const node of selectedMachines)if(!nodes.includes(node))selectedMachines.delete(node);machineNodes=signature;
    const grid=$('machine-picker');grid.replaceChildren();for(const node of nodes){const tile=element('button','');tile.type='button';tile.className='machine-tile';tile.dataset.node=node;tile.setAttribute('aria-label','预约机器 '+node);tile.append(element('strong',node),element('span','未选择'));tile.onclick=()=>{if(selectedMachines.has(node))selectedMachines.delete(node);else selectedMachines.add(node);resourceFields();gate();expansion.update();};grid.append(tile);}
   }
   $('machine-label').classList.toggle('hidden',manual);machine.disabled=manual;$('machine-picker-area').classList.toggle('hidden',!manual);
   for(const mode of ['auto','selected']){const button=$('mode-'+mode);button.classList.toggle('active',resourceMode===mode);button.setAttribute('aria-pressed',String(resourceMode===mode));}
   for(const tile of $('machine-picker').children){const selected=selectedMachines.has(tile.dataset.node);tile.classList.toggle('selected',selected);tile.setAttribute('aria-pressed',String(selected));tile.children[1].textContent=selected?'已选择 ✓':'未选择';}
   $('machine-selection-count').textContent='已选 '+selectedMachines.size+' / '+nodes.length+' 台机器';
   const capacity=state.cards_per_node||8,nodeCount=manual?selectedMachines.size:autoMachineCount(machine.value);
   const selectionKey=JSON.stringify([capacity,manual?nodes.filter(node=>selectedMachines.has(node)):machine.value]);
   const sizes=cardSizes(capacity,nodeCount),selected=selectionKey===resourceSelection?Number(cards.value):capacity*nodeCount;
   resourceSelection=selectionKey;
   if([...cards.options].map(option=>Number(option.value)).join()!==sizes.join()){
    cards.replaceChildren();
    for(const size of sizes)appendOption(cards,size,size+' 卡');
   }
   if(sizes.length)cards.value=String(sizes.includes(selected)?selected:capacity*nodeCount);
   cards.disabled=manual&&!nodeCount;
   $('resource-hint').textContent=manual?(nodeCount?'指定 '+[...selectedMachines].join('、')+'，合计 '+cards.value+' 卡，每台 '+Number(cards.value)/nodeCount+' 卡；只在选中的机器上排队分配。':'请点亮需要预约的机器。'):'自动选择 '+nodeCount+' 台机器，合计 '+cards.value+' 卡，每台 '+Number(cards.value)/nodeCount+' 卡；具体机器和卡号按队列分配。';
  }
  function resourceRequest(){
   if(resourceMode==='selected')return {machine:'selected',selected_nodes:state.nodes.filter(node=>selectedMachines.has(node)),cards:Number($('cards').value)};
   return {machine:$('machine').value,cards:Number($('cards').value)};
  }
  function canEditResources(row){
   return state.user&&(row.mine||state.user.admin)&&['queued','ready'].includes(row.state)
      &&!row.night_takeover&&(!row.not_before||row.not_before>state.server_time)
      &&!(row.state==='ready'&&row.emergency_at);
  }
  function resourceEditor(row,editor){
   const form=element('form','');form.className='row queue-resource-editor';form.dataset.resourceFor=row.id;
   const machine=element('select',''),cards=element('select','');
   const machineLabel=element('label','机器选择'),cardLabel=element('label','卡数（合计）');
   machineLabel.append(machine);cardLabel.append(cards);
   const nodes=state.nodes,capacity=state.cards_per_node||8;
   for(const count of autoMachineOptions(nodes.length))appendOption(machine,autoMachineValue(count),'任意 '+count+' 台机器');
   appendOption(machine,'selected','指定机器');machine.value=editor.machine;
   const nodeBox=element('div','');nodeBox.className='resource-edit-nodes';nodeBox.setAttribute('role','group');nodeBox.setAttribute('aria-label','指定机器');
   const inputs=nodes.map(node=>{
    const label=element('label',node),input=element('input','');
    input.type='checkbox';input.checked=editor.nodes.has(node);
    input.onchange=()=>{if(input.checked)editor.nodes.add(node);else editor.nodes.delete(node);updateFields(true);};
    label.prepend(input);nodeBox.append(label);return input;
   });
   const hours=element('select',''),minutes=element('select',''),purpose=element('input','');
   const hoursLabel=element('label','占用时长（小时）'),minutesLabel=element('label','分钟'),purposeLabel=element('label','占用事项');
   hours.required=minutes.required=true;
   minutes.setAttribute('aria-label','占用时长（分钟）');
   const limit=row.not_before?(state.midnight_separation?540:780):Math.floor((state.normal_max_seconds||7200)/60);
   const maxMinutes=Math.max(limit,editor.originalMinutes),maxHours=Math.floor(maxMinutes/60);
   setOptions(hours,Array.from({length:maxHours+1},(_,h)=>[String(h),h+' 小时']),
              String(Math.floor(Number(editor.minutes)/60)),null);
   function updateMinutes(){
    const elapsed=Number(hours.value)*60;
    const options=Array.from({length:60},(_,minute)=>minute)
       .filter(minute=>elapsed+minute>0&&elapsed+minute<=maxMinutes);
    setOptions(minutes,options.map(minute=>[String(minute),minute+' 分钟']),
               String(Number(editor.minutes)%60),null);
    editor.minutes=String(elapsed+Number(minutes.value));
   }
   updateMinutes();
   purpose.type='text';purpose.maxLength=120;purpose.required=Boolean(editor.originalPurpose);purpose.value=editor.purpose;
   hoursLabel.append(hours);minutesLabel.append(minutes);purposeLabel.append(purpose);
   const save=element('button','保存预约');save.type='submit';
   const status=element('span',editor.error);status.className='error';status.setAttribute('role','status');
   function clearError(){editor.error='';status.textContent='';}
   function updateFields(reset=false){
    const manual=editor.machine==='selected';
    const count=manual?nodes.filter(node=>editor.nodes.has(node)).length:autoMachineCount(editor.machine);
    const values=cardSizes(capacity,count);
    if(reset||!values.includes(editor.cards))editor.cards=count*capacity;
    if(reset){editor.resourcesChanged=true;clearError();}
    nodeBox.classList.toggle('hidden',!manual);
    cards.replaceChildren();
    for(const size of values)appendOption(cards,size,size+' 卡');
    cards.value=String(editor.cards);
    machine.disabled=hours.disabled=minutes.disabled=purpose.disabled=editor.saving;
    for(const input of inputs)input.disabled=editor.saving;
    cards.disabled=!count||editor.saving;save.disabled=cards.disabled;
   }
   machine.onchange=()=>{editor.machine=machine.value;updateFields(true);};
   cards.onchange=()=>{editor.cards=Number(cards.value);editor.resourcesChanged=true;clearError();};
   hours.onchange=()=>{updateMinutes();clearError();};
   minutes.onchange=()=>{editor.minutes=String(Number(hours.value)*60+Number(minutes.value));clearError();};
   purpose.oninput=()=>{editor.purpose=purpose.value;clearError();};
   form.onsubmit=async event=>{
    event.preventDefault();
    purpose.value=purpose.value.trim();editor.purpose=purpose.value;
    if(save.disabled||editor.saving||!form.reportValidity())return;
    const data={job:row.id,offer_id:row.state==='ready'?row.offer_id:'',confirmed:true};
    if(editor.resourcesChanged){
     Object.assign(data,{cards_per_node:capacity,machine:editor.machine,cards:editor.cards});
     if(editor.machine==='selected')data.selected_nodes=nodes.filter(node=>editor.nodes.has(node));
    }
    const newMinutes=Number(hours.value)*60+Number(minutes.value);
    if(newMinutes!==editor.originalMinutes)data.requested_seconds=newMinutes*60;
    if(purpose.value!==editor.originalPurpose)data.purpose=purpose.value;
    if(!editor.resourcesChanged&&!('requested_seconds' in data)&&!('purpose' in data)){
     resourceEditors.delete(row.id);render();return;
    }
    editor.saving=true;updateFields();
    try{
     const result=await api('unified-resources',data);
     if(stopped||resourceEditors.get(row.id)!==editor)return;
     resourceEditors.delete(row.id);report(result.message);await refresh();
     if(!stopped)render();
    }catch(error){
     editor.error=error.message;status.textContent=editor.error;
    }finally{editor.saving=false;updateFields();}
   };
   form.append(machineLabel,nodeBox,cardLabel,hoursLabel,minutesLabel,purposeLabel,save,status);updateFields();return form;
  }
  function duration(seconds){const minutes=Math.round(seconds/60),hours=Math.floor(minutes/60),rest=minutes%60;return (hours?hours+' 小时':'')+(hours&&rest?' ':'')+(rest?rest+' 分钟':'')||'0 分钟';}
  function overtimeDuration(seconds){return seconds>0&&seconds<60?'不足 1 分钟':duration(Math.floor(Math.max(0,seconds)/60)*60);}
  function localDate(value){const d=new Date(value*1000);return d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0');}
  let timestampZone='',timestampFormatter=null;const timestampCache=new Map();
  function zonedTimestamp(day,hour,minute){if(!day||hour===''||minute==='')return NaN;const zone=(state&&state.reservation_window&&state.reservation_window.timezone)||'Asia/Shanghai';if(zone!==timestampZone){timestampZone=zone;timestampFormatter=new Intl.DateTimeFormat('en-CA',{timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});timestampCache.clear();}const key=day+'T'+hour+':'+minute;if(timestampCache.has(key))return timestampCache.get(key);const utc=Date.parse(key+':00Z');let guess=utc;for(let i=0;i<2;i++){const parts=timestampFormatter.formatToParts(new Date(guess));const get=type=>parts.find(p=>p.type===type).value;guess=utc-(Date.UTC(+get('year'),+get('month')-1,+get('day'),+get('hour'),+get('minute'),+get('second'))-guess);}if(timestampCache.size>3000)timestampCache.clear();timestampCache.set(key,guess/1000);return guess/1000;}
  const pad=n=>String(n).padStart(2,'0');
  function selectedStart(){return zonedTimestamp($('start-date').value,$('start-hour').value,$('start-minute').value);}
  function setOptions(select,items,preferred,placeholder){const signature=JSON.stringify([items,placeholder]);if(select.dataset.options===signature){if(!select.value&&!placeholder&&items.length)select.value=items.some(item=>item[0]===preferred)?preferred:items[0][0];return;}const old=select.value;select.replaceChildren();if(placeholder){const option=element('option',placeholder);option.value='';select.append(option);}for(const [value,label] of items){const option=element('option',label);option.value=value;select.append(option);}const values=items.map(item=>item[0]);select.value=values.includes(old)?old:values.includes(preferred)?preferred:placeholder?'':values[0]||'';select.dataset.options=signature;}
  function updateDates(){if(!state||!state.reservation_window)return;const w=state.reservation_window,days=w.start_dates||[],available=days.map((day,i)=>[day,(w.today?(day===w.today?'今天':'明天'):(i?'明天':'今天'))+'（'+day+'）']).filter(([day])=>!state.midnight_separation||Array.from({length:108},(_,n)=>zonedTimestamp(day,pad(Math.floor(n/12)),pad((n%12)*5))).some(value=>value>state.server_time&&(w.night_windows||[]).some(range=>value>=range.start&&value<range.end)));setOptions($('start-date'),available,available[0]?.[0],null);}
  let lastStartChoice=null,startExpired=false;
  function updateNightOptions(){
   const w=state&&state.reservation_window;if(!w)return;const day=$('start-date').value,valid={},previousHour=$('start-hour').value,previousMinute=$('start-minute').value;
   for(let hour=0;hour<24;hour++)for(let minute=0;minute<60;minute+=5){const value=zonedTimestamp(day,pad(hour),pad(minute));if(value>state.server_time&&(w.night_windows||[]).some(range=>value>=range.start&&value<range.end))(valid[pad(hour)]||=([])).push(pad(minute));}
   const hours=Object.keys(valid);setOptions($('start-hour'),hours.map(h=>[h,h+' 点']),'','选择小时');let selectedHour=$('start-hour').value;
   const changed=!!lastStartChoice&&(day!==lastStartChoice.day||previousHour!==lastStartChoice.hour);
   if(changed){startExpired=false;$('start-minute').value='';}
   else if(lastStartChoice&&lastStartChoice.hour&&(selectedHour!==previousHour||!(valid[selectedHour]||[]).includes(previousMinute))){$('start-hour').value='';selectedHour='';startExpired=true;}
   const minutes=selectedHour?(valid[selectedHour]||[]):['00'];setOptions($('start-minute'),minutes.map(m=>[m,m+' 分']),'00',null);lastStartChoice={day,hour:selectedHour};
  }
  const dayLabels=['今天','明天','后天'];
  let queueView='',queueDateKey='',bookingDateKey='';
  function queueDates(){return state?.normal_queue_dates||[];}
  function monthDay(day){return Number(day.slice(5,7))+'月'+Number(day.slice(8))+'日';}
  function dayLabel(day,index){return dayLabels[index]+'（'+monthDay(day)+'）';}
  function bookingDate(){return $('booking-date-options').querySelector(':checked')?.value||'';}
  function updateQueueDateField(night){
   const days=queueDates(),field=$('booking-dates'),options=$('booking-date-options'),enabled=!night&&days.length>0,key=days.join();
   field.classList.toggle('hidden',!enabled);
   field.disabled=!enabled;
   if(bookingDateKey!==key){
    const selected=bookingDateKey?bookingDate():days[0];
    const focused=options.contains(root.activeElement)?root.activeElement.value:'';
    bookingDateKey=key;
    options.replaceChildren();
    for(const [index,day] of days.entries()){
     const choice=element('label',''),input=element('input','');
     choice.className='booking-date';
     input.type='radio';input.name='queue_date';input.value=day;input.required=true;input.checked=day===selected;
     input.setAttribute('aria-describedby','reservation-window');
     const copy=element('span',dayLabels[index]);copy.className='booking-date-copy';
     copy.append(element('small','（'+monthDay(day)+'）'));
     choice.append(input,copy);options.append(choice);
    }
    if(enabled&&focused){
     const inputs=[...options.querySelectorAll('input')];
     (inputs.find(input=>input.value===focused)||inputs[0]).focus();
    }
   }
   const index=enabled?days.indexOf(bookingDate()):-1;
   $('join').textContent=night?'提交夜间预约':index>=0?'加入'+dayLabels[index]+'队列':'加入队列';
   return index;
  }
  function renderQueueDates(tasks){
   const days=queueDates(),bar=$('queue-date-options'),hint=$('queue-date-help');
   bar.classList.toggle('hidden',!days.length);hint.classList.toggle('hidden',!days.length);
   $('queue-list').classList.toggle('dated-queue',days.length>0);
   if(!days.length)return;
   if(!queueDateKey)$('rules-disclosure').open=false;
   const choices=[...days,'night'];
   if(!choices.includes(queueView))queueView=days[0];
   if(queueDateKey!==days.join()){
    queueDateKey=days.join();
    bar.replaceChildren();
    for(const [index,key] of choices.entries()){
     const tab=element('button',key==='night'?'夜间预约':dayLabel(key,index));
     tab.type='button';tab.dataset.queueDate=key;
     const count=element('span','');count.className='queue-date-count';tab.append(count);
     tab.onclick=()=>{queueView=key;render();};bar.append(tab);
    }
   }
   const totals=new Map();
   for(const row of tasks){
    const key=row.not_before?'night':row.queue_date;
    totals.set(key,(totals.get(key)||0)+1);
   }
   for(const tab of bar.children){
    const key=tab.dataset.queueDate,count=String(totals.get(key)||0);
    tab.setAttribute('aria-pressed',String(queueView===key));
    if(tab.lastElementChild.textContent!==count)tab.lastElementChild.textContent=count;
   }
   const description=queueView==='night'?'夜间预约按确认的时间和卡位执行。':queueView===days[0]
      ?'普通队列按选定日期分别排队，预计开始时间随卡位释放动态更新。'
      :dayLabel(queueView,days.indexOf(queueView))+' 09:00 起分配卡位，当天未排到的提前预约在午夜失效。';
   if(hint.textContent!==description)hint.textContent=description;
  }
  function timeLimits(){
   updateDates();const night=$('kind').value==='night',window=state&&state.reservation_window;
   $('avoid-area').classList.toggle('hidden',!state||!(state.flexible_scheduling||state.strict_nights)||night);
   $('avoid-panel-area').classList.toggle('hidden',!state||!(state.flexible_scheduling||state.strict_nights)||night);
   const dayIndex=updateQueueDateField(night),ahead=dayIndex>0;
   const urgentAllowed=state?.can_urgent&&!night&&!ahead;
   $('urgent-option').classList.toggle('hidden',!urgentAllowed);if(!urgentAllowed)$('urgent').checked=false;
   for(const part of ['date','hour','minute']){const el=$('start-'+part);$('start-'+part+'-label').classList.toggle('hidden',!night);el.required=night;el.disabled=!night;}
   const maxSeconds=night?(state&&state.midnight_separation?9:13)*3600:(state&&state.normal_max_seconds)||7200,maxHours=Math.floor(maxSeconds/3600);setOptions($('hours'),Array.from({length:maxHours+1},(_,h)=>[String(h),h+' 小时']),'0',null);
   const hours=Number($('hours').value),minuteValues=Array.from({length:12},(_,i)=>i*5).filter(m=>(hours!==0||m>0)&&hours*3600+m*60<=maxSeconds);
   setOptions($('minutes'),minuteValues.map(m=>[String(m),m+' 分钟']),'30',null);
   if(night)updateNightOptions();const start=night?selectedStart():state&&state.server_time,seconds=hours*3600+Number($('minutes').value)*60;
   $('backfill-option').classList.toggle('hidden',!state||!(state.flexible_scheduling||state.strict_nights)||night);$('backfill-min-label').classList.toggle('hidden',!state||!(state.flexible_scheduling||state.strict_nights)||night||!$('backfill-enabled').checked);setOptions($('backfill-min'),Array.from({length:Math.max(0,Math.floor(seconds/300))},(_,i)=>[String((i+1)*300),((i+1)*5)+' 分钟']),'1200',null);
   let error=!Number.isInteger(seconds)||seconds<300?'预计时长至少 5 分钟':seconds>maxSeconds?(night?'夜间任务最长 '+duration(maxSeconds):'普通任务最长 '+duration(maxSeconds)):'';
   if(!error&&!night&&window&&Number.isFinite(start)&&start+seconds>window.end&&!(state&&state.midnight_separation))error='预计结束时间不能超过次日上午 9 点';
   $('minutes').setCustomValidity(error);
   const selected=night&&window&&Number.isFinite(start)?(window.night_windows||[]).find(w=>start>=w.start&&start<w.end):null;
   $('start-date').setCustomValidity(night&&Number.isFinite(start)&&!selected?(state&&state.midnight_separation?'夜间任务开始时间须在 00:00 至 09:00 前':'夜间任务开始时间须在晚上 20:00 至次日 09:00 前'):'');
   if(window){$('reservation-window').textContent=night?(startExpired?'所选开始时间已过，请重新选择。':$('start-hour').options.length===1?'当前日期没有可选的开始时间，请选择其他日期。':'')+'夜间任务开始时间为 20:00 至次日 09:00 前，最长 13 小时；分钟按 5 分钟选择；后来的预约需避开已有排程。'+(selected&&start+seconds>selected.end?(state.night_carryover_cutoff_hour?(start+seconds>selected.end+(state.night_carryover_cutoff_hour-9)*3600?'超过次日北京时间 09:30 的部分将自动截短。':'可延续到次日，最晚北京时间 09:30 结束登记。'):'预计结束时间超出次日 9 点，仍可预约。'):''):'普通任务预计结束时间不晚于 '+date(window.end)+'。';}
   if(state?.strict_nights&&!night)$('reservation-window').textContent=state.normal_priority?'普通任务须在午夜 0 点前开始，超过凌晨 1 点的时长会自动截短。':'普通任务须在凌晨 1 点前开始，时长超过凌晨 2 点的部分会自动截短。';
   if(state&&state.midnight_separation)$('reservation-window').textContent=night?(state.night_tomorrow_only?'夜间任务仅可预约明天（北京时间），':'夜间预约可提前提交，')+'开始时间为 00:00–09:00 前，最长 9 小时；超过 09:00 的部分自动截短。'+(selected&&start+seconds>selected.end?'本次预计截短至 09:00。':''):ahead?'当天 09:00 起按队列分配卡位，到号后登记开始，最晚使用至当天午夜。':queueDates().length&&dayIndex<0?'日期已更新，请选择排队日期。':'普通任务 00:00–09:00 不开始；跨午夜的申请在 00:00 截短。';
   if(night&&state?.strict_nights)$('reservation-window').textContent+=state.normal_priority?' 普通任务优先，夜间开始时间可能顺延。':' 确认预约后机器和卡号固定。';
  }

  function resource(allocation){return Object.entries(allocation||{}).map(([node,cards])=>node+'：'+cards.join('、')).join('；')||'待分配';}
  function notifyAlerts(){
   if(window.__resourcePoolNotificationsV1===true)return;
   const alerts=state.alerts||[], live=new Set(alerts.map(alert=>alert.id));
   for(const notice of openNotices){
    if(notice.tag.startsWith('a5-alert:unregistered:')&&!live.has(notice.tag.slice('a5-alert:'.length))){
     notice.close();openNotices.delete(notice);
    }
   }
   for(const id of alertSeen)if(!live.has(id))alertSeen.delete(id);
   const jobs=new Set(state.tasks.map(row=>row.id));for(const id of overdueNotices.keys())if(!jobs.has(id))overdueNotices.delete(id);
   if(!registered()||permission()!=='granted'||failure)return;
   for(const alert of alerts){const repeating=!!(alert.job&&alert.repeat_seconds),previous=repeating&&overdueNotices.get(alert.job),noticeUser=state.user.id,escalated=!!(previous&&previous.kind==='overdue-nonblocking'&&['overdue','overdue-joint','overdue-dependent'].includes(alert.kind));if(repeating){if(previous&&state.server_time-previous.at<alert.repeat_seconds&&!escalated)continue;}else if(alertSeen.has(alert.id))continue;try{const n=createNotification(escalated?(alert.kind==='overdue-joint'?'A5 超时任务共同阻塞':alert.kind==='overdue-dependent'?'A5 超时任务阻塞后续预约':'A5 超时任务已转为瓶颈'):alert.kind==='unregistered'?'A5 未登记使用提醒':alert.kind==='over-allocation'?'A5 预约资源占用提醒':alert.kind==='reset'?'A5 预约清空通知':alert.kind==='night-rescheduled'?'A5 夜间预约顺延提醒':alert.kind==='extended-next'?'A5 排队延长提醒':alert.kind==='overtime-release'?'A5 预约登记已释放':alert.kind==='missed-cancel'?'A5 预约已自动取消':alert.kind==='preempted'?'K3.1 紧急任务抢占通知':alert.kind==='emergency-allocated'?'K3.1 紧急预约已分配':'A5 使用超时提醒',{body:escalated?(alert.kind==='overdue-joint'?'你的超时预约与其他超时任务共同影响后续预约，请尽快处理。':alert.kind==='overdue-dependent'?'你的超时预约占用后续预约所需资源，请尽快处理。':'你的超时预约已由非瓶颈转为瓶颈，正在阻挡后续预约，请尽快处理。'):alert.message,tag:'a5-alert:'+alert.id});if(repeating)overdueNotices.set(alert.job,{at:state.server_time,kind:alert.kind});else alertSeen.add(alert.id);openNotices.add(n);n.onerror=()=>{if(repeating)overdueNotices.delete(alert.job);else alertSeen.delete(alert.id);if(registered()&&state.user.id===noticeUser)invalidate('通知发送失败，请重新验证桌面通知。');};n.onclose=()=>openNotices.delete(n);n.onclick=()=>{window.focus();host.scrollIntoView({block:'center'});n.close();};}catch(e){invalidate('通知发送失败，请重新验证桌面通知。');break;}}
  }
  function notify(){
   if(window.__resourcePoolNotificationsV1===true)return;
   notifyAlerts();
   if(!ready())return;
   const live=new Set(state.tasks.map(row=>row.id));for(const id of delivered.keys())if(!live.has(id))delivered.delete(id);for(const id of bottleneckStates.keys())if(!live.has(id))bottleneckStates.delete(id);
   for(const row of state.tasks){
    if(!row.mine&&!row.collaborator)continue;
    let event='',title='',body='';
    const seen=delivered.get(row.id)||new Set();
    if(row.state==='active'&&row.activated&&row.requested_seconds){const remaining=row.activated+row.requested_seconds-state.server_time,previous=bottleneckStates.get(row.id);if(row.bottleneck&&previous===false){if(remaining<=600)seen.add('bottleneck-ending:10');if(remaining<=300)seen.add('bottleneck-ending:5');delivered.set(row.id,seen);}bottleneckStates.set(row.id,!!row.bottleneck);}
    if(row.missed_claims&&!seen.has('deferred:'+row.missed_claims)){event='deferred:'+row.missed_claims;title='A5 预约已重新排程';body='超过 10 分钟未开始，预约已重新排程。'+(state.missed_claim_limit?'累计 '+state.missed_claim_limit+' 次未开始将自动取消。':'')+'请查看新的排队状态。';}
    else if(row.state==='ready'&&row.can_claim){const remaining=Math.max(0,row.claim_before-state.server_time),elapsed=Math.max(0,state.server_time-(row.ready_since||state.server_time));const phase=remaining<=60?'last-minute':Math.floor(elapsed/60);event='ready:'+(row.offer_id||row.ready_since||row.claim_before)+':'+phase;title=phase===0?'A5 资源已分配':'A5 提醒：请及时开始使用';body=resource(row.allocations)+'，剩余 '+Math.ceil(remaining/60)+' 分钟内开始。'+(row.backfill_planned?'短时插空当前最多可用 '+Math.floor((row.effective_requested_seconds||0)/60)+' 分钟，请按时自行停止任务。':'')+(state.missed_claim_limit?'累计 '+state.missed_claim_limit+' 次分配后 10 分钟未开始将取消预约。':'超时未开始预约会让位给其阻挡的首个后续任务。')+(state.overtime_control?'登记释放不会停止实际进程，请先查看卡使用情况。':'');}
    else if(row.state==='active'&&row.activated&&row.requested_seconds){const remaining=row.activated+row.requested_seconds-state.server_time,elapsed=state.server_time-row.activated,started='started:'+row.activated;if(elapsed>=0&&elapsed<30&&!seen.has(started)){event=started;title='A5 已开始使用';body=resource(row.allocations)+'。'+(row.bottleneck?'当前是瓶颈任务，预计结束时间会影响等待中的预约，请按时释放。':'请留意预计结束时间。');}else if(remaining<=0){if(!state.alerts){event='overdue';title='A5 预约已到预计结束时间';body='请自行停止服务，并在主页结束登记。';}}else if(row.backfill_planned&&remaining<=300&&row.requested_seconds>300){event='backfill-ending:5';title='A5 插空任务即将结束';body='请在剩余 '+Math.ceil(remaining/60)+' 分钟内自行停止任务并结束登记，以免影响前序预约。';}else if(!row.not_before&&row.bottleneck&&remaining<=300&&row.requested_seconds>300){event='bottleneck-ending:5';title='A5 瓶颈任务即将到期';body='预计剩余 '+Math.ceil(remaining/60)+' 分钟；预计结束时间会影响等待中的预约。';}else if(!row.not_before&&row.bottleneck&&remaining>300&&remaining<=600&&row.requested_seconds>600){event='bottleneck-ending:10';title='A5 瓶颈任务即将到期';body='预计剩余 '+Math.ceil(remaining/60)+' 分钟；预计结束时间会影响等待中的预约。';}}
    if(!event||(delivered.get(row.id)||new Set()).has(event))continue;
    try{const noticeUser=state.user.id,n=createNotification(title,{body,tag:'a5-queue:'+row.id+':'+event});openNotices.add(n);const seen=delivered.get(row.id)||new Set();seen.add(event);delivered.set(row.id,seen);n.onerror=()=>{seen.delete(event);if(registered()&&state.user.id===noticeUser)invalidate('桌面通知发送失败，请重新验证通知后再提交预约。');};n.onclose=()=>openNotices.delete(n);n.onclick=()=>{window.focus();host.scrollIntoView({block:'center'});n.close();};}catch(e){invalidate('桌面通知发送失败，请重新开启并验证。');break;}
   }
  }
  function renderCards(){
   const grid=$('card-grid');grid.replaceChildren();const capacity=state.cards_per_node||8;$('card-capacity-hint').textContent='每台 '+capacity+' 个卡位（0–'+(capacity-1)+'），'+state.nodes.length+' 台合计 '+state.nodes.length*capacity+' 卡。预约与 NPU 进程状态分开显示。';const now=state.server_time,buffer=state.reservation_buffer_seconds??600;
   const labels={reserved_user:['reserved-user','已预约','预约人使用'],reserved_other:['reserved-other','已预约','其他人使用'],reserved_mixed:['reserved-mixed','已预约','预约人及其他人使用'],reserved_empty:['reserved-empty','已预约','未检出进程'],reserved_unverified:['uncertain','已预约','使用人待核实'],reserved_unknown:['uncertain','已预约','使用情况待核实'],unreserved_used:['unreserved-used','未预约','检测到进程'],unreserved_empty:['unreserved-empty','未预约','未检出进程'],unreserved_unknown:['uncertain','未预约','使用情况待核实'],reservation_conflict:['uncertain','预约冲突','待核实']};
   for(const node of state.nodes||[]){const line=element('div','');line.className='card-node';line.append(element('strong',node));const list=element('div','');list.className='card-list';
    for(let card=0;card<capacity;card++){const tile=element('div','');tile.className='card-tile';tile.append(element('strong',card+' 号卡'));const occupied=state.tasks.find(row=>['ready','active'].includes(row.state)&&((row.allocations||{})[node]||[]).includes(card));
     const reported=((state.card_usage||{})[node]||[])[card],status=Object.prototype.hasOwnProperty.call(labels,reported)?reported:(occupied?'reserved_unknown':'unreserved_unknown'),[color,reservation,observation]=labels[status];tile.classList.add(color);
     const reservationText=element('span',occupied&&occupied.state==='ready'&&reservation==='已预约'?'已分配':reservation),observedText=element('span',observation);reservationText.className='card-reservation';observedText.className='card-observation';tile.append(reservationText,observedText);
     if(status==='reserved_user')tile.title='检测到预约申请人或已登记共同使用人的 NPU 进程';else if(status==='reserved_other'||status==='reserved_mixed')tile.title='检测到不属于此卡预约人或共同使用人的 NPU 进程，请核对进程归属';else if(status.includes('unknown')||status==='reserved_unverified'||status==='reservation_conflict')tile.title='采集、卡号或进程归属不完整，无法确认该卡的完整使用情况';
     if(status==='unreserved_empty'){const future=state.tasks.filter(row=>row.state==='queued'&&row.estimated_start!=null&&((row.planned_allocations||{})[node]||[]).includes(card)).map(row=>row.estimated_start);const next=future.length?Math.min(...future):null;const unknown=state.tasks.some(row=>row.state==='queued'&&row.estimated_start==null);const until=next==null?null:next-buffer;let label=until!=null?(until<=now?'开始缓冲中':'预约空档 '+overtimeDuration(until-now)):unknown?'预约空档待确认':'暂无后续预约';if(unknown&&until!=null&&until>now)label='预约空档待确认';const hint=element('span',label);hint.className='card-forecast';tile.append(hint);}list.append(tile);}line.append(list);grid.append(line);}
  }
  function render(){
   if(composingAllowed){notifyAlerts();return;}
   $('account-status').textContent=state.user?'已登录：'+(state.user.employee||'')+' '+state.user.name:'未登录';
   $('account-form').classList.toggle('hidden',registered());$('logout').classList.toggle('hidden',!registered());gate();notify();resourceFields();timeLimits();renderCards();
   if(!state.strict_nights){
    const cutoff=state.daily_reset_normal_cutoff_hour,resetRule=cutoff==null?'每日 9 点清空普通任务登记。':'每日 9 点清理当日 '+pad(cutoff)+':00 前提交的普通预约，保留此后新提交的预约。';
    $('queue-rules').textContent='普通任务最长 '+duration(state.normal_max_seconds||7200)+'，分配后最多 10 分钟内点击“开始使用”，最迟须在凌晨 2 点前开始。夜间任务按排程自动开始登记，由本人设置的 agent 启动。'+(state.daily_reset_enabled?resetRule:'')+' 过期且未开始的夜间预约会取消，已开始的夜间任务保留，用完后自行结束登记。实际任务不会被停止。';
   }
   if(state.strict_nights)$('queue-rules').textContent='普通任务单次申请最长 '+duration(state.normal_max_seconds||7200)+'。'+(state.normal_priority?'普通任务须在午夜 0 点前开始，最晚凌晨 1 点自动结束登记，无需手动操作；超时最多宽限 10 分钟。普通任务优先，未开始的夜间预约可能顺延，机器和卡位保持不变；已进入接管或运行的夜间任务不会被新普通任务中断。仅在新夜间预约开始接管时清理其预约卡位上的非预约容器；预约结束只释放登记，容器继续运行。':'普通任务须在凌晨 1 点前开始，时长超过凌晨 2 点的部分会自动截短。'+(state.overtime_control?'普通任务超时后有 10 分钟可延长，未延长则自动释放登记，容器和任务不会被停止。':'')+'夜间预约提交后机器、卡位和时段固定；仅在新预约开始接管时停止占用预约卡的非预约容器；预约结束只释放登记，容器继续运行。异常时资源接管待核实。');
   if(state.midnight_separation)$('queue-rules').textContent='普通任务单次最长 '+duration(state.normal_max_seconds||7200)+'，跨午夜的时长截短至 00:00；00:00–09:00 不开始普通任务。'+(state.daily_reset_enabled?'每日 09:00 清理上一普通时段的预约，保留当日 '+pad(state.daily_reset_normal_cutoff_hour??0)+':00 后提交的新预约。':'排队预约保留。')+(state.night_tomorrow_only?'夜间仅可预约明天（北京时间），':'夜间预约可提前提交，')+'开始时间在 00:00–09:00 前，最长 9 小时；超过 09:00 的部分自动截短，机器、卡位和时段固定。'+(state.night_takeover_enabled===false?'卡位被其他任务占用或使用情况无法核实时等待确认，不自动停止进程或容器。':'夜间接管时按既有规则处理占用预约卡的非预约容器；登记释放本身不停止实际任务。');
   if((state.flexible_scheduling||state.strict_nights))$('queue-rules').textContent+=' 勾选“愿意缩短本任务”后，当前序任务暂不能开始时，系统可在不低于最短使用时长的前提下，让本任务提前使用空档。请按时自行停止任务，不能延长影响前序预约。';
   if(queueDates().length)$('queue-rules').textContent+=' 提前排队的预约保留到所选日期，届时才可分配卡位。';
   if(state.missed_claim_limit)$('queue-rules').textContent+=' 到号后 10 分钟未登记开始会顺延；累计 '+state.missed_claim_limit+' 次未开始时自动取消预约。';
   if(state.strict_nights&&!state.midnight_separation&&state.night_carryover_cutoff_hour!=null){const cutoff=state.night_carryover_cutoff_hour,h=String(Math.floor(cutoff)).padStart(2,'0'),m=String(Math.round(cutoff*60)%60).padStart(2,'0');$('queue-rules').textContent+=' 夜间任务延续至次日时，最晚 '+h+':'+m+' 结束登记，容器继续运行。';}
   const alerts=$('queue-alerts');alerts.replaceChildren();for(const alert of state.alerts||[]){if(['unregistered','emergency-allocated','overtime-release'].includes(alert.kind))continue;const p=element('p',alert.message);p.className=alert.kind==='reset'?'good':alert.kind==='overdue-nonblocking'?'warning':'error';alerts.append(p);}for(const text of state.process_monitor_errors||[])alerts.append(element('p',text));alerts.classList.toggle('hidden',!alerts.children.length);
   const tasks=state.tasks.filter(row=>['queued','ready','active'].includes(row.state));
   renderQueueDates(tasks);
   const body=$('tasks'),active=root.activeElement,focusJob=active&&active.dataset.allowedFor,selection=focusJob?[active.selectionStart,active.selectionEnd]:null;
   for(const id of resourceEditors.keys()){
    if(!state.tasks.some(row=>row.id===id&&canEditResources(row)))resourceEditors.delete(id);
   }
   const resourceForm=active?.closest('[data-resource-for]');
   if(resourceForm&&resourceEditors.has(resourceForm.dataset.resourceFor)){expansion.update();return;}
   const editingBackfill=active&&active.dataset.backfillFor,backfillRow=editingBackfill&&state.tasks.find(row=>row.id===editingBackfill);
   if(backfillRow&&(state.flexible_scheduling||state.strict_nights)&&!backfillRow.not_before&&['queued','ready'].includes(backfillRow.state)&&state.user&&(backfillRow.mine||state.user.admin)&&backfillEditors.has(editingBackfill)&&backfillRow.requested_seconds===Number(active.dataset.backfillDuration)){expansion.update();return;}
   const extendingJob=active&&active.dataset.extendFor,editingRow=extendingJob&&state.tasks.find(row=>row.id===extendingJob);
   if(editingRow&&state.overtime_control&&!editingRow.not_before&&editingRow.state==='active'&&editingRow.overdue&&editingRow.overdue_seconds<600&&state.user&&(editingRow.mine||editingRow.collaborator||state.user.admin)){expansion.update();return;}
   body.replaceChildren();
   const byDate=queueDates().length>0;
   const visible=byDate?tasks.filter(row=>(row.not_before?'night':row.queue_date)===queueView):tasks;
   const groupPositions=new Map(),counts=[0,0];
   for(const row of visible)if(row.state==='queued'||row.state==='ready'){const group=Number(!!row.not_before);groupPositions.set(row.id,byDate?row.position:++counts[group]);}
   for(const night of byDate?[queueView==='night']:[false,true]){
    const group=element('tr',''),heading=element('td',night?'夜间任务':'普通任务');group.className='queue-group'+(night?' night':'');heading.colSpan=columns;heading.append(element('small',state.strict_nights&&night?(state.normal_priority?'卡位固定；未开始的夜间任务可能顺延':'已确认的机器、卡位和时段固定'):byDate?'顺位按日期独立计算':'顺位按类型分别显示，实际分配以排程为准'));group.append(heading);body.append(group);
    const rows=visible.filter(row=>!!row.not_before===night).sort((a,b)=>Number(b.state==='active')-Number(a.state==='active'));
    if(!rows.length){const empty=element('tr',''),cell=element('td',night?'暂无夜间任务':'暂无普通任务');empty.className='queue-empty';cell.colSpan=columns;empty.append(cell);body.append(empty);}
    for(const row of rows){
    const futureDay=!night&&row.queue_date>state.reservation_window?.today;
    const normalStartUnknown=!night&&row.state==='queued'&&!row.window_expired&&row.estimated_start==null&&!row.normal_start_after_two;
    const tr=document.createElement('tr');tr.dataset.job=row.id;if(night)tr.className='night-task';
    const status=element('td',row.overdue&&night&&state.strict_nights?'夜间预约已到期 · 正在释放登记':row.overdue?'使用中 · 已超时 '+Math.max(1,Math.ceil(row.overdue_seconds/60))+' 分钟 · '+(row.overdue_bottleneck?'阻塞后续预约':row.overdue_joint_blocker?'与其他超时任务共同阻塞':row.overdue_pending_blocker?'阻塞后续预约（尚有其他占用）':'当前非瓶颈'):row.state==='active'&&row.bottleneck?'使用中 · 瓶颈任务':({queued:row.night_unconfirmed?'旧预约冲突 · 待处理':row.night_schedule_blocked?'资源释放待确认':row.night_fixed?(state.server_time>=row.not_before?'已预约 · 接管中':'已预约'):'等待中 · 排队第 '+groupPositions.get(row.id)+' 位',ready:'已分配，待开始',active:'使用中'})[row.state]);if(night){const badge=element('span','夜间');badge.className='night-badge';status.prepend(badge);}if(row.overdue)status.className=row.overdue_bottleneck||row.overdue_joint_blocker||row.overdue_pending_blocker?'error':'warning';else if(row.state==='active'&&row.bottleneck)status.className='bottleneck';if(row.mine&&(normalStartUnknown||row.normal_start_after_two)){status.classList.add('standby-status');status.append(document.createElement('br'),element('strong',normalStartUnknown?'预计开始时间暂无法确定，候补中':row.normal_start_after_midnight?'预计无法在午夜 0 点前开始，候补中':row.normal_start_after_one?'预计无法在凌晨 1 点前开始，候补中':'预计无法在凌晨 2 点前开始，候补中'));status.append(document.createElement('br'),element('span','资源提前释放时可替补；可考虑申请夜间任务，并自行设置自己的 agent 定时拉起任务。'));}
    if(state.overtime_control&&row.state==='ready'){const warnings=[];for(const [node,cards] of Object.entries(row.allocations||{}))for(const card of cards){const value=((state.card_usage||{})[node]||[])[card];if(['reserved_other','reserved_mixed'].includes(value))warnings.push(card);}if(warnings.length){status.append(document.createElement('br'),element('small','⚠ 预约卡仍检测到其他人的进程，请先核实实际使用情况'));}}
    if(row.urgent){const badge=element('span',row.emergency_at?'管理员紧急':'紧急');badge.className='urgent-badge';status.prepend(badge);}
    if(row.preempted_at&&['queued','ready'].includes(row.state))status.append(document.createElement('br'),element('small','抢占后优先恢复'));
    if(row.night_end_requested)status.append(document.createElement('br'),element('small','正在结束登记'));
    if(row.night_reclaimed)status.append(document.createElement('br'),element('small','夜间接管已回收部分卡位'));
    if(state.overtime_control&&(row.extension_total_minutes||row.extension_minutes)){const total=row.extension_total_minutes??row.extension_minutes;status.append(document.createElement('br'),element('small',row.extension_total_complete===0?'累计延长至少 '+total+' 分钟（历史记录不完整）':'累计延长 '+total+' 分钟'));}
    if(state.overtime_control&&!night&&row.overdue&&row.overdue_seconds<600)status.append(document.createElement('br'),element('small','超时处理剩余 '+Math.ceil(Math.max(0,(row.overtime_release_at||state.server_time+600-row.overdue_seconds)-state.server_time)/60)+' 分钟'));
    if(row.state==='active'&&!row.bottleneck&&!row.overdue_joint_blocker&&!row.overdue_pending_blocker){const remaining=row.overtime_remaining_seconds,info=element('small',typeof remaining==='number'&&Number.isFinite(remaining)?'预计还可超时 '+overtimeDuration(remaining):'可超时余量待确认');info.title='按争用同一批等待资源的任务预计结束时间计算，不含确认缓冲；实际结束时间可能变化。';status.append(document.createElement('br'),info);}
    const people=element('td',row.employee+' / '+row.name);for(const person of row.allowed_people||[]){people.append(document.createElement('br'),element('small','共同：'+person.employee+(person.name?' / '+person.name:'')));}
    const purpose=element('td',row.purpose||'—');purpose.className='task-purpose';
    tr.append(status,people,purpose,element('td',row.dual?(row.selected_nodes?.length?'指定 ':'')+(row.node_count||2)+' 台共 '+(row.total_cards||row.cards*2)+' 卡（各 '+row.cards+' 卡）':(row.fixed_node||'单机')+' · '+row.cards+' 卡'));
    const allocation=element('td','');const allocations=Object.entries(row.allocations||{}),predicted=row.state==='queued'&&row.not_before&&row.estimated_start!=null?Object.entries(row.planned_allocations||{}):[];if(allocations.length||predicted.length){const display=allocations.length?allocations:predicted;for(const [node,cards] of display){if(allocation.childNodes.length)allocation.append(document.createElement('br'));allocation.append(document.createTextNode((!allocations.length?'预计 ':'')+node+'：'+cards.join('、')));}if(!allocations.length){allocation.append(document.createElement('br'),element('small','预计可能变化，以实际分配为准'));}}else if(row.state==='queued'&&row.not_before&&(row.dual||row.fixed_node)){allocation.textContent=row.dual?(row.node_count||2)+' 台机器（待分配）':'指定 '+row.fixed_node+'（待分配）';}else allocation.textContent='待分配';if(row.selected_nodes?.length&&!allocations.length&&!predicted.length)allocation.textContent='指定 '+row.selected_nodes.join('、')+'（待分配）';if(row.claim_before&&row.state==='ready'){const remaining=Math.max(0,Math.ceil(row.claim_before-state.server_time));allocation.append(document.createElement('br'),element('small','请在 '+Math.floor(remaining/60)+'分'+remaining%60+'秒内开始'));}if(row.missed_claims)allocation.append(document.createElement('br'),element('small','超时顺延 '+row.missed_claims+' 次'));tr.append(allocation);
    tr.append(element('td',dateMinute(row.created)));
    const start=row.activated?dateMinute(row.activated):row.window_expired?'时段已过，请取消后重新预约':row.state==='ready'?'可立即开始':row.estimated_start?(row.night_fixed&&!state.normal_priority?'预约 ':'预计 ')+dateMinute(row.estimated_start):row.mine&&row.normal_start_after_two?(row.normal_start_after_midnight?'候补：午夜 0 点前未排到':row.normal_start_after_one?'候补：凌晨 1 点前未排到':'候补：凌晨 2 点前未排到'):'预计时间待确认';const end=element('td',row.activated&&row.requested_seconds?dateMinute(row.activated+row.requested_seconds):row.state==='ready'?dateMinute(state.server_time+(row.effective_requested_seconds??row.requested_seconds)):row.estimated_start?dateMinute(row.estimated_start+(row.effective_requested_seconds??row.requested_seconds)):'—');if(row.night_end_overdue)end.append(document.createElement('br'),element('strong',state.night_carryover_cutoff_hour?'延续至次日，最晚北京时间 09:30 结束登记':'结束时间超出次日 9 点'));const length=element('td',duration(row.effective_requested_seconds??row.requested_seconds));if(row.backfill_planned)length.append(document.createElement('br'),element('small','短时插空，剩余时间会随开始时间缩短'));else if(row.effective_requested_seconds<row.requested_seconds)length.append(document.createElement('br'),element('small',state.normal_priority?'已按凌晨 1 点截止时间截短':'已按夜间预约和截止时间截短'));const startCell=element('td',start),startValue=row.activated||(row.state==='ready'?state.server_time:row.estimated_start);if(night&&state.normal_priority&&row.night_requested_start&&row.not_before>row.night_requested_start){startCell.append(document.createElement('br'),element('small','原预约 '+dateMinute(row.night_requested_start)));}if(!night&&mealStart(startValue)){const mark=element('small','🍴 饭点开始');mark.className='meal-start';startCell.append(document.createElement('br'),mark);}tr.append(startCell,length,end);
    const actions=element('td','');function button(label,action){const b=element('button',label);b.onclick=async()=>{if(action==='claim'&&row.backfill_planned&&!window.confirm('这是短时插空，当前最多使用约 '+Math.floor((row.effective_requested_seconds||0)/60)+' 分钟；确认后可用时长会继续减少。请按时自行停止任务，确认开始？'))return;if((action==='finish'||action==='cancel')&&!window.confirm(action==='finish'?(state.strict_nights&&row.not_before?'结束夜间预约只释放登记，不停止容器，确认结束？':'确认已自行停止服务并释放这些卡，结束登记？'):label+'？'))return;b.disabled=true;try{report((await api('unified-action',{job:row.id,action,offer_id:row.offer_id,confirmed:true})).message);await refresh();}catch(e){report(e.message,true);}finally{b.disabled=false;}};actions.append(b);}
    if(state.user&&(row.mine||row.collaborator||state.user.admin)){if(row.state==='ready')button('开始使用','claim');if((row.mine||state.user.admin)&&(row.state==='queued'||row.state==='ready')){button('取消预约','cancel');if(state.normal_priority&&night&&row.night_takeover){actions.lastElementChild.disabled=true;actions.lastElementChild.title='夜间资源接管中，请待开始后结束登记';}}if(row.state==='active'&&!row.night_end_requested&&(!row.not_before||row.morning_carryover||!state.night_auto_finish_enabled))button('结束登记','finish');}tr.append(actions);body.append(tr);
    if(canEditResources(row)){
     const editor=resourceEditors.get(row.id);
     const edit=element('button',editor?'收起编辑':'修改预约');edit.type='button';edit.className='secondary';
     edit.onclick=()=>{
      if(editor)resourceEditors.delete(row.id);
      else{
       const nodes=row.selected_nodes?.length?row.selected_nodes:row.fixed_node?[row.fixed_node]:[];
       const count=row.node_count||(row.dual?2:1);
       const minutes=Math.ceil(row.requested_seconds/60),purpose=row.purpose||'';
       resourceEditors.set(row.id,{machine:nodes.length?'selected':autoMachineValue(count),nodes:new Set(nodes),
                                   cards:row.total_cards||row.cards*count,resourcesChanged:false,
                                   minutes:String(minutes),originalMinutes:minutes,purpose,originalPurpose:purpose,
                                   saving:false,error:''});
      }
      render();
     };
     actions.append(edit);
     if(editor){
      const editRow=element('tr',''),cell=element('td','');cell.colSpan=columns;
      cell.append(resourceEditor(row,editor));editRow.append(cell);body.append(editRow);
     }
    }
    if(state.overtime_control&&!night&&row.state==='active'&&row.overdue&&row.overdue_seconds<600&&state.user&&(row.mine||row.collaborator||state.user.admin)){
     const select=element('select','');select.dataset.extendFor=row.id;select.setAttribute('aria-label','延长时长');for(const minutes of [10,20,30]){const option=element('option',minutes+' 分钟');option.value=String(minutes);select.append(option);}select.value=extendChoices.get(row.id)||'10';select.onchange=()=>extendChoices.set(row.id,select.value);const extend=element('button','延长使用');extend.type='button';extend.disabled=extending.has(row.id);extend.onclick=async()=>{if(extending.has(row.id))return;const minutes=Number(select.value);extending.add(row.id);extend.disabled=true;try{const result=await api('unified-action',{job:row.id,action:'extend',extension_minutes:minutes,confirmed:true});extendChoices.delete(row.id);report(result.message);await refresh();}catch(e){report(e.message,true);}finally{extending.delete(row.id);extend.disabled=false;}};actions.append(select,extend);
    }
    if(state.user&&state.user.admin&&row.state==='queued'){button('置顶','priority-top');actions.lastElementChild.disabled=!row.can_raise_priority;button('↑ 调高','priority-up');actions.lastElementChild.disabled=!row.can_raise_priority;}
    if(state.admin_preemption_enabled&&state.user?.admin&&!night&&!futureDay&&['queued','ready'].includes(row.state)&&!(row.emergency_at&&row.state==='ready')){const emergency=element('button',emergencyPending.has(row.id)?'核对紧急抢占结果':'紧急抢占');emergency.type='button';emergency.className='secondary';emergency.disabled=emergencyBusy.has(row.id);emergency.title='管理员立即分配所需资源，被抢占预约回到队首并通知用户；不停止容器';emergency.onclick=()=>preemptReservation(row);actions.append(emergency);}
    if(state.user&&(row.mine||state.user.admin)&&['queued','ready'].includes(row.state)){button('↓ 调低','priority-down');actions.lastElementChild.disabled=!row.can_lower_priority;}
    if(!night&&!futureDay&&row.mine&&['queued','ready'].includes(row.state)&&(state.can_urgent||row.urgent)){const urgent=element('button',row.urgent?'取消紧急':'设为紧急');urgent.type='button';urgent.className='secondary';urgent.onclick=async()=>{urgent.disabled=true;try{const result=await api('unified-urgent',{job:row.id,enabled:!row.urgent,confirmed:true});report(result.message);await refresh();}catch(e){report(e.message,true);}finally{urgent.disabled=false;}};actions.append(urgent);}
    if((state.flexible_scheduling||state.strict_nights)&&!night&&state.user&&(row.mine||state.user.admin)&&['queued','ready'].includes(row.state)){
     const edit=element('button',backfillEditors.has(row.id)?'收起提前使用设置':'修改提前使用设置');edit.type='button';edit.className='secondary';edit.onclick=()=>{if(backfillEditors.has(row.id))backfillEditors.delete(row.id);else backfillEditors.set(row.id,row.backfill_min_seconds||0);render();};actions.append(edit);
     if(backfillEditors.has(row.id)){const select=element('select','');select.dataset.backfillFor=row.id;select.dataset.backfillDuration=String(row.requested_seconds);select.setAttribute('aria-label','短时插空最低时长');for(let minutes=0;minutes*60<=row.requested_seconds;minutes+=5){if(minutes&&minutes<5)continue;const option=element('option',minutes?'可缩短至至少 '+minutes+' 分钟':'不缩短本任务');option.value=String(minutes*60);select.append(option);}select.value=String(backfillEditors.get(row.id));select.onchange=()=>backfillEditors.set(row.id,Number(select.value));const save=element('button','保存提前使用设置');save.type='button';save.onclick=async()=>{save.disabled=true;try{const result=await api('unified-backfill',{job:row.id,backfill_min_seconds:backfillEditors.get(row.id),confirmed:true});backfillEditors.delete(row.id);report(result.message);await refresh();}catch(e){report(e.message,true);}finally{save.disabled=false;}};actions.append(select,save);}
    }
    if((state.flexible_scheduling||state.strict_nights)&&!night&&state.user&&(row.mine||state.user.admin)&&['queued','ready'].includes(row.state)){
     const edit=element('button',avoidEditors.has(row.id)?'收起避开时段':'修改避开时段');edit.type='button';edit.className='secondary';edit.onclick=()=>{if(avoidEditors.has(row.id))avoidEditors.delete(row.id);else avoidEditors.set(row.id,new Set((row.avoid_slots||[]).filter(slot=>slot>=18)));render();};actions.append(edit);
     if(avoidEditors.has(row.id)){const panel=element('div','');panel.className='avoid-panel';const selected=avoidEditors.get(row.id);renderAvoidGrid(panel,selected);if((row.avoid_slots||[]).some(slot=>slot<18))panel.append(element('small','保存后会移除旧的 00:00–09:00 避开选项。'));const save=element('button','保存避开时段');save.type='button';save.onclick=async()=>{save.disabled=true;try{const result=await api('unified-avoid',{job:row.id,avoid_slots:[...selected],confirmed:true});avoidEditors.delete(row.id);report(result.message);await refresh();}catch(e){report(e.message,true);}finally{save.disabled=false;}};panel.append(save);const editRow=element('tr',''),editCell=element('td','');editRow.className='avoid-row';editCell.colSpan=columns;editCell.append(panel);editRow.append(editCell);body.append(editRow);}
    }
    if(state.user&&row.mine){
     const allowed=row.allowed_employees||[];let editor=allowedEditors.get(row.id);if(!editor){editor={query:'',matches:[],loading:false,saving:false,error:'',seq:0,timer:null,open:false,names:{},namesKey:'',namesLoading:false,namesNext:0};allowedEditors.set(row.id,editor);}
     const namesKey=allowed.join(',');if(!allowed.length)editor.namesKey='';if(allowed.length&&!editor.namesLoading&&(editor.namesKey!==namesKey||Date.now()>=editor.namesNext)){
      editor.namesKey=namesKey;editor.namesNext=Date.now()+60000;editor.namesLoading=true;
      api('unified-allowed-names',{job:row.id}).then(result=>{if(!stopped&&allowedEditors.get(row.id)===editor&&editor.namesKey===namesKey)editor.names=result.names||{};}).catch(()=>{}).finally(()=>{editor.namesLoading=false;if(!stopped&&allowedEditors.get(row.id)===editor)render();});
     }
     const box=element('div','');box.className='allowed-editor';const chips=element('div','');chips.className='allowed-chips';
     async function changeAllowed(employee,change,name){if(editor.saving)return;editor.saving=true;editor.seq++;clearTimeout(editor.timer);editor.loading=false;editor.matches=[];editor.error='';render();try{const result=await api('unified-allowed',{job:row.id,employee,change,confirmed:true,confirmed_name:name});if(change==='add'&&name)editor.names[employee]=name;editor.query='';report(result.message);await refresh();}catch(e){editor.error=e.message;}finally{editor.saving=false;if(!stopped&&allowedEditors.get(row.id)===editor)render();}}
     for(const employee of allowed){const label=editor.names[employee]?editor.names[employee]+' · '+employee:employee;const chip=element('button',label+' ×');chip.type='button';chip.className='allowed-chip';chip.title='点击移除 '+label;chip.setAttribute('aria-label','移除允许用户 '+label);chip.disabled=editor.saving;chip.onclick=()=>changeAllowed(employee,'remove');chips.append(chip);}if(allowed.length){box.append(element('small','允许用户（点击移除）'),chips);}
     const toggle=element('button',editor.open?'收起共同使用人':'登记共同使用人');toggle.type='button';toggle.className='secondary';toggle.onclick=()=>{editor.open=!editor.open;editor.seq++;clearTimeout(editor.timer);editor.query='';editor.matches=[];editor.loading=false;editor.error='';render();};box.append(toggle);if(editor.open){
     const input=document.createElement('input');input.className='allowed-input';input.dataset.allowedFor=row.id;input.placeholder='搜索工号或姓名';input.setAttribute('aria-label','搜索允许用户工号或姓名');input.autocomplete='off';input.maxLength=120;input.value=editor.query;input.disabled=editor.saving;
     function search(value){editor.query=value;editor.seq++;clearTimeout(editor.timer);editor.matches=[];editor.error='';editor.loading=false;const query=editor.query.trim();if(query&&/^[\x00-\x7f]+$/.test(query)&&query.length<(/[0-9]/.test(query)?3:2))editor.error='请输入姓名或至少 3 位工号';else if(query&&!/^[\p{L}\p{N} ·.'-]+$/u.test(query))editor.error='请输入有效的工号或姓名';else if(query){const seq=editor.seq;editor.loading=true;editor.timer=setTimeout(async()=>{try{const result=await api('unified-allowed-search',{job:row.id,query});if(stopped||allowedEditors.get(row.id)!==editor||editor.seq!==seq)return;editor.matches=result.people;editor.error=result.people.length?'':'未找到匹配用户';}catch(err){if(!stopped&&allowedEditors.get(row.id)===editor&&editor.seq===seq)editor.error=err.message;}finally{if(!stopped&&allowedEditors.get(row.id)===editor&&editor.seq===seq){editor.loading=false;render();}}},300);}render();}
     input.addEventListener('compositionstart',()=>{composingAllowed=true;editor.seq++;clearTimeout(editor.timer);editor.loading=false;editor.matches=[];});input.addEventListener('compositionend',()=>{composingAllowed=false;search(input.value);});input.oninput=e=>{if(!e.isComposing&&!composingAllowed)search(input.value);};
     box.append(input);const results=element('div','');results.className='allowed-results';for(const person of editor.matches){if(allowed.includes(person.employee))continue;const item=element('button',person.name+' · '+person.employee);item.type='button';item.disabled=editor.saving;item.onclick=()=>changeAllowed(person.employee,'add',person.name);results.append(item);}box.append(results);if(editor.loading||editor.error){const hint=element('small',editor.loading?'正在查询…':editor.error);hint.className='allowed-hint';box.append(hint);}}people.append(box);
    }
   }
   }
   if(focusJob){const input=[...body.querySelectorAll('input[data-allowed-for]')].find(el=>el.dataset.allowedFor===focusJob);if(input&&!input.disabled){input.focus({preventScroll:true});input.setSelectionRange(...selection);}}
   expansion.update();
  }
  let usageRequest=0;
  async function refreshUsage(){
   const request=++usageRequest, body=$('usage-rows'), status=$('usage-status'), button=$('refresh-usage');
   if(!state?.user){
    body.replaceChildren();button.disabled=true;status.textContent='请先登录后查看使用记录';
    expansion.update();return;
   }
   button.disabled=true;status.textContent='正在加载…';
   try{
    const {records}=await api('usage-history');
    if(stopped||request!==usageRequest)return;
    body.replaceChildren();
    for(const row of records){
     const tr=element('tr',''), seconds=Math.floor(row.used_seconds);
     const elapsed=seconds<60?seconds+' 秒':duration(Math.floor(seconds/60)*60);
     const machines=element('td',''), allocations=Object.entries(row.allocations||{});
     for(const [node,cards] of allocations)machines.append(element('div',node+'：'+cards.join('、')));
     if(!allocations.length)machines.textContent='—';
     const purpose=element('td',row.purpose||'—');purpose.className='task-purpose';
     tr.append(element('td',row.employee+' / '+row.name),machines,purpose,element('td',date(row.started)),
               element('td',row.finished===null?'使用中':date(row.finished)),element('td',elapsed));
     body.append(tr);
    }
    status.textContent=records.length?'':'最近 3 天暂无使用记录';
   }catch(err){
    if(!stopped&&request===usageRequest)status.textContent=err.message;
   }finally{
    if(!stopped&&request===usageRequest){button.disabled=false;expansion.update();}
   }
  }
  $('usage-history').ontoggle=()=>{if($('usage-history').open)refreshUsage();else expansion.update();};
  $('refresh-usage').onclick=refreshUsage;
  let refreshPending=false;
  async function refresh(afterBooking=false){
   if(stopped)return;
   if(polling){if(afterBooking)refreshPending=true;return;}
   polling=true;lastRefreshAt=Date.now();
   try{const next=await api('state');if(stopped)return;const userChanged=(state?.user?.id??null)!==(next.user?.id??null);if(userChanged){version++;verifiedUser=null;verificationStage='';autoCheckUser=null;composingAllowed=false;failure='';delivered.clear();alertSeen.clear();overdueNotices.clear();bottleneckStates.clear();clearAllowedEditors();resourceEditors.clear();closeNotices();}state=next;if(userChanged){usageRequest++;$('usage-rows').replaceChildren();if($('usage-history').open)refreshUsage();}const live=new Set(state.tasks.filter(row=>row.mine).map(row=>row.id));for(const [id,editor] of allowedEditors)if(!live.has(id)){clearTimeout(editor.timer);allowedEditors.delete(id);if(root.activeElement&&root.activeElement.dataset.allowedFor===id)composingAllowed=false;}render();if(registered()&&permission()==='granted'&&!ready()&&!verificationStage&&!failure&&autoCheckUser!==state.user.id){autoCheckUser=state.user.id;$('enable-notifications').click();}}catch(e){if(!stopped)report(e.message,true);}finally{
    polling=false;
    if(refreshPending){refreshPending=false;void refresh();}
   }
  }
  $('account-form').onsubmit=async e=>{
   e.preventDefault();
   const error=$('login-error');
   error.hidden=true;
   error.textContent='';
   try{
    const result=await api('login',{employee:$('employee').value,name:$('name').value});
    report(result.message);await refresh();
   }catch(err){error.textContent=err.message;error.hidden=false;}
  };
  $('logout').onclick=async()=>{try{await api('logout',{});verifiedUser=null;closeNotices();await refresh();}catch(err){report(err.message,true);}};
  $('open-booking').onclick=()=>{
   $('message').textContent='';timeLimits();gate();bookingDialog.showModal();
  };
  $('close-booking').onclick=()=>bookingDialog.close();
  $('machine').onchange=resourceFields;$('cards').onchange=resourceFields;
  for(const mode of ['auto','selected'])$('mode-'+mode).onclick=()=>{resourceMode=mode;resourceFields();gate();expansion.update();};
  $('machines-all').onclick=()=>{for(const node of state.nodes)selectedMachines.add(node);resourceFields();gate();expansion.update();};
  $('machines-clear').onclick=()=>{selectedMachines.clear();resourceFields();gate();expansion.update();};
  $('booking-date-options').onchange=timeLimits;$('backfill-enabled').onchange=timeLimits;$('kind').onchange=timeLimits;$('hours').onchange=timeLimits;$('minutes').onchange=timeLimits;for(const part of ['date','hour','minute'])$('start-'+part).onchange=timeLimits;timeLimits();
  $('join-form').onsubmit=async e=>{
   e.preventDefault();timeLimits();
   const purpose=$('purpose');
   purpose.value=purpose.value.trim();
   if(submitting||!$('join-form').reportValidity())return;
   if(!ready()){gate();report('请先开启桌面通知并通过测试，才能加入队列。',true);return;}
   if(resourceMode==='selected'&&!selectedMachines.size){report('请先点亮需要预约的机器。',true);return;}
   const night=$('kind').value==='night',day=night?'':bookingDate();
   const dayIndex=queueDates().indexOf(day);
   submitting=true;gate();
   try{
    const result=await api('enqueue',{
     cards_per_node:state.cards_per_node||8,
     ...resourceRequest(),
     night,
     urgent:!night&&$('urgent').checked,
     not_before:night?selectedStart():0,
     ...(day?{queue_date:day}:{}),
     requested_seconds:Number($('hours').value)*3600+Number($('minutes').value)*60,
     purpose:purpose.value,
     avoid_slots:(state.flexible_scheduling||state.strict_nights)&&!night?[...initialAvoid]:[],
     backfill_min_seconds:(state.flexible_scheduling||state.strict_nights)&&!night&&$('backfill-enabled').checked?Number($('backfill-min').value):0,
     notifications_ready:true,
    });
    if(queueDates().length)queueView=night?'night':day;
    bookingDialog.close();
    report(dayIndex>=0?'已加入'+dayLabel(day,dayIndex)+'队列':result.message);
    purpose.value='';
    $('urgent').checked=false;$('backfill-enabled').checked=false;
    initialAvoid.clear();
    renderAvoidGrid($('avoid-form'),initialAvoid);
    await refresh(true);
   }catch(err){report(err.message,true);}
   finally{submitting=false;gate();}
  };
  function refreshDelay(){
   const control=document.querySelector('button[aria-label^="Choose refresh time interval"]');
   if(control&&control.textContent.trim()==='Off')return 5000;
   return ({'1s':1000,'5s':5000,'10s':10000,'30s':30000})[new URLSearchParams(window.location.search).get('refresh')]||1000;
  }
  refresh();const interval=setInterval(()=>{const delay=refreshDelay();if(delay&&Date.now()-lastRefreshAt>=delay)refresh();},1000);
  const focus=()=>{gate();refresh();};window.addEventListener('focus',focus);
  return ()=>{stopped=true;version++;clearInterval(interval);clearAllowedEditors();expansion.dispose();window.removeEventListener('focus',focus);window.removeEventListener('resource-pool-notification-error',desktopNotificationError);closeNotices();};
 }
 function attach(){const marker=document.querySelector('a[href="/a5-queue/home"]');const host=marker?marker.parentElement:document.getElementById('a5-queue-home');if(host===currentHost)return;if(dispose)dispose();dispose=null;currentHost=host;if(host&&!host.shadowRoot){host.id='a5-queue-home';dispose=mount(host);}}
 new MutationObserver(attach).observe(document.documentElement,{childList:true,subtree:true});attach();
})();
'''

HOME_JS = HOME_JS.replace('__FRAGMENT__', json.dumps(HOME_FRAGMENT, ensure_ascii=False))
HOME_JS = HOME_JS.replace('__QUEUE_UI_VERSION__', json.dumps(QUEUE_UI_VERSION))
