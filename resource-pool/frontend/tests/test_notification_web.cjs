/* Real delivered functions, isolated DOM/Notification boundaries; not OS delivery. */
'use strict';
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),assert=require('node:assert/strict');
const source=fs.readFileSync(path.join(__dirname,'../frontend/scripts/queue_unified_ui.py'),'utf8');
function part(a,b){const i=source.indexOf(a),j=source.indexOf(b,i);assert(i>=0&&j>i);return source.slice(i,j);}
function fixture(desktop){
 const sent=[],handlers=new Map(),saved=[];
 class Notification {static permission='granted';constructor(title,options){Object.assign(this,options);this.title=title;sent.push(this);}close(){if(this.onclose)this.onclose();}}
 const scope={Notification,URLSearchParams,saved,document:{title:'fallback - Grafana',querySelector:()=>({textContent:'Off'})},window:{__resourcePoolNotificationsV1:desktop,isSecureContext:true,location:{search:''},focus(){},addEventListener:(name,handler)=>handlers.set(name,handler)},host:{scrollIntoView(){}},setTimeout:()=>1,clearTimeout(){}};
 vm.createContext(scope);
 vm.runInContext(`
let state={user:{id:'account',employee:'u00000001',name:'测试用户',registered:true},notification_context:{cluster_id:'cluster-test',pool_title:'测试池'},server_time:1000,tasks:[{id:'job',mine:true,state:'ready',can_claim:true,claim_before:1600,ready_since:1000,offer_id:'one',allocations:{NODE1:[0]}}],alerts:[]},failure='',verifiedUser='account';
const delivered=new Map(),openNotices=new Set(),alertSeen=new Set(),overdueNotices=new Map(),bottleneckStates=new Map();
const registered=()=>true,permission=()=>Notification.permission,ready=()=>verifiedUser===state.user.id;
const saveVerification=(user,valid)=>saved.push([user,valid]),gate=()=>{};
${part('  function invalidate(text){','  function closeNotices(){')}
${part('  function createNotification(title,options){','  const permission=')}
${part('  function resource(allocation){','  function renderCards(){')}
${part('  function sendTestNotification(){',"  $('enable-notifications').onclick=")}
${part('  function refreshDelay(){','  refresh();const interval=')}
globalThis.run=notify;globalThis.testNotice=sendTestNotification;globalThis.delay=refreshDelay;globalThis.isReady=ready;
`,scope);
 return {scope,sent,saved,error:()=>handlers.get('resource-pool-notification-error')()};
}
(async()=>{
 const desktop=fixture(true);desktop.scope.run();assert.equal(desktop.sent.length,0,'native desktop delegates business notifications');
 const legacy=fixture(undefined);legacy.scope.run();assert.equal(legacy.sent.length,1,'old clients keep browser notices');
 assert.equal(legacy.sent[0].title,'【测试池】资源已分配');assert(legacy.sent[0].body.startsWith('u00000001 测试用户；'));
 legacy.scope.run();assert.equal(legacy.sent.length,1,'existing event dedup retained');
 assert.equal(legacy.scope.delay(),5000,'chart Off no longer disables business polling');
 const checked=desktop.scope.testNotice();assert.equal(desktop.sent.length,1,'desktop opt-in test still exists');desktop.sent[0].onshow();await checked;
 assert.equal(desktop.sent[0].title,'【测试池】排队通知测试');
 desktop.error();assert.equal(desktop.scope.isReady(),false);assert.equal(JSON.stringify(desktop.saved),'[["account",false]]','native error clears memory and saved verification');
 legacy.error();assert.equal(legacy.scope.isReady(),true);assert.equal(legacy.saved.length,0,'ordinary browser ignores a forged desktop-only event');
 assert(source.includes("window.removeEventListener('resource-pool-notification-error',desktopNotificationError)"));
 console.log(JSON.stringify({passed:true,checks:['desktop-business-delegates','old-browser-still-notifies','pool-title','identity-body','single-view-dedup','chart-off-business-polls','desktop-opt-in-test-preserved','test-title-identifies-pool','native-error-invalidates-memory-and-storage','ordinary-browser-ignores-native-error-event','mount-disposal-removes-error-listener']}));
})().catch(e=>{console.error(e.stack);process.exitCode=1;});
