using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Threading;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;

// This ledger deliberately contains hashes and delivery times, never cookies,
// SSH identities, bridge secrets or notification bodies.
public sealed class NotificationDeliveryLedger {
    public sealed class Record {public double At,Expires;}
    readonly string file;
    readonly JavaScriptSerializer json=new JavaScriptSerializer {MaxJsonLength=2097152};
    Dictionary<string,Record> records=new Dictionary<string,Record>();
    public NotificationDeliveryLedger(string path){
        file=path;
        try {if(File.Exists(file)&&new FileInfo(file).Length<=2097152)records=json.Deserialize<Dictionary<string,Record>>(File.ReadAllText(file,Encoding.UTF8))??records;}catch{}
        Prune(Now());
    }
    public static double Now(){return (DateTime.UtcNow-new DateTime(1970,1,1,0,0,0,DateTimeKind.Utc)).TotalSeconds;}
    public static string Key(string cluster,string fingerprint,string eventKey){
        using(var hash=SHA256.Create())return BitConverter.ToString(hash.ComputeHash(Encoding.UTF8.GetBytes(cluster+"\0"+fingerprint+"\0"+eventKey))).Replace("-","").ToLowerInvariant();
    }
    public bool Due(string key,double repeatSeconds,double now){Record r;return !records.TryGetValue(key,out r)||r.Expires<=now||(repeatSeconds>0&&now-r.At>=repeatSeconds);}
    public void Commit(string key,double now){records[key]=new Record {At=now,Expires=now+7*86400};Prune(now);Persist();}
    void Prune(double now){
        foreach(var key in records.Where(x=>x.Value==null||x.Value.Expires<=now||x.Value.At>now+300).Select(x=>x.Key).ToArray())records.Remove(key);
        foreach(var key in records.OrderByDescending(x=>x.Value.At).Skip(4096).Select(x=>x.Key).ToArray())records.Remove(key);
    }
    void Persist(){
        var directory=Path.GetDirectoryName(file);Directory.CreateDirectory(directory);
        var tmp=file+"."+Guid.NewGuid().ToString("N");
        try {File.WriteAllText(tmp,json.Serialize(records),new UTF8Encoding(false));if(File.Exists(file))File.Replace(tmp,file,null);else File.Move(tmp,file);}
        finally {if(File.Exists(tmp))File.Delete(tmp);}
    }
    public int Count {get{return records.Count;}}
}

public static class NotificationBroker {
    sealed class Session {
        public LiveConnection Pool;public WebView2 View;public string Channel=Guid.NewGuid().ToString("N"),Cluster="",Fingerprint="",UserId="",Employee="",Name="",Title="";
        public bool Stopped,Busy,Suspended;public int Generation,Failures;public DateTime Next=DateTime.MinValue;
        public Dictionary<string,TaskCompletionSource<Dictionary<string,object>>> Requests=new Dictionary<string,TaskCompletionSource<Dictionary<string,object>>>();
        public Dictionary<string,Delivery> Notices=new Dictionary<string,Delivery>();
        public List<string> DeliveredTitles=new List<string>();public int FeedRequests,Shown,Clicks;
    }
    sealed class Delivery {
        public Session Session;public string Nonce,Key,EventKey,Job,Cluster,Fingerprint,UserId,Title;public int Generation;
        public double Repeat;public DateTime Until,Sent;public bool Shown;
    }
    static readonly Dictionary<LiveConnection,Session> sessions=new Dictionary<LiveConnection,Session>();
    static readonly Dictionary<string,Delivery> pending=new Dictionary<string,Delivery>();
    static readonly JavaScriptSerializer json=new JavaScriptSerializer {MaxJsonLength=2097152};
    static readonly SemaphoreSlim limit=new SemaphoreSlim(2,2);
    static DispatcherTimer timer;
    static NotificationDeliveryLedger ledger;
    public static Action<LiveConnection,string> Clicked;
    public static Action<LiveConnection> StatusChanged;
    static string Serialize(object value){return json.Serialize(value);}
    static bool Current(Session s,int generation){Session live;return !s.Stopped&&!s.Pool.Stopping&&sessions.TryGetValue(s.Pool,out live)&&live==s&&s.Generation==generation;}
    static bool Origin(Session s,string url){Uri u;return Uri.TryCreate(url,UriKind.Absolute,out u)&&u.GetLeftPart(UriPartial.Authority)==s.Pool.Origin&&u.Scheme=="http"&&u.Host=="127.0.0.1"&&u.UserInfo.Length==0;}
    static void Status(Session s,string status){if(s.Pool.NotificationStatus==status)return;s.Pool.NotificationStatus=status;if(StatusChanged!=null)StatusChanged(s.Pool);}

    public static async Task Attach(LiveConnection pool,WebView2 view){
        await Detach(pool);
        if(pool.Stopping)return;
        var s=new Session {Pool=pool,View=view};sessions[pool]=s;
        if(ledger==null)ledger=new NotificationDeliveryLedger(Path.Combine(ConnectionStore.Root,"notification-delivery-v1.json"));
        await view.CoreWebView2.AddScriptToExecuteOnDocumentCreatedAsync(Script(s.Channel));
        view.CoreWebView2.WebMessageReceived+=delegate(object sender,CoreWebView2WebMessageReceivedEventArgs e){OnMessage(s,e);};
        view.CoreWebView2.NotificationReceived+=delegate(object sender,CoreWebView2NotificationReceivedEventArgs e){if(!s.Stopped&&Origin(s,e.SenderOrigin)&&e.Notification.Tag=="a5-queue-notification-check")s.Next=DateTime.MinValue;};
        view.CoreWebView2.NavigationStarting+=delegate {Navigate(s);};
        if(timer==null){timer=new DispatcherTimer {Interval=TimeSpan.FromSeconds(1)};timer.Tick+=delegate {Tick();};timer.Start();}
        Status(s,"登录并验证桌面通知后启用");
    }
    static void Navigate(Session s){
        s.Generation++;
        foreach(var request in s.Requests.Values)request.TrySetCanceled();s.Requests.Clear();
        foreach(var notice in s.Notices.Values.ToArray())Forget(notice);s.Notices.Clear();
        s.Next=DateTime.MinValue;
        s.Suspended=false;
    }
    static void Tick(){
        foreach(var s in sessions.Values.ToArray()){
            foreach(var notice in s.Notices.Values.Where(n=>n.Until<=DateTime.UtcNow||(!n.Shown&&DateTime.UtcNow-n.Sent>TimeSpan.FromSeconds(15))).ToArray())Close(notice);
            if(!s.Busy&&!s.Stopped&&!s.Suspended&&!s.Pool.Stopping&&s.Pool.State=="online"&&s.Next<=DateTime.UtcNow)Poll(s);
        }
    }
    static async void Poll(Session s){
        if(s.Busy||s.Stopped)return;s.Busy=true;var generation=s.Generation;
        try {
            if(!await limit.WaitAsync(0))return;
            try {
                if(!Current(s,generation)||!Origin(s,s.View.Source==null?"":s.View.Source.AbsoluteUri))return;
                var message=await Fetch(s,generation);
                if(!Current(s,generation))return;
                var status=Number(message,"status");
                if(status==401||status==403){var known=s.UserId.Length>0;Clear(s);Status(s,"登录已失效，通知已停止");s.Failures=0;s.Next=DateTime.UtcNow.AddSeconds(known?30:5);return;}
                if(status==404){Clear(s);Status(s,"服务尚不支持后台通知");s.Failures=0;s.Next=DateTime.UtcNow.AddSeconds(30);return;}
                if(status!=200)throw new InvalidOperationException("notification_feed_unavailable");
                Dictionary<string,object> feed;object[] events;
                try{feed=Dictionary(message,"feed");events=Accept(s,feed);}catch{Clear(s);Status(s,"通知身份或数据无效，已停止本池投递");s.Next=DateTime.UtcNow.AddSeconds(30);return;}
                if(!Boolean(message,"enabled")){ClearNotices(s);Status(s,"请开启并验证本资源池桌面通知");s.Failures=0;return;}
                Status(s,"后台通知已启用");s.Failures=0;
                foreach(var value in events){
                    if(!Current(s,generation))break;
                    await Deliver(s,generation,feed,value);
                }
            } finally {limit.Release();}
        } catch(OperationCanceledException){}
          catch {if(Current(s,generation)){s.Failures=Math.Min(s.Failures+1,5);Status(s,"通知连接暂不可用，正在重试");}}
        finally {s.Busy=false;if(s.Next<=DateTime.UtcNow)s.Next=DateTime.UtcNow.AddSeconds(s.Failures==0?5:Math.Min(60,5*(1<<s.Failures)));}
    }
    static async Task<Dictionary<string,object>> Fetch(Session s,int generation){
        if(!Current(s,generation))throw new OperationCanceledException();
        string id=Guid.NewGuid().ToString("N");var waiter=new TaskCompletionSource<Dictionary<string,object>>();s.Requests[id]=waiter;s.FeedRequests++;
        try {
            await s.View.CoreWebView2.ExecuteScriptAsync("window.__resourcePoolNotificationHost&&window.__resourcePoolNotificationHost.poll("+Serialize(id)+")");
            if(await Task.WhenAny(waiter.Task,Task.Delay(10000))!=waiter.Task)throw new TimeoutException();
            return await waiter.Task;
        } finally {s.Requests.Remove(id);}
    }
    static object[] Accept(Session s,Dictionary<string,object> feed){
        if(Number(feed,"version")!=1)throw new InvalidOperationException("notification_protocol");
        string cluster=Text(feed,"cluster_id",128),title=Text(feed,"pool_title",200);var identity=Dictionary(feed,"identity");
        string fingerprint=Text(identity,"fingerprint",120),id=Text(identity,"id",128),employee=Text(identity,"employee",40),name=Text(identity,"name",120);
        if(!Regex.IsMatch(cluster,@"\A[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\z")||id.Length==0||!Regex.IsMatch(fingerprint,@"\ASHA256:[A-Za-z0-9+/]{43}\z")||!Regex.IsMatch(employee,@"\A[a-z][0-9]{8}\z"))throw new InvalidOperationException("notification_identity");
        if(s.Cluster!=cluster||s.Fingerprint!=fingerprint||s.UserId!=id)ClearNotices(s);
        s.Cluster=cluster;s.Fingerprint=fingerprint;s.UserId=id;s.Employee=employee;s.Name=name;s.Title=title;
        object raw;var events=feed.TryGetValue("events",out raw)?raw as object[]:null;
        if(events==null&&raw is ArrayList)events=((ArrayList)raw).ToArray();
        if(events==null||events.Length>256)throw new InvalidOperationException("notification_events");
        if(Number(feed,"server_time")<=0)throw new InvalidOperationException("notification_clock");
        return events;
    }
    static async Task Deliver(Session s,int generation,Dictionary<string,object> feed,object raw){
        var item=raw as Dictionary<string,object>;if(item==null)return;
        string eventKey=Text(item,"key",512),title=Text(item,"title",300),body=Text(item,"body",5000),job=OptionalText(item,"job",128);
        double until=Number(item,"valid_until"),server=Number(feed,"server_time"),repeat=OptionalNumber(item,"repeat_seconds");
        if(eventKey.Length==0||title.Length==0||until<=server||until-server>86400||repeat<0||repeat>86400)return;
        var key=NotificationDeliveryLedger.Key(s.Cluster,s.Fingerprint,eventKey);
        if(pending.ContainsKey(key)||!ledger.Due(key,repeat,NotificationDeliveryLedger.Now()))return;
        var name=(string.IsNullOrWhiteSpace(s.Title)?s.Pool.Name:s.Title).Replace('\n',' ').Replace('\r',' ');
        var d=new Delivery {Session=s,Nonce=Guid.NewGuid().ToString("N"),Key=key,EventKey=eventKey,Job=job,Cluster=s.Cluster,Fingerprint=s.Fingerprint,UserId=s.UserId,Generation=generation,Repeat=repeat,Until=DateTime.UtcNow.AddSeconds(until-server),Sent=DateTime.UtcNow,Title="【"+name+"】"+title};
        s.Notices[d.Nonce]=d;pending[key]=d;
        var identityPrefix=s.Employee+" "+s.Name+"；";if(body.StartsWith(identityPrefix,StringComparison.Ordinal))body=body.Substring(identityPrefix.Length);
        var detail=s.Employee+" "+s.Name+(job.Length>0?" · 预约 "+job.Substring(0,Math.Min(8,job.Length)):"")+"\n"+body;
        try {
            await s.View.CoreWebView2.ExecuteScriptAsync("window.__resourcePoolNotificationHost&&window.__resourcePoolNotificationHost.emit("+Serialize(new{nonce=d.Nonce,title=d.Title,body=detail,tag="resource-pool:"+key,user=s.UserId,until=d.Until.ToUniversalTime().ToString("o")})+")");
        } catch {Forget(d);throw;}
    }
    static void OnMessage(Session s,CoreWebView2WebMessageReceivedEventArgs args){
        if(s.Stopped||s.Pool.Stopping||!Origin(s,args.Source))return;
        try {
            var raw=args.TryGetWebMessageAsString();if(raw.Length>2097152)return;
            var value=json.Deserialize<Dictionary<string,object>>(raw);
            if(Text(value,"channel",64)!=s.Channel)return;
            string kind=Text(value,"kind",32),nonce=Text(value,"nonce",64);
            if(kind=="feed"){
                TaskCompletionSource<Dictionary<string,object>> waiter;
                if(s.Requests.TryGetValue(nonce,out waiter))waiter.TrySetResult(value);
                return;
            }
            Delivery d;if(!s.Notices.TryGetValue(nonce,out d)||!Current(s,d.Generation)||d.Cluster!=s.Cluster||d.Fingerprint!=s.Fingerprint||d.UserId!=s.UserId)return;
            if(kind=="shown"){
                if(d.Shown)return;d.Shown=true;ReleasePending(d);
                try{ledger.Commit(d.Key,NotificationDeliveryLedger.Now());}catch{Status(s,"通知已发送，但本机去重记录无法保存");}
                s.Shown++;s.DeliveredTitles.Add(d.Title);if(s.DeliveredTitles.Count>100)s.DeliveredTitles.RemoveAt(0);
            } else if(kind=="clicked"){s.Clicks++;Click(d);}
              else if(kind=="closed")Forget(d);
              else if(kind=="error"){Forget(d);Disable(s);Status(s,"系统通知未能显示，请重新验证通知");}
        } catch{}
    }
    static async void Click(Delivery d){
        var s=d.Session;if(!Current(s,d.Generation)||d.Until<=DateTime.UtcNow||s.Pool.State!="online")return;
        try {
            // Re-read the same view's authenticated feed before activating an old toast.
            var value=await Fetch(s,d.Generation);
            if(!Current(s,d.Generation)||Number(value,"status")!=200)return;
            var feed=Dictionary(value,"feed");var identity=Dictionary(feed,"identity");
            if(Text(feed,"cluster_id",128)!=d.Cluster||Text(identity,"fingerprint",120)!=d.Fingerprint||Text(identity,"id",128)!=d.UserId)return;
            if(Clicked!=null)Clicked(s.Pool,d.Job);
        } catch{}
        finally {Close(d);}
    }
    static void ReleasePending(Delivery d){Delivery current;if(pending.TryGetValue(d.Key,out current)&&current==d)pending.Remove(d.Key);}
    static void Forget(Delivery d){ReleasePending(d);d.Session.Notices.Remove(d.Nonce);}
    static async void Close(Delivery d){
        Forget(d);
        try{if(d.Session.View.CoreWebView2!=null)await d.Session.View.CoreWebView2.ExecuteScriptAsync("window.__resourcePoolNotificationHost&&window.__resourcePoolNotificationHost.close("+Serialize(d.Nonce)+")");}catch{}
    }
    static void ClearNotices(Session s){foreach(var d in s.Notices.Values.ToArray())Close(d);}
    static void Clear(Session s){ClearNotices(s);s.Cluster="";s.Fingerprint="";s.UserId="";}
    static async void Disable(Session s){ClearNotices(s);try{if(s.View.CoreWebView2!=null)await s.View.CoreWebView2.ExecuteScriptAsync("window.__resourcePoolNotificationHost&&window.__resourcePoolNotificationHost.disable("+Serialize(s.UserId)+")");}catch{}}
    public static async Task Detach(LiveConnection pool){
        Session s;if(!sessions.TryGetValue(pool,out s))return;
        // Invalidating before awaiting prevents callbacks/fetches reviving a closed identity.
        s.Stopped=true;s.Generation++;sessions.Remove(pool);
        foreach(var request in s.Requests.Values)request.TrySetCanceled();s.Requests.Clear();
        foreach(var d in s.Notices.Values.ToArray())Forget(d);s.Notices.Clear();
        try{if(s.View.CoreWebView2!=null)await s.View.CoreWebView2.ExecuteScriptAsync("window.__resourcePoolNotificationHost&&window.__resourcePoolNotificationHost.closeAll()");}catch{}
        pool.NotificationStatus="通知已停止";
    }
    public static void StopAll(){foreach(var s in sessions.Values.ToArray()){s.Stopped=true;s.Generation++;foreach(var request in s.Requests.Values)request.TrySetCanceled();foreach(var d in s.Notices.Values.ToArray())Forget(d);}sessions.Clear();pending.Clear();if(timer!=null){timer.Stop();timer=null;}}
    public static async Task FocusReservation(LiveConnection pool,string job){
        Session s;if(!sessions.TryGetValue(pool,out s)||s.Stopped)return;
        try {await s.View.CoreWebView2.ExecuteScriptAsync("window.__resourcePoolNotificationHost&&window.__resourcePoolNotificationHost.focus("+Serialize(job)+")");s.View.Focus();}catch{}
    }
    static Dictionary<string,object> Dictionary(Dictionary<string,object> o,string key){object v;var result=o.TryGetValue(key,out v)?v as Dictionary<string,object>:null;if(result==null)throw new InvalidOperationException("invalid_notification_field");return result;}
    static string Text(Dictionary<string,object> o,string key,int max){object v;if(!o.TryGetValue(key,out v)||!(v is string))throw new InvalidOperationException("invalid_notification_field");var s=(string)v;if(s.Length>max||s.Any(c=>c=='\0'||(c<32&&c!='\n'&&c!='\t')))throw new InvalidOperationException("invalid_notification_text");return s;}
    static string OptionalText(Dictionary<string,object> o,string key,int max){return o.ContainsKey(key)&&o[key]!=null?Text(o,key,max):"";}
    static double Number(Dictionary<string,object> o,string key){object v;if(!o.TryGetValue(key,out v)||v is bool||v is string)throw new InvalidOperationException("invalid_notification_number");var n=Convert.ToDouble(v);if(double.IsNaN(n)||double.IsInfinity(n))throw new InvalidOperationException("invalid_notification_number");return n;}
    static double OptionalNumber(Dictionary<string,object> o,string key){return o.ContainsKey(key)&&o[key]!=null?Number(o,key):0;}
    static bool Boolean(Dictionary<string,object> o,string key){object v;return o.TryGetValue(key,out v)&&v is bool&&(bool)v;}
    static string Script(string channel){
        return @"(()=>{'use strict';const channel=CHANNEL, notices=new Map();
const send=(kind,nonce,extra={})=>window.chrome.webview.postMessage(JSON.stringify(Object.assign({channel,kind,nonce},extra)));
Object.defineProperty(window,'__resourcePoolNotificationsV1',{value:true,writable:false,configurable:false});
const verified=user=>{try{return Notification.permission==='granted'&&localStorage.getItem('a5-notification-verified-v1:'+user)==='1';}catch(_){return false;}};
const close=nonce=>{const n=notices.get(nonce);if(n){notices.delete(nonce);n.close();}};
const host={
 poll(nonce){fetch('/a5-queue/api/notifications',{credentials:'same-origin',cache:'no-store',headers:{'X-A5-Queue-UI-Version':'desktop-notifications-v1'}}).then(async response=>{const feed=response.status===200?await response.json():null;send('feed',nonce,{status:response.status,feed,enabled:!!(feed&&feed.identity&&verified(feed.identity.id))});}).catch(()=>send('feed',nonce,{status:0,feed:null,enabled:false}));},
 emit(data){if(!verified(data.user)){send('error',data.nonce);return;}try{const n=new Notification(data.title,{body:data.body,tag:data.tag});notices.set(data.nonce,n);n.onshow=()=>send('shown',data.nonce);n.onerror=()=>{notices.delete(data.nonce);send('error',data.nonce);};n.onclose=()=>{notices.delete(data.nonce);send('closed',data.nonce);};n.onclick=()=>send('clicked',data.nonce);}catch(_){send('error',data.nonce);}},
 close,closeAll(){for(const nonce of Array.from(notices.keys()))close(nonce);},
 disable(user){try{localStorage.removeItem('a5-notification-verified-v1:'+user);}catch(_){}window.dispatchEvent(new CustomEvent('resource-pool-notification-error'));},
 focus(job){const root=document.getElementById('a5-queue-home');if(!root)return;const rows=root.shadowRoot?Array.from(root.shadowRoot.querySelectorAll('tr[data-job]')):[];const target=rows.find(row=>row.dataset.job===job)||root;target.scrollIntoView({block:'center'});window.focus();}
};Object.defineProperty(window,'__resourcePoolNotificationHost',{value:Object.freeze(host),writable:false,configurable:false});
})();".Replace("CHANNEL",Serialize(channel));
    }
    #if ACCEPTANCE
    public static object SnapshotForAcceptance(){return sessions.Values.Select(s=>new{connection=s.Pool.Id,cluster=s.Cluster,fingerprint=s.Fingerprint,user=s.UserId,status=s.Pool.NotificationStatus,generation=s.Generation,requests=s.FeedRequests,shown=s.Shown,clicks=s.Clicks,titles=s.DeliveredTitles.ToArray(),pending=s.Notices.Values.Select(d=>new{nonce=d.Nonce,job=d.Job,title=d.Title,shown=d.Shown}).ToArray()}).ToArray();}
    public static void PollForAcceptance(LiveConnection pool){Session s;if(sessions.TryGetValue(pool,out s)&&!s.Busy)Poll(s);}
    #endif
}
