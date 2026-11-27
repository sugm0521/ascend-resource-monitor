using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;

public static class BrowserWorkspace {
    static Dictionary<LiveConnection,WebView2> views=new Dictionary<LiveConnection,WebView2>();
    public static Action<LiveConnection> Closed;
    public static void Show(Grid host,LiveConnection p,string ignored) {
        foreach(var item in views.Values)item.Visibility=Visibility.Collapsed;
        Prepare(host,p);WebView2 view;if(views.TryGetValue(p,out view))view.Visibility=Visibility.Visible;
    }
    public static void Prepare(Grid host,LiveConnection p) {
        if(views.ContainsKey(p)||p.Stopping)return;
        if(string.IsNullOrEmpty(p.CurrentUrl))return;
        var view=new WebView2 {Visibility=Visibility.Collapsed};views.Add(p,view);host.Children.Add(view);Initialize(view,p);
    }
    static bool Local(LiveConnection p,string value){Uri u;if(!Uri.TryCreate(value,UriKind.Absolute,out u)||u.Scheme!="http"||u.Host!="127.0.0.1"||u.UserInfo.Length>0)return false;return u.GetLeftPart(UriPartial.Authority)==p.Origin||u.Port==p.BridgePort;}
    static async void Initialize(WebView2 view,LiveConnection p) {
        try {
            var dir=Path.Combine(ConnectionStore.Root,"web",p.Id);var env=await CoreWebView2Environment.CreateAsync(null,dir);
            await view.EnsureCoreWebView2Async(env);
            WebView2 current;if(p.Stopping||!views.TryGetValue(p,out current)||current!=view)return;
            await NotificationBroker.Attach(p,view);
            if(p.Stopping||!views.TryGetValue(p,out current)||current!=view)return;
            view.CoreWebView2.Settings.IsStatusBarEnabled=false;
            #if ACCEPTANCE
            view.CoreWebView2.ScriptDialogOpening+=delegate(object sender,CoreWebView2ScriptDialogOpeningEventArgs e){if(!string.IsNullOrEmpty(DesktopAcceptance.ApprovalEmployee)&&e.Message.Contains(DesktopAcceptance.ApprovalEmployee))e.Accept();};
            view.CoreWebView2.Settings.AreDefaultScriptDialogsEnabled=false;
            #endif
            view.CoreWebView2.NavigationStarting+=delegate(object sender,CoreWebView2NavigationStartingEventArgs e){if(e.Uri!="about:blank"&&!Local(p,e.Uri))e.Cancel=true;};
            view.CoreWebView2.NewWindowRequested+=delegate(object sender,CoreWebView2NewWindowRequestedEventArgs e){e.Handled=true;if(Local(p,e.Uri))view.CoreWebView2.Navigate(e.Uri);};
            view.CoreWebView2.WindowCloseRequested+=delegate {if(Closed!=null)Closed(p);};
            view.CoreWebView2.PermissionRequested+=delegate(object sender,CoreWebView2PermissionRequestedEventArgs e){
                if(!Local(p,e.Uri)){e.State=CoreWebView2PermissionState.Deny;return;}
                if(e.PermissionKind==CoreWebView2PermissionKind.Notifications){e.State=MessageBox.Show(ConnectionRuntime.Owner,"允许“"+p.Name+"”发送预约和排队桌面通知？","桌面通知",MessageBoxButton.YesNo,MessageBoxImage.Question)==MessageBoxResult.Yes?CoreWebView2PermissionState.Allow:CoreWebView2PermissionState.Deny;}
            };
            view.Source=new Uri(p.CurrentUrl);
        }catch(Exception e){WebView2 current;if(p.Stopping||!views.TryGetValue(p,out current)||current!=view)return;p.Error="内嵌网页未能加载："+e.Message;if(ConnectionRuntime.Changed!=null)ConnectionRuntime.Changed(p);}
    }
    public static async Task Remove(LiveConnection p){WebView2 view;if(!views.TryGetValue(p,out view))return;views.Remove(p);await NotificationBroker.Detach(p);try{if(view.CoreWebView2!=null)await view.CoreWebView2.Profile.ClearBrowsingDataAsync();}catch{}var parent=view.Parent as Panel;if(parent!=null)parent.Children.Remove(view);view.Dispose();}
    public static void HideAll(){foreach(var view in views.Values)view.Visibility=Visibility.Collapsed;}
    public static void DisposeAll(){NotificationBroker.StopAll();foreach(var view in views.Values)view.Dispose();views.Clear();}
    #if ACCEPTANCE
    public static async Task<string> Evaluate(LiveConnection p,string script){WebView2 view;if(!views.TryGetValue(p,out view)||view.CoreWebView2==null)return "null";return await view.CoreWebView2.ExecuteScriptAsync(script);}
    public static async Task<object> Cookies(LiveConnection p){WebView2 view;if(!views.TryGetValue(p,out view)||view.CoreWebView2==null)return new object[0];var result=new List<object>();foreach(var cookie in await view.CoreWebView2.CookieManager.GetCookiesAsync(null))result.Add(new{name=cookie.Name,value=cookie.Value});return result.ToArray();}
    #endif
}
