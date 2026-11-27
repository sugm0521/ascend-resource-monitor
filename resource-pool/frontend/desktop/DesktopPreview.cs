using System;
using System.Collections.Generic;
using System.Linq;
using System.IO;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Threading;

// A presentation-only application. Booking content is an offline embedded HTML
// resource. No SSH, backend HTTP, private-key reading, or production integration.
public class DesktopPreview {
    public class Pool:LiveConnection {public bool Deleting;}
    static Window window;
    static List<Pool> pools=new List<Pool>();
    static List<string> activity=new List<string>();
    static Pool selected;
    static bool closing;
    public static IEnumerable<LiveConnection> AllConnections(){return pools.Cast<LiveConnection>();}
    static string page="pools";
    static DispatcherTimer toastTimer;
    static Brush Color(string value) { return new SolidColorBrush((System.Windows.Media.Color)ColorConverter.ConvertFromString(value)); }
    static T Get<T>(string name) where T:class { return window.FindName(name) as T; }
    static TextBlock Text(string value,int size,string color) { return new TextBlock {Text=value, FontSize=size, Foreground=Color(color),TextWrapping=TextWrapping.Wrap}; }
    static Button Button(string label,Action action,string style) { var b=new Button {Content=label,Style=(Style)window.FindResource(style)};b.Click+=delegate {action();};return b; }
    static Border Box(UIElement child,string background,string edge,int pad) { return new Border {Child=child,Background=Color(background),BorderBrush=Color(edge),BorderThickness=new Thickness(1),CornerRadius=new CornerRadius(10),Padding=new Thickness(pad)}; }
    static StackPanel Row() { return new StackPanel {Orientation=Orientation.Horizontal}; }
    static void Gap(Panel p,int height) {p.Children.Add(new Border {Height=height});}
    static string Label(Pool p) { return p.State=="online"?"已连接":p.State=="pending"?"待授权":p.State=="connecting"?"连接中…":p.State=="error"?"连接失败":"未连接"; }
    static string StateColor(Pool p) {return p.State=="online"?"#239C79":p.State=="pending"?"#B58427":p.State=="connecting"?"#6055DC":"#919BAD";}
    static void Notify(string message) {Get<TextBlock>("ToastText").Text=message;Get<Border>("Toast").Visibility=Visibility.Visible;if(toastTimer!=null)toastTimer.Stop();toastTimer=new DispatcherTimer {Interval=TimeSpan.FromSeconds(3)};toastTimer.Tick+=delegate {Get<Border>("Toast").Visibility=Visibility.Collapsed;toastTimer.Stop();};toastTimer.Start();}
    static void Log(string message) {activity.Insert(0,DateTime.Now.ToString("HH:mm")+"    "+message);if(activity.Count>12)activity.RemoveAt(activity.Count-1);}
    [STAThread] public static void Main() {
        var app=new Application();
        using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("Shell"))window=(Window)XamlReader.Load(stream);
        SingleInstance.Bind(window);
        using(var iconStream=new MemoryStream(PreviewBootstrap.Resource("AppIcon"))){var icon=System.Windows.Media.Imaging.BitmapFrame.Create(iconStream,System.Windows.Media.Imaging.BitmapCreateOptions.None,System.Windows.Media.Imaging.BitmapCacheOption.OnLoad);icon.Freeze();window.Icon=icon;Get<Image>("AppLogo").Source=icon;}
        var args=Environment.GetCommandLineArgs();var rootIndex=Array.IndexOf(args,"--data-root");if(rootIndex>=0&&rootIndex+1<args.Length)ConnectionStore.Root=Path.GetFullPath(args[rootIndex+1]);
        foreach(var record in ConnectionStore.Load())pools.Add(new Pool{Id=record.Id,Name=record.Name,Host=record.Host,Key=record.Key,Port=record.Port,Tag=record.Tag,State="offline"});
        selected=pools.FirstOrDefault();ConnectionRuntime.Owner=window;ConnectionRuntime.Prompt=PasswordPrompt;
        ConnectionRuntime.DuplicateFound=ShowExistingConnection;
        ConnectionRuntime.Changed=delegate(LiveConnection p){window.Dispatcher.Invoke(new Action(delegate{if(p==selected&&p.State=="error"){page="pools";Notify(p.Error);}Render();}));};
        BrowserWorkspace.Closed=delegate(LiveConnection p){Disconnect((Pool)p);};
        NotificationBroker.Clicked=delegate(LiveConnection connection,string job){var p=connection as Pool;if(p==null||p.Stopping||p.State!="online"||!pools.Contains(p))return;if(window.WindowState==WindowState.Minimized)window.WindowState=WindowState.Normal;window.Show();selected=p;page="workspace";Render();window.Activate();window.Focus();var focus=NotificationBroker.FocusReservation(p,job);};
        NotificationBroker.StatusChanged=delegate(LiveConnection p){if(p==selected)RenderDetails();};
        Get<Button>("Close").Click+=delegate {window.Close();};
        Get<Button>("Maximize").Click+=delegate {window.WindowState=window.WindowState==WindowState.Maximized?WindowState.Normal:WindowState.Maximized;};
        window.StateChanged+=delegate {Get<Button>("Maximize").Content=window.WindowState==WindowState.Maximized?"❐":"□";};
        window.Closing+=async delegate(object sender,System.ComponentModel.CancelEventArgs e){if(closing)return;e.Cancel=true;closing=true;await System.Threading.Tasks.Task.Yield();await System.Threading.Tasks.Task.WhenAll(pools.Select(p=>ConnectionRuntime.Stop(p)));window.Close();};
        Get<Button>("Minimize").Click+=delegate {window.WindowState=WindowState.Minimized;};
        Get<Border>("TitleBar").MouseLeftButtonDown+=delegate(object sender,MouseButtonEventArgs e){if(e.ClickCount==2)window.WindowState=window.WindowState==WindowState.Maximized?WindowState.Normal:WindowState.Maximized;else window.DragMove();};
        Get<Button>("AddPool").Click+=delegate {Edit(null);};
        Get<Button>("NavPools").Click+=delegate {page="pools";Render();};
        Get<Button>("NavKeys").Click+=delegate {page="keys";Render();};
        Get<Button>("NavHistory").Click+=delegate {page="history";Render();};
        Get<Button>("BackToPools").Click+=delegate {page="pools";Render();};
        window.Closed+=delegate {BrowserWorkspace.DisposeAll();};
        Get<Button>("ConnectAll").Click+=delegate {foreach(var p in pools.Where(p=>p.State=="offline").ToArray())Connect(p);};
        Get<TextBox>("Search").TextChanged+=delegate {RenderCards();};
        Get<WrapPanel>("PoolCards").SizeChanged+=delegate(object sender,SizeChangedEventArgs e) {if(e.WidthChanged)RenderCards();};
        var monitor=new DispatcherTimer{Interval=TimeSpan.FromSeconds(2)};bool polling=false;
        monitor.Tick+=async delegate {if(polling||closing)return;polling=true;try{foreach(var p in pools.Where(x=>x.Process!=null&&!x.Stopping&&!x.Busy).ToArray()){if(p.Stopping||p.Process==null)continue;if(p.Process.HasExited){await DisconnectAsync(p);continue;}try{var before=p.State;ConnectionRuntime.UpdateReady(p);if(before!=p.State)Render();if(p.State=="online"){var status=await ConnectionRuntime.Rpc(p,"status",new{});var state=status["state"] as Dictionary<string,object>;var profile=state==null?null:state["profile"] as Dictionary<string,object>;if(profile!=null){var identity=Convert.ToString(profile["employee"])+" "+Convert.ToString(profile["name"]);if(identity!=p.Identity){p.Identity=identity;RenderDetails();}}}}catch{}}}finally{polling=false;}};monitor.Start();
        #if ACCEPTANCE
        window.Loaded+=delegate{DesktopAcceptance.Install(window,pools,delegate(Pool p){selected=p;page="workspace";Render();});};
        #endif
        Render();app.Run(window);
    }
    static void Render() {
        Get<TextBlock>("SavedCount").Text=pools.Count.ToString("00");
        Get<TextBlock>("ConnectedCount").Text=pools.Count(p=>p.State=="online").ToString("00");
        Get<TextBlock>("PendingCount").Text=pools.Count(p=>p.State=="pending").ToString("00");
        var tabs=Get<StackPanel>("SessionTabs");tabs.Children.Clear();
        var active=Get<StackPanel>("ActiveList");active.Children.Clear();
        foreach(var item in pools.Where(p=>p.State=="online"||p.State=="pending")) {
            var p=item;var caption=p.Name+(p.State=="pending"?" · 待授权":"");var row=Row();row.Children.Add(Text("●",9,StateColor(p)));var title=Text(caption,11,"#5D6781");title.Margin=new Thickness(8,0,9,0);row.Children.Add(title);
            var tab=Button("",delegate {selected=p;page="workspace";Render();},"ButtonBase");tab.Content=row;tab.Margin=new Thickness(0,0,8,0);tab.Padding=new Thickness(12,8,12,8);if(page=="workspace"&&selected==p){tab.Background=Color("#F0EDFF");tab.BorderBrush=Color("#D7D0FF");}tabs.Children.Add(tab);
            var close=new Button{Content="×",Style=(Style)window.FindResource("Quiet"),FontSize=15,Width=22,Height=22,Padding=new Thickness(0),Margin=new Thickness(2,-1,-4,-1),ToolTip="关闭此标签并结束当前连接"};
            System.Windows.Automation.AutomationProperties.SetAutomationId(close,"PoolTabClose_"+p.Id);System.Windows.Automation.AutomationProperties.SetName(close,"关闭 "+p.Name);
            close.Click+=async delegate(object sender,RoutedEventArgs e){e.Handled=true;await DisconnectAsync(p);};row.Children.Add(close);
            tab.Tag=p.Id;tab.ToolTip=p.Name+" · "+Label(p);System.Windows.Automation.AutomationProperties.SetAutomationId(tab,"PoolTab_"+p.Id);
            var entry=Button("",delegate {selected=p;page="workspace";Render();},"ActivePoolNav");entry.FontSize=11;entry.Padding=new Thickness(0,8,0,8);entry.ToolTip=caption+" · "+Label(p);
            var activeRow=new Grid();activeRow.ColumnDefinitions.Add(new ColumnDefinition{Width=new GridLength(18)});activeRow.ColumnDefinitions.Add(new ColumnDefinition{Width=new GridLength(1,GridUnitType.Star)});
            var dot=Text("●",9,StateColor(p));dot.VerticalAlignment=VerticalAlignment.Center;dot.HorizontalAlignment=HorizontalAlignment.Left;activeRow.Children.Add(dot);
            var activeText=Text(caption,11,"#AEBBD1");activeText.TextWrapping=TextWrapping.NoWrap;activeText.TextTrimming=TextTrimming.CharacterEllipsis;activeText.VerticalAlignment=VerticalAlignment.Center;Grid.SetColumn(activeText,1);activeRow.Children.Add(activeText);entry.Content=activeRow;
            System.Windows.Automation.AutomationProperties.SetAutomationId(entry,"PoolActive_"+p.Id);System.Windows.Automation.AutomationProperties.SetAutomationId(dot,"PoolActiveDot_"+p.Id);System.Windows.Automation.AutomationProperties.SetAutomationId(activeText,"PoolActiveText_"+p.Id);active.Children.Add(entry);
        }
        if(tabs.Children.Count==0)tabs.Children.Add(Text("还没有打开资源池",11,"#A0A8B8"));
        foreach(var pair in new[]{new[]{"NavPools","pools"},new[]{"NavKeys","keys"},new[]{"NavHistory","history"}}) {
            var b=Get<Button>(pair[0]);var on=page==pair[1]||(pair[1]=="pools"&&page=="workspace");b.Background=Color(on?"#2A2E4D":"#171D2D");b.Foreground=Color(on?"#DDD8FF":"#AEBAD0");
        }
        Get<StackPanel>("Overview").Visibility=page=="pools"?Visibility.Visible:Visibility.Collapsed;
        Get<StackPanel>("OtherPage").Visibility=page=="pools"?Visibility.Collapsed:Visibility.Visible;
        Get<ScrollViewer>("ManagerPanel").Visibility=page=="workspace"?Visibility.Collapsed:Visibility.Visible;
        Get<Border>("DetailsPanel").Visibility=page=="workspace"?Visibility.Collapsed:Visibility.Visible;
        Get<Grid>("WorkspaceRoot").Visibility=page=="workspace"?Visibility.Visible:Visibility.Collapsed;
        if(page!="workspace")BrowserWorkspace.HideAll();
        if(page=="workspace") {
            Get<TextBlock>("WorkspaceLabel").Text="● "+selected.Name+"  ·  "+Label(selected);
            BrowserWorkspace.Show(Get<Grid>("WebHost"),selected,selected.Name);
        }
        Get<Button>("AddPool").Visibility=page=="pools"?Visibility.Visible:Visibility.Collapsed;
        Get<TextBlock>("PageTitle").Text=page=="pools"?"资源池连接":page=="keys"?"登录密钥":page=="history"?"连接记录":selected.Name;
        Get<TextBlock>("PageSubtitle").Text=page=="pools"?"连接多个资源池，在同一个窗口里随时切换。":page=="keys"?"为每个资源池选择自己的登录身份。":page=="history"?"查看连接与切换记录。":"当前资源池的监控与预约网页";
        RenderCards();RenderDetails();RenderOther();
        var recent=Get<StackPanel>("RecentActivity");recent.Children.Clear();foreach(var a in activity.Take(2)){var t=Text(a,10,"#969FB0");t.Margin=new Thickness(0,0,0,8);recent.Children.Add(t);}
        Get<TextBlock>("FooterStatus").Text=pools.Count(p=>p.State=="online")+" 个资源池已连接 · 独立会话";
    }
    static void RenderCards() {
        if(window==null)return;
        var target=Get<WrapPanel>("PoolCards");target.Children.Clear();
        var width=target.ActualWidth;double cardWidth=width>350?(width-24)/2:300;
        if(cardWidth<235)cardWidth=235;
        var query=Get<TextBox>("Search").Text.Trim();
        foreach(var item in pools.Where(p=>p.Name.IndexOf(query,StringComparison.OrdinalIgnoreCase)>=0||p.Host.Contains(query))) {
            var p=item;var body=new StackPanel();
            var head=new DockPanel();var badge=Text("● "+Label(p),10,StateColor(p));badge.VerticalAlignment=VerticalAlignment.Center;DockPanel.SetDock(badge,Dock.Right);head.Children.Add(badge);
            var icon=Text(p.Name.Substring(0,1),15,"#7064DD");icon.FontWeight=FontWeights.SemiBold;icon.HorizontalAlignment=HorizontalAlignment.Center;icon.VerticalAlignment=VerticalAlignment.Center;
            var ib=Box(icon,"#F0EDFF","#F0EDFF",0);ib.Width=36;ib.Height=36;ib.Margin=new Thickness(0,0,9,0);head.Children.Add(ib);
            var title=Text(p.Name,14,"#27324A");title.FontWeight=FontWeights.SemiBold;title.VerticalAlignment=VerticalAlignment.Center;head.Children.Add(title);body.Children.Add(head);
            Gap(body,15);body.Children.Add(Text(p.Host+" : "+p.Port,11,"#7C879D"));Gap(body,9);body.Children.Add(Text("◇  "+Path.GetFileName(p.Key),10,"#9BA3B2"));Gap(body,18);
            var actions=new WrapPanel();var first=Button(p.State=="online"?"进入资源池":p.State=="pending"?"查看申请":p.State=="connecting"?"连接中…":"连接资源池",delegate {selected=p;if(p.State=="online"){page="workspace";Render();}else if(p.State=="pending"){page="workspace";Render();}else Connect(p);},p.State=="pending"?"ButtonBase":"Primary");
            first.FontSize=11;first.Padding=new Thickness(13,8,13,8);first.IsEnabled=p.State!="connecting"&&!p.Deleting;actions.Children.Add(first);
            var second=Button(p.State=="online"?"断开":"连接设置",delegate {if(p.State=="online"){Disconnect(p);}else Edit(p);},"Quiet");second.FontSize=11;second.Margin=new Thickness(5,0,0,0);second.IsEnabled=!p.Deleting;actions.Children.Add(second);
            var remove=Button(p.Deleting?"正在删除…":"删除连接",delegate{ConfirmDelete(p);},"Quiet");remove.FontSize=11;remove.Foreground=Color("#B45353");remove.Margin=new Thickness(5,0,0,0);remove.IsEnabled=!p.Deleting;remove.ToolTip="删除本机保存的连接并断开该会话";System.Windows.Automation.AutomationProperties.SetAutomationId(remove,"PoolDelete_"+p.Id);actions.Children.Add(remove);body.Children.Add(actions);
            var card=Box(body,"White",selected==p?"#B9B0F0":"#E4E8F0",17);card.Width=cardWidth;card.Margin=new Thickness(0,0,10,12);card.Cursor=Cursors.Hand;card.MouseLeftButtonDown+=delegate {selected=p;RenderDetails();};target.Children.Add(card);
        }
        if(target.Children.Count==0)target.Children.Add(Text("没有匹配的资源池",12,"#8C96AB"));
    }
    static void DetailItem(Panel panel,string caption,string value) {panel.Children.Add(Text(caption,10,"#A0A8B7"));var t=Text(value,12,"#48546D");t.Margin=new Thickness(0,8,0,19);panel.Children.Add(t);}
    static void RenderDetails() {
        var panel=Get<StackPanel>("Details");panel.Children.Clear();if(selected==null)return;
        var p=selected;var t=Text(p.Name,19,"#26324A");t.FontWeight=FontWeights.SemiBold;panel.Children.Add(t);Gap(panel,9);panel.Children.Add(Text("● "+Label(p),11,StateColor(p)));Gap(panel,27);
        DetailItem(panel,"管理节点",p.Host);DetailItem(panel,"网页端口",p.Port.ToString());DetailItem(panel,"登录密钥",Path.GetFileName(p.Key));DetailItem(panel,"连接备注",p.Tag);
        var key=Button("◇  更换登录密钥",delegate {ChangeKey(p);},"ButtonBase");key.HorizontalAlignment=HorizontalAlignment.Stretch;panel.Children.Add(key);Gap(panel,9);
        var edit=Button("编辑连接",delegate {Edit(p);},"Quiet");panel.Children.Add(edit);
        if(p.State=="online"){Gap(panel,21);panel.Children.Add(Text("登录身份",10,"#A0A8B7"));Gap(panel,8);panel.Children.Add(Text(string.IsNullOrEmpty(p.Identity)?"正在验证公钥身份…":p.Identity,11,"#48546D"));Gap(panel,12);panel.Children.Add(Text("桌面通知",10,"#A0A8B7"));Gap(panel,8);panel.Children.Add(Text(p.NotificationStatus,11,"#48546D"));}
        if(p.State=="pending"){Gap(panel,20);panel.Children.Add(Text("审批通过后自动重新验证并进入资源池，无需重开客户端。",11,"#A0813E"));}
    }
    static async void Connect(Pool p){if(p.Deleting||!pools.Contains(p))return;selected=p;await ConnectionRuntime.Start(p);if(p.State=="online"||p.State=="pending"){BrowserWorkspace.Prepare(Get<Grid>("WebHost"),p);page="workspace";Log(p.Name+" 已建立连接");Render();}}
    static void ShowExistingConnection(LiveConnection connection){window.Dispatcher.Invoke(new Action(delegate{var p=(Pool)connection;var stopping=p.Stopping&&(p.Process!=null||p.Busy);selected=p;page=(p.State=="online"||p.State=="pending")&&!stopping?"workspace":"pools";Render();Notify(stopping?"相同服务器、端口和 SSH 公钥的连接正在关闭，请稍后重试。":"相同服务器、端口和 SSH 公钥已存在连接“"+p.Name+"”，已为你切换。");}));}
    static async void Disconnect(Pool p){await DisconnectAsync(p);}
    static async System.Threading.Tasks.Task DisconnectAsync(Pool p){if(p.Stopping)return;await ConnectionRuntime.Stop(p);if(selected==p)page="pools";Log(p.Name+" 已断开连接");Render();}
    static void ConfirmDelete(Pool p){
        if(p.Deleting||!pools.Contains(p))return;
        var panel=BeginDialog("删除连接","删除本机保存的“"+p.Name+"”（"+p.Host+":"+p.Port+"）？当前会话会断开。服务器上的账户、公钥权限和申请由服务端继续管理。");
        var actions=Row();actions.HorizontalAlignment=HorizontalAlignment.Right;
        var cancel=Button("取消",CloseDialog,"ButtonBase");System.Windows.Automation.AutomationProperties.SetAutomationId(cancel,"CancelDeletePool");actions.Children.Add(cancel);
        var confirm=Button("删除连接",async delegate{
            if(p.Deleting||!pools.Contains(p))return;p.Deleting=true;CloseDialog();if(selected==p)page="pools";Render();
            try{await ConnectionRuntime.Stop(p);ConnectionStore.Save(pools.Where(x=>x!=p).Cast<LiveConnection>());pools.Remove(p);if(selected==p){selected=pools.FirstOrDefault();page="pools";}Log(p.Name+" 的连接记录已删除");Notify("连接已删除。");}
            catch(Exception e){Notify("删除连接未完成："+e.Message);}
            finally{p.Deleting=false;Render();}
        },"Primary");confirm.Margin=new Thickness(10,0,0,0);System.Windows.Automation.AutomationProperties.SetAutomationId(confirm,"ConfirmDeletePool");actions.Children.Add(confirm);panel.Children.Add(actions);
    }
    static string PasswordPrompt(string message){
        #if ACCEPTANCE
        if(DesktopAcceptance.Passphrase!=null)return DesktopAcceptance.Passphrase;
        #endif
        var dialog=new Window{Owner=window,Title="SSH 私钥口令",Width=470,Height=260,ResizeMode=ResizeMode.NoResize,WindowStartupLocation=WindowStartupLocation.CenterOwner,FontFamily=window.FontFamily,Background=Color("#F5F7FB")};
        var panel=new StackPanel{Margin=new Thickness(25)};var label=Text(message,12,"#48546D");panel.Children.Add(label);Gap(panel,16);var password=new PasswordBox{Padding=new Thickness(10)};panel.Children.Add(password);Gap(panel,16);string result=null;panel.Children.Add(Button("确认",delegate{result=password.Password;dialog.DialogResult=true;},"Primary"));dialog.Content=panel;dialog.Loaded+=delegate{password.Focus();};dialog.ShowDialog();return result;
    }
    static void RenderOther() {
        var panel=Get<StackPanel>("OtherPage");panel.Children.Clear();
        if(page=="keys")foreach(var item in pools) {
            var p=item;var row=new DockPanel();var b=Button("更换密钥",delegate {ChangeKey(p);},"ButtonBase");DockPanel.SetDock(b,Dock.Right);row.Children.Add(b);var text=new StackPanel();text.Children.Add(Text(p.Name,14,"#303B53"));Gap(text,8);text.Children.Add(Text("◇  "+p.Key,11,"#8B95A8"));row.Children.Add(text);var card=Box(row,"White","#E3E8F0",20);card.Margin=new Thickness(0,0,0,12);panel.Children.Add(card);
        }
        if(page=="history")foreach(var a in activity) {var t=Text(a,12,"#68758D");var box=Box(t,"White","#E4E8F0",18);box.Margin=new Thickness(0,0,0,10);panel.Children.Add(box);}
    }
    static StackPanel BeginDialog(string title,string hint) {
        var panel=Get<StackPanel>("ModalBody");panel.Children.Clear();
        var head=new DockPanel();var close=Button("×",CloseDialog,"Quiet");close.FontSize=20;close.Padding=new Thickness(7,0,7,2);DockPanel.SetDock(close,Dock.Right);head.Children.Add(close);var h=Text(title,22,"#26324A");h.FontWeight=FontWeights.SemiBold;head.Children.Add(h);panel.Children.Add(head);Gap(panel,9);panel.Children.Add(Text(hint,11,"#939EB1"));Gap(panel,25);Get<Border>("ModalShade").Visibility=Visibility.Visible;return panel;
    }
    static void CloseDialog() {Get<Border>("ModalShade").Visibility=Visibility.Collapsed;}
    static TextBox Field(Panel panel,string caption,string value) {panel.Children.Add(Text(caption,12,"#56637D"));var box=new TextBox {Text=value,Margin=new Thickness(0,8,0,17)};panel.Children.Add(box);return box;}
    static void Browse(TextBox field){var picker=new Microsoft.Win32.OpenFileDialog{Title="选择 SSH 私钥或同名 .pub 文件",Filter="SSH 密钥|*.*",CheckFileExists=true};if(picker.ShowDialog(window)==true)field.Text=picker.FileName;}
    static ComboBox KeyField(Panel panel,string current){
        panel.Children.Add(Text("SSH 密钥路径（可选择已使用的密钥）",12,"#56637D"));
        var box=new ComboBox{IsEditable=true,IsTextSearchEnabled=false,Text=current,Padding=new Thickness(10),FontSize=13,Margin=new Thickness(0,8,0,10),MinHeight=40,ToolTip="选择历史路径，或直接输入私钥 / 同名 .pub 路径"};
        foreach(var path in pools.Select(p=>p.Key).Concat(ConnectionStore.RecentKeys()).Where(p=>!string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.OrdinalIgnoreCase))box.Items.Add(path);
        panel.Children.Add(box);return box;
    }
    static void Browse(ComboBox field){var picker=new Microsoft.Win32.OpenFileDialog{Title="选择 SSH 私钥或同名 .pub 文件",Filter="SSH 密钥|*.*",CheckFileExists=true};if(picker.ShowDialog(window)==true)field.Text=picker.FileName;}
    static void Edit(Pool existing){
        if(existing!=null&&existing.Deleting)return;
        var panel=BeginDialog(existing==null?"添加资源池":"连接设置","填写服务 IP、网页端口和自己的 SSH 密钥。");
        var host=Field(panel,"管理节点 IP / 域名",existing==null?"":existing.Host);var port=Field(panel,"网页端口",existing==null?"3100":existing.Port.ToString());
        System.Windows.Automation.AutomationProperties.SetAutomationId(host,"PoolHost");System.Windows.Automation.AutomationProperties.SetAutomationId(port,"PoolPort");
        var key=KeyField(panel,existing==null?"":existing.Key);var browse=Button("浏览…",delegate{Browse(key);},"Quiet");browse.HorizontalAlignment=HorizontalAlignment.Right;panel.Children.Add(browse);
        System.Windows.Automation.AutomationProperties.SetAutomationId(key,"PoolKey");
        var name=Field(panel,"连接名称（选填）",existing==null?"":existing.Name);var actions=Row();actions.HorizontalAlignment=HorizontalAlignment.Right;actions.Children.Add(Button("取消",CloseDialog,"ButtonBase"));
        System.Windows.Automation.AutomationProperties.SetAutomationId(name,"PoolName");
        var save=Button(existing==null?"保存并连接":"保存设置",async delegate{
            try{int number;if(!Int32.TryParse(port.Text,out number)||number<1||number>65535)throw new Exception("请输入有效的网页端口。");var identity=ConnectionStore.ResolveKey(key.Text);if(!System.Text.RegularExpressions.Regex.IsMatch(host.Text.Trim(),"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$"))throw new Exception("请输入有效的服务地址。");
                var duplicate=ConnectionRuntime.FindDuplicate(new ConnectionRecord{Host=host.Text.Trim(),Port=number,Key=identity},existing,false);if(duplicate!=null){CloseDialog();ShowExistingConnection(duplicate);return;}
                var p=existing??new Pool{Id=Guid.NewGuid().ToString("N").Substring(0,12),State="offline",Tag=""};if(existing!=null)await ConnectionRuntime.Stop(p);p.Host=host.Text.Trim();p.Port=number;p.Key=identity;p.Name=string.IsNullOrWhiteSpace(name.Text)?p.Host:name.Text.Trim();if(existing==null)pools.Add(p);selected=p;ConnectionStore.Save(AllConnections());CloseDialog();Log(p.Name+" 的连接设置已保存");page="pools";Render();if(existing==null)Connect(p);
            }catch(Exception e){Notify(e.Message);}
        },"Primary");System.Windows.Automation.AutomationProperties.SetAutomationId(save,"PoolSave");actions.Children.Add(save);Gap(panel,15);panel.Children.Add(actions);
    }
    static void ChangeKey(Pool p){
        if(p.Deleting)return;
        var panel=BeginDialog("更换登录密钥",p.Name+" · 只影响当前资源池");var field=Field(panel,"新的 SSH 密钥路径",p.Key);panel.Children.Add(Button("浏览…",delegate{Browse(field);},"ButtonBase"));Gap(panel,20);
        panel.Children.Add(Button("保存并重新登录",async delegate{try{var identity=ConnectionStore.ResolveKey(field.Text);var duplicate=ConnectionRuntime.FindDuplicate(new ConnectionRecord{Host=p.Host,Port=p.Port,Key=identity},p,false);if(duplicate!=null){CloseDialog();ShowExistingConnection(duplicate);return;}await ConnectionRuntime.Stop(p);p.Key=identity;ConnectionStore.Save(AllConnections());CloseDialog();Connect(p);}catch(Exception e){Notify(e.Message);}},"Primary"));
    }
}
