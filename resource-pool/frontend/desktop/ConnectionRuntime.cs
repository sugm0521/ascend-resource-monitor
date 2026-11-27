using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Runtime.InteropServices;

public class ConnectionRecord {public string Id,Name,Host,Key,Tag;public int Port=3100;}
public class LiveConnection:ConnectionRecord {
    public string State="offline",Error="",Identity="",CurrentUrl="",Origin="",Secret="",DirectoryPath="",TargetIdentity="",NotificationStatus="未连接";
    public int BridgePort;public Process Process;public ProcessJob Job;public bool Stopping,Busy;
}
public static class ConnectionStore {
    public static readonly JavaScriptSerializer Json=new JavaScriptSerializer();
    public static string Root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"ResourcePoolDesktop");
    public static string Quote(string value){if(value.IndexOfAny(new[]{'"','\r','\n'})>=0)throw new Exception("输入含不支持的字符。");return "\""+value+"\"";}
    public static T Read<T>(string path){return Json.Deserialize<T>(File.ReadAllText(path,Encoding.UTF8).TrimStart('\uFEFF'));}
    public static void Save(IEnumerable<LiveConnection> connections){
        Directory.CreateDirectory(Root);var list=connections.Select(p=>new ConnectionRecord{Id=p.Id,Name=p.Name,Host=p.Host,Key=p.Key,Port=p.Port,Tag=p.Tag}).ToArray();
        var path=Path.Combine(Root,"connections.json");var tmp=path+"."+Guid.NewGuid().ToString("N");File.WriteAllText(tmp,Json.Serialize(list),new UTF8Encoding(false));if(File.Exists(path))File.Replace(tmp,path,null);else File.Move(tmp,path);
        var keys=RecentKeys().Concat(list.Select(p=>p.Key)).Where(p=>!string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var keyFile=Path.Combine(Root,"recent-keys.json");tmp=keyFile+"."+Guid.NewGuid().ToString("N");File.WriteAllText(tmp,Json.Serialize(keys),new UTF8Encoding(false));if(File.Exists(keyFile))File.Replace(tmp,keyFile,null);else File.Move(tmp,keyFile);
    }
    public static IEnumerable<string> RecentKeys(){
        var keys=new List<string>();var file=Path.Combine(Root,"recent-keys.json");try{if(File.Exists(file))keys.AddRange(Read<List<string>>(file));}catch{}
        var old=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"AscendMonitor","profiles");
        if(Directory.Exists(old))foreach(var source in Directory.GetFiles(old,"*.json")){try{var value=Read<Dictionary<string,object>>(source);if(value.ContainsKey("identity")&&value["identity"] is string)keys.Add((string)value["identity"]);}catch{}}
        return keys.Where(p=>!string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }
    public static List<ConnectionRecord> Load(){var file=Path.Combine(Root,"connections.json");return File.Exists(file)?Read<List<ConnectionRecord>>(file):new List<ConnectionRecord>();}
    public static async Task<string> Command(string executable,string args){
        var si=new ProcessStartInfo(executable,args){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true,StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8};
        using(var p=Process.Start(si)){var output=p.StandardOutput.ReadToEndAsync();var error=p.StandardError.ReadToEndAsync();await Task.Run(()=>{if(!p.WaitForExit(25000)){p.Kill();throw new Exception("连接检查超时。");}});var text=await output;await error;if(p.ExitCode!=0)throw new Exception("无法完成 SSH 检查，请确认网络、OpenSSH 和密钥路径。");return text;}
    }
    public static string ResolveKey(string input){
        var path=Environment.ExpandEnvironmentVariables(input.Trim().Trim('"','\''));if(path.StartsWith("~\\")||path.StartsWith("~/"))path=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),path.Substring(2));
        if(path.EndsWith(".pub",StringComparison.OrdinalIgnoreCase))path=path.Substring(0,path.Length-4);
        if(!File.Exists(path)||!File.Exists(path+".pub"))throw new Exception("请选择已有私钥，或有同名私钥的 .pub 文件。");return Path.GetFullPath(path);
    }
    public static string ConnectionIdentity(ConnectionRecord record){
        var host=(record.Host??"").Trim().TrimEnd('.');IPAddress address;
        host=IPAddress.TryParse(host,out address)?address.ToString():host.ToLowerInvariant();
        var path=ResolveKey(record.Key);var text=File.ReadAllText(path+".pub",Encoding.UTF8).Trim().TrimStart('\uFEFF');
        var fields=text.Split((char[])null,StringSplitOptions.RemoveEmptyEntries);
        if(fields.Length<2)throw new Exception("SSH 公钥内容无效，请确认同名 .pub 文件包含 OpenSSH 公钥。");
        byte[] blob;try{blob=Convert.FromBase64String(fields[1]);}catch(FormatException){throw new Exception("SSH 公钥内容无效，请确认同名 .pub 文件包含 OpenSSH 公钥。");}
        using(var hash=SHA256.Create())return host+"|"+record.Port+"|"+fields[0]+"|"+Convert.ToBase64String(hash.ComputeHash(blob));
    }
}
public static class ConnectionRuntime {
    static SemaphoreSlim startGate=new SemaphoreSlim(1,1);
    public static Action<LiveConnection> Changed;
    public static Action<LiveConnection> DuplicateFound;
    public static Func<string,string> Prompt;
    public static Window Owner;
    public static LiveConnection FindDuplicate(ConnectionRecord candidate,LiveConnection except,bool activeOnly){
        var target=ConnectionStore.ConnectionIdentity(candidate);
        foreach(var other in DesktopPreview.AllConnections()){
            if(other==except)continue;
            // Only the gate holder reserves TargetIdentity; queued starts cannot displace it.
            if(activeOnly&&string.IsNullOrEmpty(other.TargetIdentity))continue;
            string identity;
            try{identity=string.IsNullOrEmpty(other.TargetIdentity)?ConnectionStore.ConnectionIdentity(other):other.TargetIdentity;}catch{continue;}
            if(identity==target)return other;
        }
        return null;
    }
    public static async Task Start(LiveConnection p){
        if(p.Busy||p.Process!=null)return;p.Busy=true;p.Stopping=false;p.Error="";p.State="connecting";Changed(p);
        await startGate.WaitAsync();
        try {
            if(p.Stopping)return;
            p.Key=ConnectionStore.ResolveKey(p.Key);
            var duplicate=FindDuplicate(p,p,true);
            if(duplicate!=null){p.State="offline";p.Error="相同服务器、端口和 SSH 公钥已有连接。";Changed(p);if(DuplicateFound!=null)DuplicateFound(duplicate);return;}
            p.TargetIdentity=ConnectionStore.ConnectionIdentity(p);
            p.DirectoryPath=Path.Combine(ConnectionStore.Root,"p",p.Id);Directory.CreateDirectory(p.DirectoryPath);
            foreach(var name in System.Reflection.Assembly.GetExecutingAssembly().GetManifestResourceNames().Where(n=>n.StartsWith("engine."))){var target=Path.Combine(p.DirectoryPath,name.Substring(7));if(name=="engine.known_hosts"&&File.Exists(target))continue;File.WriteAllBytes(target,PreviewBootstrap.Resource(name));}
            File.WriteAllBytes(Path.Combine(p.DirectoryPath,"Desktop-Driver.ps1"),PreviewBootstrap.Resource("DesktopDriver"));
            var ready=Path.Combine(p.DirectoryPath,"ready.json");if(File.Exists(ready))File.Delete(ready);
            var errorPath=Path.Combine(p.DirectoryPath,"desktop-error.txt");if(File.Exists(errorPath))File.Delete(errorPath);
            await VerifyHost(p);
            if(p.Stopping)return;
            var pipe="ResourcePool-"+Guid.NewGuid().ToString("N");var token=Guid.NewGuid().ToString("N")+Guid.NewGuid().ToString("N");
            StartPrompts(p,pipe,token);
            var si=new ProcessStartInfo("powershell.exe","-NoProfile -ExecutionPolicy Bypass -File "+ConnectionStore.Quote(Path.Combine(p.DirectoryPath,"Desktop-Driver.ps1"))+" -ManagementHost "+ConnectionStore.Quote(p.Host)+" -WebPort "+p.Port+" -IdentityFile "+ConnectionStore.Quote(p.Key)+" -ReadyFile "+ConnectionStore.Quote(ready)){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true,StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8};
            si.EnvironmentVariables["LOCALAPPDATA"]=Path.Combine(p.DirectoryPath,"appdata");
            si.EnvironmentVariables["SSH_ASKPASS"]=Path.Combine(PreviewBootstrap.DataRoot,"PoolAskPass.exe");si.EnvironmentVariables["SSH_ASKPASS_REQUIRE"]="force";si.EnvironmentVariables["DISPLAY"]="resource-pool";si.EnvironmentVariables["POOL_PROMPT_PIPE"]=pipe;si.EnvironmentVariables["POOL_PROMPT_TOKEN"]=token;
            p.Process=Process.Start(si);p.Job=new ProcessJob(p.Process);p.Process.BeginOutputReadLine();p.Process.BeginErrorReadLine();
            var end=DateTime.UtcNow.AddMinutes(4);
            while(!File.Exists(ready)){
                if(p.Stopping)throw new OperationCanceledException("连接已取消。");
                if(p.Process.HasExited)throw new Exception(File.Exists(errorPath)?File.ReadAllText(errorPath,Encoding.UTF8):"连接失败，请核对网络、密钥及口令。");
                if(DateTime.UtcNow>end)throw new Exception("等待连接超时，请重新连接。");await Task.Delay(200);
            }
            UpdateReady(p);ConnectionStore.Save(DesktopPreview.AllConnections());Changed(p);
        }catch(Exception ex){p.Error=ex.Message;p.State="error";Kill(p);Changed(p);}
        finally{p.Busy=false;startGate.Release();}
    }
    static async Task VerifyHost(LiveConnection p){
        if(!System.Text.RegularExpressions.Regex.IsMatch(p.Host,"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$"))throw new Exception("管理节点地址无效。");
        var file=Path.Combine(p.DirectoryPath,"known_hosts");
        var user=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),".ssh","known_hosts");
        foreach(var candidate in new[]{file,user}){if(!File.Exists(candidate))continue;try{var lines=await ConnectionStore.Command("ssh-keygen.exe","-F "+ConnectionStore.Quote(p.Host)+" -f "+ConnectionStore.Quote(candidate));var trusted=String.Join(Environment.NewLine,lines.Split('\n').Where(x=>x.Trim().Length>0&&!x.StartsWith("#")));if(trusted.Length>0){File.WriteAllText(file,trusted+Environment.NewLine,Encoding.ASCII);return;}}catch{}}
        var scanned=await ConnectionStore.Command("ssh-keyscan.exe","-T 5 -t ed25519,ecdsa,rsa "+ConnectionStore.Quote(p.Host));if(string.IsNullOrWhiteSpace(scanned))throw new Exception("无法获取服务器 SSH 主机身份。");File.WriteAllText(file+".candidate",scanned,Encoding.ASCII);
        var fingerprints=await ConnectionStore.Command("ssh-keygen.exe","-lf "+ConnectionStore.Quote(file+".candidate"));
        if(MessageBox.Show(Owner,"首次连接 "+p.Host+"\n\n"+fingerprints+"\n请与服务器所有者核对以上主机指纹。确认一致后继续。","核对服务器身份",MessageBoxButton.OKCancel,MessageBoxImage.Information)!=MessageBoxResult.OK)throw new Exception("未确认服务器身份，连接已取消。");
        File.Copy(file+".candidate",file,true);File.Delete(file+".candidate");
    }
    static void StartPrompts(LiveConnection p,string pipe,string token){
        Task.Run(()=>{while(!p.Stopping){
            var security=new PipeSecurity();security.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User,PipeAccessRights.FullControl,AccessControlType.Allow));
            using(var server=new NamedPipeServerStream(pipe,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous,4096,4096,security)){
                var wait=server.BeginWaitForConnection(null,null);while(!wait.AsyncWaitHandle.WaitOne(250)){if(p.Stopping)return;}server.EndWaitForConnection(wait);
                try{var reader=new BinaryReader(server,Encoding.UTF8);var writer=new BinaryWriter(server,Encoding.UTF8);if(reader.ReadString()!=token)continue;var message=reader.ReadString();if(message.Length>4000)continue;var answer=Owner.Dispatcher.Invoke(new Func<string>(()=>Prompt(p.Name+"\n"+message)));writer.Write(answer??"\0");writer.Flush();}catch{}
            }
        }});
    }
    public static void UpdateReady(LiveConnection p){
        if(p.Process==null||p.Stopping)return;
        var data=ConnectionStore.Read<Dictionary<string,object>>(Path.Combine(p.DirectoryPath,"ready.json"));
        if(Convert.ToInt32(data["pid"])!=p.Process.Id)throw new Exception("客户端状态与当前进程不匹配。");
        p.CurrentUrl=(string)data["url"];p.Origin=(string)data["origin"];p.BridgePort=Convert.ToInt32(data["bridge_port"]);p.Secret=(string)data["secret"];p.State=(string)data["phase"]=="application"?"pending":"online";
    }
    public static async Task<Dictionary<string,object>> Rpc(LiveConnection p,string action,object value){
        var req=(HttpWebRequest)WebRequest.Create("http://127.0.0.1:"+p.BridgePort+"/api/"+action);req.Proxy=null;req.Method="POST";req.ContentType="application/json";req.Headers["Origin"]=p.Origin;req.Headers["X-A5-Client"]=p.Secret;req.Timeout=10000;
        var bytes=Encoding.UTF8.GetBytes(ConnectionStore.Json.Serialize(value));using(var s=await req.GetRequestStreamAsync()){await s.WriteAsync(bytes,0,bytes.Length);}using(var r=await req.GetResponseAsync())using(var reader=new StreamReader(r.GetResponseStream()))return ConnectionStore.Json.Deserialize<Dictionary<string,object>>(await reader.ReadToEndAsync());
    }
    public static async Task Stop(LiveConnection p){p.Stopping=true;await BrowserWorkspace.Remove(p);try{if(p.Process!=null&&!p.Process.HasExited&&!string.IsNullOrEmpty(p.Secret)){var logout=Rpc(p,"logout",new{});await Task.WhenAny(logout,Task.Delay(3500));}}catch{}Kill(p);p.State="offline";p.Identity="";p.CurrentUrl="";Changed(p);}
    static void Kill(LiveConnection p){p.Stopping=true;if(p.Job!=null){p.Job.Dispose();p.Job=null;}if(p.Process!=null){try{if(!p.Process.HasExited)p.Process.Kill();}catch{}p.Process.Dispose();p.Process=null;}p.TargetIdentity="";}
}
public sealed class ProcessJob:IDisposable {
    [DllImport("kernel32",CharSet=CharSet.Unicode)]static extern IntPtr CreateJobObject(IntPtr attributes,string name);
    [DllImport("kernel32")]static extern bool SetInformationJobObject(IntPtr job,int info,IntPtr data,uint length);
    [DllImport("kernel32")]static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
    [DllImport("kernel32")]static extern bool CloseHandle(IntPtr handle);
    [StructLayout(LayoutKind.Sequential)]struct Basic{public long ProcessTime,JobTime;public uint Flags;public UIntPtr Min,Max;public uint Active;public UIntPtr Affinity;public uint Priority,Scheduling;}
    [StructLayout(LayoutKind.Sequential)]struct Io{public ulong ReadOps,WriteOps,OtherOps,ReadBytes,WriteBytes,OtherBytes;}
    [StructLayout(LayoutKind.Sequential)]struct Extended{public Basic Basic;public Io Io;public UIntPtr ProcessMemory,JobMemory,PeakProcess,PeakJob;}
    IntPtr handle;
    public ProcessJob(Process process){handle=CreateJobObject(IntPtr.Zero,null);var value=new Extended();value.Basic.Flags=0x2000;var size=Marshal.SizeOf(value);var ptr=Marshal.AllocHGlobal(size);try{Marshal.StructureToPtr(value,ptr,false);if(handle==IntPtr.Zero||!SetInformationJobObject(handle,9,ptr,(uint)size)||!AssignProcessToJobObject(handle,process.Handle))throw new Exception("无法建立独立的连接进程管理。");}finally{Marshal.FreeHGlobal(ptr);}}
    public void Dispose(){if(handle!=IntPtr.Zero){CloseHandle(handle);handle=IntPtr.Zero;}}
}
