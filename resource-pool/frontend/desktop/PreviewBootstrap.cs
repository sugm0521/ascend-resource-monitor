using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows;

public static class PreviewBootstrap {
    public static readonly string DataRoot=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"ResourcePoolDesktop","runtime-1");
    [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr LoadLibrary(string path);
    public static byte[] Resource(string name) {using(var s=Assembly.GetExecutingAssembly().GetManifestResourceStream(name)){if(s==null)throw new FileNotFoundException(name);using(var m=new MemoryStream()){s.CopyTo(m);return m.ToArray();}}}
    [STAThread] public static void Main() {
        using(var instance=new SingleInstance()){
        if(!instance.IsPrimary)return;
        try {
            AppDomain.CurrentDomain.AssemblyResolve+=delegate(object sender,ResolveEventArgs e){var n=new AssemblyName(e.Name).Name;if(n=="Microsoft.Web.WebView2.Core"||n=="Microsoft.Web.WebView2.Wpf")return Assembly.Load(Resource(n+".dll"));return null;};
            Directory.CreateDirectory(DataRoot);
            var loader=Path.Combine(DataRoot,"WebView2Loader-1.0.3537.50.dll");
            if(!File.Exists(loader))File.WriteAllBytes(loader,Resource("WebView2Loader.dll"));
            // The SDK looks up this exact module name; place it beside its private copy.
            var native=Path.Combine(DataRoot,"WebView2Loader.dll");if(!File.Exists(native))File.Copy(loader,native);
            if(LoadLibrary(native)==IntPtr.Zero)throw new InvalidOperationException("WebView2Loader could not be loaded.");
            File.WriteAllBytes(Path.Combine(DataRoot,"PoolAskPass.exe"),Resource("PoolAskPass"));
            DesktopPreview.Main();
        }catch(Exception e){File.WriteAllText(Path.Combine(DataRoot,"startup-error.txt"),e.ToString());MessageBox.Show("客户端启动失败："+e.Message,"资源池客户端");}
        }
    }
}
