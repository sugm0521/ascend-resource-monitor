using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using System.Windows;
using System.Windows.Interop;

public sealed class SingleInstance:IDisposable {
    static SingleInstance current;
    readonly Mutex mutex;
    readonly EventWaitHandle activation;
    readonly string pidFile;
    RegisteredWaitHandle registration;
    bool disposed;
    public readonly bool IsPrimary;
    [DllImport("user32.dll")]static extern bool AllowSetForegroundWindow(int processId);
    [DllImport("user32.dll")]static extern bool SetForegroundWindow(IntPtr handle);

    public SingleInstance(){
        var name="Local\\ResourcePoolDesktop.Client."+WindowsIdentity.GetCurrent().User.Value;
        activation=new EventWaitHandle(false,EventResetMode.AutoReset,name+".Activate");
        mutex=new Mutex(false,name);
        try{IsPrimary=mutex.WaitOne(0);}catch(AbandonedMutexException){IsPrimary=true;}
        var folder=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"ResourcePoolDesktop");
        pidFile=Path.Combine(folder,"desktop.instance.pid");
        if(IsPrimary){Directory.CreateDirectory(folder);File.WriteAllText(pidFile,Process.GetCurrentProcess().Id.ToString(CultureInfo.InvariantCulture));current=this;}
        else{try{int pid;if(Int32.TryParse(File.ReadAllText(pidFile),out pid))AllowSetForegroundWindow(pid);}catch{}activation.Set();}
    }

    public static void Bind(Window window){
        var instance=current;if(instance==null||!instance.IsPrimary)return;
        window.Loaded+=delegate {
            instance.registration=ThreadPool.RegisterWaitForSingleObject(instance.activation,delegate {
                if(window.Dispatcher.HasShutdownStarted)return;
                try{window.Dispatcher.BeginInvoke(new Action(delegate {
                    if(!window.IsLoaded||window.Dispatcher.HasShutdownStarted)return;
                    if(window.WindowState==WindowState.Minimized)window.WindowState=WindowState.Normal;
                    window.Activate();SetForegroundWindow(new WindowInteropHelper(window).Handle);
                }));}catch(InvalidOperationException){}
            },null,Timeout.Infinite,false);
        };
        window.Closed+=delegate {if(instance.registration!=null){instance.registration.Unregister(null);instance.registration=null;}};
    }

    public void Dispose(){
        if(disposed)return;disposed=true;
        if(registration!=null)registration.Unregister(null);
        if(IsPrimary){try{File.Delete(pidFile);}catch{}current=null;mutex.ReleaseMutex();}
        activation.Dispose();mutex.Dispose();
    }
}
