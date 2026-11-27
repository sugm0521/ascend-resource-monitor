"""Build the portable Windows desktop client with the pinned WebView2 SDK."""
from pathlib import Path
import argparse,subprocess,json,hashlib,os
D=Path(__file__).resolve().parent;CLIENT=D.parent/'client'
p=argparse.ArgumentParser();p.add_argument('--output',type=Path,default=D.parent/'desktop-build');a=p.parse_args()
out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
framework=Path(os.environ['WINDIR'])/'Microsoft.NET/Framework64/v4.0.30319';compiler=framework/'csc.exe'
helper=out/'PoolAskPass.exe';subprocess.run([str(compiler),'/nologo','/target:winexe','/optimize+',f'/out:{helper}',str(D/'AskPass.cs')],check=True)
engine=out/'engine';engine.mkdir(exist_ok=True)
for source in list(CLIENT.glob('*.ps1'))+[D/'Desktop-Driver.ps1']:
 (engine/source.name).write_bytes(source.read_text(encoding='utf-8-sig').encode('utf-8-sig'))
target=out/'资源池客户端.exe'
cmd=[str(compiler),'/nologo','/target:winexe','/main:PreviewBootstrap','/optimize+','/platform:x64',f'/out:{target}',f'/win32icon:{D/"assets/resource-pool.ico"}',f'/resource:{D/"assets/resource-pool.png"},AppIcon',f'/resource:{D/"Shell.xaml"},Shell',f'/resource:{engine/"Desktop-Driver.ps1"},DesktopDriver',f'/resource:{helper},PoolAskPass']
for n in ['System.Xaml.dll','System.Web.Extensions.dll']:cmd.append(f'/reference:{framework/n}')
for n in ['WindowsBase.dll','PresentationCore.dll','PresentationFramework.dll']:cmd.append(f'/reference:{framework/"WPF"/n}')
for n in ['Microsoft.Web.WebView2.Core.dll','Microsoft.Web.WebView2.Wpf.dll']:cmd += [f'/reference:{D/"deps"/n}',f'/resource:{D/"deps"/n},{n}']
cmd.append(f'/resource:{D/"deps/WebView2Loader.dll"},WebView2Loader.dll')
for source in CLIENT.iterdir():
 if source.is_file() and (source.suffix.lower() in ['.ps1','.cmd','.json','.cs','.js','.html'] or source.name=='known_hosts'):
  resource=engine/source.name if source.suffix.lower()=='.ps1' else source
  cmd.append(f'/resource:{resource},engine.{source.name}')
sources=['PreviewBootstrap.cs','SingleInstance.cs','DesktopPreview.cs','ConnectionRuntime.cs','BrowserWorkspace.cs','NotificationBroker.cs']
cmd += [str(D/n) for n in sources];subprocess.run(cmd,check=True)
report={'path':str(target),'bytes':target.stat().st_size,'sha256':hashlib.sha256(target.read_bytes()).hexdigest()}
(out/'release-build.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8');print(json.dumps(report,ensure_ascii=False))
