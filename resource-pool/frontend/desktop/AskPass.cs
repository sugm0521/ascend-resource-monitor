using System;
using System.IO;
using System.IO.Pipes;
using System.Text;
public class AskPass {
    [STAThread] public static int Main(string[] args) {
        try {
            using(var pipe=new NamedPipeClientStream(".",Environment.GetEnvironmentVariable("POOL_PROMPT_PIPE"),PipeDirection.InOut)) {
                pipe.Connect(120000);var writer=new BinaryWriter(pipe,Encoding.UTF8);var reader=new BinaryReader(pipe,Encoding.UTF8);
                writer.Write(Environment.GetEnvironmentVariable("POOL_PROMPT_TOKEN"));writer.Write(args.Length>0?args[0]:"SSH 私钥口令");writer.Flush();
                var answer=reader.ReadString();if(answer=="\0")return 1;
                using(var stdout=new StreamWriter(Console.OpenStandardOutput(),new UTF8Encoding(false))){stdout.WriteLine(answer);}
                return 0;
            }
        }catch{return 1;}
    }
}
