using System;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Collections.Generic;

public sealed class A5BridgeRequest {
    public string Method, Path, Body;
    public Dictionary<string,string> Headers = new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
}
public static class A5BridgeHttp {
    public static A5BridgeRequest Read(TcpClient client) {
        client.ReceiveTimeout = 4000; client.SendTimeout = 4000;
        NetworkStream stream = client.GetStream();
        MemoryStream header = new MemoryStream();
        int state = 0;
        while (state != 4) {
            int next = stream.ReadByte();
            if (next < 0 || header.Length >= 16384) throw new IOException("Invalid HTTP header");
            header.WriteByte((byte)next);
            if (state == 0 && next == 13) state = 1;
            else if (state == 1 && next == 10) state = 2;
            else if (state == 2 && next == 13) state = 3;
            else if (state == 3 && next == 10) state = 4;
            else state = next == 13 ? 1 : 0;
        }
        string[] lines = Encoding.ASCII.GetString(header.ToArray()).Split(new string[]{"\r\n"},StringSplitOptions.None);
        string[] first = lines[0].Split(' ');
        if (first.Length != 3 || first[2] != "HTTP/1.1" || !first[1].StartsWith("/")) throw new IOException("Invalid request line");
        A5BridgeRequest request = new A5BridgeRequest(); request.Method = first[0]; request.Path = first[1];
        for(int i=1;i<lines.Length && lines[i].Length>0;i++) {
            int colon = lines[i].IndexOf(':');
            if(colon<1 || Char.IsWhiteSpace(lines[i][0])) throw new IOException("Invalid header");
            string key = lines[i].Substring(0,colon), value = lines[i].Substring(colon+1).Trim();
            if(request.Headers.ContainsKey(key)) throw new IOException("Duplicate header");
            request.Headers.Add(key,value);
        }
        if(request.Headers.ContainsKey("Transfer-Encoding")) throw new IOException("Unsupported framing");
        int size = 0;
        if(request.Headers.ContainsKey("Content-Length") && (!Int32.TryParse(request.Headers["Content-Length"],out size) || size<0 || size>65536)) throw new IOException("Invalid body size");
        byte[] body = new byte[size]; int done = 0;
        while(done<size) { int count=stream.Read(body,done,size-done); if(count==0) throw new IOException("Incomplete body"); done+=count; }
        request.Body = new UTF8Encoding(false,true).GetString(body);
        return request;
    }
    public static void Reply(TcpClient client, int status, string json, string origin) {
        ReplyContent(client, status, json, origin, "application/json; charset=utf-8");
    }
    public static void ReplyContent(TcpClient client, int status, string json, string origin, string contentType) {
        byte[] body = new UTF8Encoding(false).GetBytes(json);
        string cors = String.IsNullOrEmpty(origin) ? "" : "Access-Control-Allow-Origin: "+origin+"\r\nVary: Origin\r\nAccess-Control-Allow-Methods: POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, X-A5-Client\r\n";
        byte[] header = Encoding.ASCII.GetBytes("HTTP/1.1 "+status+" Result\r\nContent-Type: "+contentType+"\r\nContent-Length: "+body.Length+"\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'\r\nConnection: close\r\n"+cors+"\r\n");
        NetworkStream stream=client.GetStream(); stream.Write(header,0,header.Length); stream.Write(body,0,body.Length); stream.Flush();
    }
    public static bool EqualSecret(string first, string second) {
        if(first == null || second == null || first.Length != second.Length) return false;
        int difference=0; for(int i=0;i<first.Length;i++) difference |= first[i]^second[i]; return difference==0;
    }
}
