$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

public static class RustShareTls
{
    private const int HandshakeTimeout = 8000;

    public static void Run()
    {
        // The Rust parent keeps its end of stdin open for our lifetime.
        var watcher = new Thread(() => {
            Console.OpenStandardInput().ReadByte();
            Environment.Exit(0);
        });
        watcher.IsBackground = true;
        watcher.Start();

        int bridgePort = int.Parse(Setting("BRIDGE_PORT"));
        byte[] bridgeKey = FromHex(Setting("BRIDGE_KEY"));
        if (Setting("MODE") == "relay")
            Serve(bridgePort, bridgeKey);
        else
            Connect(bridgePort, bridgeKey);
    }

    private static string Setting(string key)
    {
        return Environment.GetEnvironmentVariable("RUSTSHARE_TLS_" + key);
    }

    private static void Connect(int bridgePort, byte[] bridgeKey)
    {
        string host = Setting("HOST");
        int port = int.Parse(Setting("PORT"));
        string pin = Setting("PIN");
        RemoteCertificateValidationCallback validate = null;
        if (!String.IsNullOrEmpty(pin))
        {
            byte[] expected = FromHex(pin);
            validate = (sender, certificate, chain, errors) => ValidPin(certificate, expected);
        }

        using (var remote = new TcpClient())
        {
            IAsyncResult pending = remote.BeginConnect(host, port, null, null);
            using (pending.AsyncWaitHandle)
            {
                if (!pending.AsyncWaitHandle.WaitOne(HandshakeTimeout))
                    throw new IOException("Connection to the TLS relay timed out.");
                remote.EndConnect(pending);
            }
            using (var secure = SecureStream(remote, validate))
            {
                secure.AuthenticateAsClient(host, null, SslProtocols.Tls12, validate == null);
                Forward(secure, bridgePort, bridgeKey);
            }
        }
    }

    private static void Serve(int bridgePort, byte[] bridgeKey)
    {
        string password = Environment.GetEnvironmentVariable("RUSTSHARE_PFX_PASSWORD");
        // Windows Schannel needs an OS-backed key for SslStream server credentials.
        using (var certificate = new X509Certificate2(Setting("PFX"), password, X509KeyStorageFlags.UserKeySet))
        using (var slots = new SemaphoreSlim(64))
        {
            if (!certificate.HasPrivateKey)
                throw new IOException("The relay PFX must contain its private key.");
            var listener = new TcpListener(IPAddress.Parse(Setting("BIND")), int.Parse(Setting("PORT")));
            listener.Start();
            using (var sha = SHA256.Create())
                Console.Error.WriteLine("TLS relay ready at {0}. Certificate SHA-256: {1}",
                    listener.LocalEndpoint, BitConverter.ToString(sha.ComputeHash(certificate.RawData)).Replace("-", "").ToLowerInvariant());

            while (true)
            {
                TcpClient remote = listener.AcceptTcpClient();
                if (!slots.Wait(0))
                {
                    remote.Close();
                    continue;
                }

                Task.Run(() => {
                    try
                    {
                        using (remote)
                        using (var secure = SecureStream(remote, null))
                        {
                            secure.AuthenticateAsServer(certificate, false, SslProtocols.Tls12, false);
                            Forward(secure, bridgePort, bridgeKey);
                        }
                    }
                    catch (IOException) { }
                    catch (AuthenticationException) { }
                    catch (SocketException) { }
                    finally { slots.Release(); }
                });
            }
        }
    }

    private static SslStream SecureStream(TcpClient client, RemoteCertificateValidationCallback validate)
    {
        client.NoDelay = true;
        client.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
        var secure = new SslStream(client.GetStream(), false, validate);
        secure.ReadTimeout = HandshakeTimeout;
        secure.WriteTimeout = HandshakeTimeout;
        return secure;
    }

    private static void Forward(SslStream secure, int bridgePort, byte[] bridgeKey)
    {
        using (var bridge = new TcpClient(AddressFamily.InterNetwork))
        {
            bridge.NoDelay = true;
            bridge.Connect(IPAddress.Loopback, bridgePort);
            NetworkStream local = bridge.GetStream();
            local.Write(bridgeKey, 0, bridgeKey.Length);

            secure.ReadTimeout = Timeout.Infinite;
            secure.WriteTimeout = Timeout.Infinite;
            Task[] copies = { local.CopyToAsync(secure), secure.CopyToAsync(local) };
            copies[Task.WaitAny(copies)].GetAwaiter().GetResult();
        }
    }

    private static bool ValidPin(X509Certificate certificate, byte[] expected)
    {
        if (certificate == null) return false;
        using (var cert = new X509Certificate2(certificate))
        using (var sha = SHA256.Create())
        {
            DateTime now = DateTime.UtcNow;
            if (now < cert.NotBefore.ToUniversalTime() || now > cert.NotAfter.ToUniversalTime()) return false;
            byte[] actual = sha.ComputeHash(cert.RawData);
            int difference = actual.Length ^ expected.Length;
            if (difference != 0) return false;
            for (int i = 0; i < actual.Length; i++) difference |= actual[i] ^ expected[i];
            return difference == 0;
        }
    }

    private static byte[] FromHex(string value)
    {
        byte[] bytes = new byte[value.Length / 2];
        for (int index = 0; index < bytes.Length; index++)
            bytes[index] = Convert.ToByte(value.Substring(index * 2, 2), 16);
        return bytes;
    }
}
'@

try {
    [RustShareTls]::Run()
} catch {
    [Console]::Error.WriteLine("RustShare TLS: " + $_.Exception.GetBaseException().Message)
    exit 1
}
