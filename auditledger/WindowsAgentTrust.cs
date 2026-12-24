using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

public static class WindowsAgentTrust {
    private const int IoTimeoutMilliseconds = 45000;

    public static void Configure(string file) {
        Configure(new X509Certificate2(file));
    }

    public static void Configure(byte[] certificate) {
        Configure(new X509Certificate2(certificate));
    }

    private static void Configure(X509Certificate2 ca) {
        ServicePointManager.ServerCertificateValidationCallback = (sender, certificate, chain, errors) => {
            if (certificate == null || (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != 0)
                return false;
            using (var presented = new X509Certificate2(certificate))
            using (var candidate = new X509Chain()) {
                candidate.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
                candidate.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                candidate.ChainPolicy.ApplicationPolicy.Add(new System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.1"));
                candidate.ChainPolicy.ExtraStore.Add(ca);
                return candidate.Build(presented) &&
                    ca.Thumbprint == candidate.ChainElements[candidate.ChainElements.Count - 1].Certificate.Thumbprint;
            }
        };
    }

    // Фиксированный запрос с префиксом длины через отдельное TLS-соединение.
    public static string Exchange(string host, int port, string request, byte[] snapshot) {
        IPAddress address;
        using (var connection = IPAddress.TryParse(host, out address)
            ? new TcpClient(address.AddressFamily)
            : new TcpClient()) {
            var pending = connection.BeginConnect(host, port, null, null);
            using (var wait = pending.AsyncWaitHandle) {
                if (!wait.WaitOne(10000))
                    throw new TimeoutException("The agent TLS port did not respond.");
            }
            connection.EndConnect(pending);
            using (var stream = new SslStream(connection.GetStream(), false,
                ServicePointManager.ServerCertificateValidationCallback)) {
                stream.ReadTimeout = IoTimeoutMilliseconds;
                stream.WriteTimeout = IoTimeoutMilliseconds;
                stream.AuthenticateAsClient(host, null, SslProtocols.Tls12, false);
                byte[] header = Encoding.UTF8.GetBytes(request);
                byte[] length = BitConverter.GetBytes(IPAddress.HostToNetworkOrder(header.Length));
                stream.Write(length, 0, length.Length);
                stream.Write(header, 0, header.Length);
                if (snapshot != null)
                    stream.Write(snapshot, 0, snapshot.Length);
                var replyClock = Stopwatch.StartNew();
                int size = IPAddress.NetworkToHostOrder(BitConverter.ToInt32(
                    ReadExact(stream, 4, replyClock, IoTimeoutMilliseconds), 0));
                if (size < 1 || size > 131072)
                    throw new IOException("Invalid agent TLS response size.");
                return Encoding.UTF8.GetString(ReadExact(stream, size, replyClock, IoTimeoutMilliseconds));
            }
        }
    }

    private static byte[] ReadExact(Stream stream, int size, Stopwatch clock, int timeoutMilliseconds) {
        var result = new byte[size];
        for (int offset = 0; offset < size;) {
            long remaining = timeoutMilliseconds - clock.ElapsedMilliseconds;
            if (remaining <= 0)
                throw new TimeoutException("Timed out reading the agent TLS response.");
            stream.ReadTimeout = (int)remaining;
            int read = stream.Read(result, offset, size - offset);
            if (read == 0)
                throw new EndOfStreamException("Incomplete agent TLS response.");
            offset += read;
        }
        return result;
    }
}
