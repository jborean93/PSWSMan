using System;
using System.IO;
using System.Net.Security;
using System.Threading.Tasks;

namespace PSWSMan.Authentication.Tests;

/// <summary>The in memory TLS stream CredSSP runs its handshake over.</summary>
public class TlsTests
{
    [Test]
    public async Task DisposeEndsAnUnansweredHandshake()
    {
        // What happens when the server refuses CredSSP, the client hello is never answered and the handshake thread
        // waits for data until the context is disposed.
        TlsBIOStream bio = new();
        SslStream ssl = new(bio);
        Task handshake = Task.Run(() => ssl.AuthenticateAsClient("acceptor.test"));
        byte[] clientHello = bio.ServerRead();
        await Assert.That(clientHello.Length).IsGreaterThan(0);
        await Assert.That(handshake.IsCompleted).IsFalse();

        ssl.Dispose();

        await Assert.That(async () => await handshake.WaitAsync(TimeSpan.FromSeconds(30))).Throws<IOException>();
    }

    [Test]
    public async Task ReadReturnsQueuedDataThenEndsOnceDisposed()
    {
        TlsBIOStream bio = new();
        bio.ServerWrite([1, 2, 3]);
        bio.Dispose();
        bio.Dispose();

        byte[] buffer = new byte[8];
        await Assert.That(bio.Read(buffer, 0, buffer.Length)).IsEqualTo(3);
        await Assert.That(bio.Read(buffer, 0, buffer.Length)).IsEqualTo(0);
    }
}
