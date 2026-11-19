using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Ntm.Service.Ipc;

namespace Ntm.Ipc.SecurityTests.Unit;

public class PipeInstanceFactoryTests
{
    private const uint FileFlagFirstPipeInstance = 0x00080000;
    private const uint FileFlagOverlapped = 0x40000000;
    private const uint PipeAccessDuplex = 0x3;
    private const uint PipeRejectRemoteClients = 0x8;
    private const int ErrorAccessDenied = 5;

    private static PipeSecurity Security() => PipeSecurityFactory.Create(WindowsIdentity.GetCurrent().User!);

    private static string TestName() => $"CompanyX.NetworkTrafficManager.test.{Guid.NewGuid():N}";

    private static PipeInstanceFactory Capturing(string name, List<CreatePipeArgs> calls, PipeSecurity? security = null) =>
        new(name, security ?? Security(), 10, args =>
        {
            calls.Add(args);
            Marshal.SetLastPInvokeError(ErrorAccessDenied);
            return new SafePipeHandle();
        });

    [Fact]
    public void Create_EveryCall_RejectRemoteOverlappedDuplexByteWait()
    {
        var calls = new List<CreatePipeArgs>();
        var factory = Capturing("p", calls);

        Assert.Throws<Win32Exception>(() => factory.Create(true));
        Assert.Throws<Win32Exception>(() => factory.Create(false));

        Assert.Equal(2, calls.Count);
        Assert.All(calls, c =>
        {
            // PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT are all 0
            Assert.Equal(PipeRejectRemoteClients, c.PipeMode);
            Assert.Equal(PipeAccessDuplex | FileFlagOverlapped, c.OpenMode & ~FileFlagFirstPipeInstance);
        });
    }

    [Fact]
    public void Create_FirstFlag_OnlyWhenFirstInstance()
    {
        var calls = new List<CreatePipeArgs>();
        var factory = Capturing("p", calls);

        Assert.Throws<Win32Exception>(() => factory.Create(true));
        Assert.Throws<Win32Exception>(() => factory.Create(false));
        Assert.Throws<Win32Exception>(() => factory.Create(false));

        Assert.NotEqual(0u, calls[0].OpenMode & FileFlagFirstPipeInstance);
        Assert.Equal(0u, calls[1].OpenMode & FileFlagFirstPipeInstance);
        Assert.Equal(0u, calls[2].OpenMode & FileFlagFirstPipeInstance);
    }

    [Fact]
    public void Create_EveryCall_SameMaxInstancesNonZeroBuffersFullPipeName()
    {
        var calls = new List<CreatePipeArgs>();
        var factory = Capturing("my.pipe", calls);

        Assert.Throws<Win32Exception>(() => factory.Create(true));
        Assert.Throws<Win32Exception>(() => factory.Create(false));

        Assert.All(calls, c =>
        {
            Assert.Equal(10u, c.MaxInstances);
            Assert.Equal(65536u, c.InBufferSize);
            Assert.Equal(65536u, c.OutBufferSize);
            Assert.Equal(@"\\.\pipe\my.pipe", c.FullName);
        });
    }

    [Fact]
    public void Create_EveryCall_PassesTheDaclAsSecurityDescriptorBytes()
    {
        var security = Security();
        var calls = new List<CreatePipeArgs>();
        var factory = Capturing("p", calls, security);

        Assert.Throws<Win32Exception>(() => factory.Create(true));

        Assert.Equal(security.GetSecurityDescriptorBinaryForm(), calls[0].SecurityDescriptor);
    }

    [Fact]
    public void Create_InvalidHandle_ThrowsWin32ExceptionWithNativeError()
    {
        var factory = Capturing("p", []);

        var ex = Assert.Throws<Win32Exception>(() => factory.Create(true));

        Assert.Equal(ErrorAccessDenied, ex.NativeErrorCode);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Create_RealNativeCall_FirstThenSecondInstanceSucceed()
    {
        var factory = new PipeInstanceFactory(TestName(), Security(), 4);

        await using var first = factory.Create(true);
        await using var second = factory.Create(false);

        Assert.True(first.IsAsync);
        Assert.False(first.IsConnected);
        Assert.False(second.IsConnected);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Create_RealNativeCall_FirstInstanceOnExistingNameFailsWithAccessDenied()
    {
        var factory = new PipeInstanceFactory(TestName(), Security(), 4);
        await using var first = factory.Create(true);

        var ex = Assert.Throws<Win32Exception>(() => factory.Create(true));

        Assert.Equal(ErrorAccessDenied, ex.NativeErrorCode);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Create_RealNativeCall_LocalClientConnects()
    {
        var name = TestName();
        var factory = new PipeInstanceFactory(name, Security(), 4);
        await using var server = factory.Create(true);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        var accepted = server.WaitForConnectionAsync(cts.Token);
        await using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await client.ConnectAsync(cts.Token);
        await accepted;

        Assert.True(server.IsConnected);
    }
}
