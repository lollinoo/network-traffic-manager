using System.IO.Pipes;
using System.Security.Principal;
using Ntm.Contracts;
using Ntm.Ui.Ipc;

namespace Ntm.Ipc.SecurityTests.Unit;

public class ServerAuthenticityRulesTests
{
    private const string Dir = @"C:\Program Files\CompanyX\NetworkTrafficManager\";
    private const string GoodPath = "\"" + Dir + "NetworkTrafficManager.Service.exe\"";
    private const uint Pid = 4242;

    private static readonly ExpectedServer Expected = new(
        Dir,
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "LocalSystem", @"NT SERVICE\NetworkTrafficManager" },
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "S-1-5-18", ServiceSid.For("NetworkTrafficManager") });

    private static ServerFacts Good() => new(0, Pid, true, true, Pid, GoodPath, "LocalSystem", "S-1-5-18");

    private static AuthenticityVerdict Eval(ServerFacts facts) => ServerAuthenticityRules.Evaluate(facts, Expected);

    private static string Quoted(string path) => "\"" + path + "\"";

    [Fact]
    public void Evaluate_LocalSystemFacts_Authentic()
    {
        Assert.Equal(AuthenticityVerdict.Authentic, Eval(Good()));
    }

    [Fact]
    public void Evaluate_VirtualAccountFacts_Authentic()
    {
        var facts = Good() with { ServiceStartName = @"NT SERVICE\NetworkTrafficManager", PipeOwnerSid = ServiceSid.For("NetworkTrafficManager") };
        Assert.Equal(AuthenticityVerdict.Authentic, Eval(facts));
    }

    [Fact]
    public void Evaluate_StartNameAndOwnerCase_IgnoredCase()
    {
        var facts = Good() with { ServiceStartName = @"nt service\networktrafficmanager", PipeOwnerSid = "s-1-5-18" };
        Assert.Equal(AuthenticityVerdict.Authentic, Eval(facts));
    }

    [Fact]
    public void Evaluate_PathWithArguments_Authentic()
    {
        var facts = Good() with { ServiceBinaryPathName = GoodPath + " --service" };
        Assert.Equal(AuthenticityVerdict.Authentic, Eval(facts));
    }

    [Fact]
    public void Evaluate_PathPrefixDifferentCase_Authentic()
    {
        var facts = Good() with { ServiceBinaryPathName = Quoted(@"c:\program files\companyx\networktrafficmanager\x.exe") };
        Assert.Equal(AuthenticityVerdict.Authentic, Eval(facts));
    }

    [Fact]
    public void Evaluate_NotInstalled_NotInstalled()
    {
        var facts = new ServerFacts(0, Pid, false, false, null, null, null, "S-1-5-18");
        Assert.Equal(AuthenticityVerdict.NotInstalled, Eval(facts));
    }

    [Fact]
    public void Evaluate_NotRunning_NotRunning()
    {
        var facts = Good() with { ServiceRunning = false, ServiceProcessId = 0 };
        Assert.Equal(AuthenticityVerdict.NotRunning, Eval(facts));
    }

    [Theory]
    [InlineData(1u)]
    [InlineData(2u)]
    public void Evaluate_ServerSessionNotZero_WrongSession(uint session)
    {
        Assert.Equal(AuthenticityVerdict.WrongSession, Eval(Good() with { ServerSessionId = session }));
    }

    [Fact]
    public void Evaluate_PidMismatch_WrongProcess()
    {
        Assert.Equal(AuthenticityVerdict.WrongProcess, Eval(Good() with { ServerProcessId = Pid + 1 }));
    }

    [Fact]
    public void Evaluate_BothPidsZero_WrongProcess()
    {
        Assert.Equal(AuthenticityVerdict.WrongProcess, Eval(Good() with { ServerProcessId = 0, ServiceProcessId = 0 }));
    }

    [Theory]
    [InlineData(@"C:\Program Files\CompanyX\NetworkTrafficManager\NetworkTrafficManager.Service.exe")] // unquoted
    [InlineData("\"NetworkTrafficManager.Service.exe\"")] // relative
    [InlineData("\"CompanyX\\NetworkTrafficManager\\x.exe\"")] // relative with the right tail
    [InlineData("\"C:\\Program Files\\CompanyX\\NetworkTrafficManagerEvil\\x.exe\"")] // prefix trick
    [InlineData("\"C:\\Program Files\\CompanyX\\NetworkTrafficManager\"")] // the directory itself
    [InlineData("\"C:\\Program Files\\CompanyX\\NetworkTrafficManager\\..\\..\\..\\Users\\x\\evil.exe\"")] // traversal
    [InlineData("\"C:\\Program Files\\CompanyX\\NetworkTrafficManager\\..\\NetworkTrafficManager\\x.exe\"")] // non-normalized
    [InlineData("\"C:/Program Files/CompanyX/NetworkTrafficManager/x.exe\"")] // forward slashes
    [InlineData("\"\\\\evil\\share\\CompanyX\\NetworkTrafficManager\\x.exe\"")] // UNC
    [InlineData("\"\\\\?\\C:\\Program Files\\CompanyX\\NetworkTrafficManager\\x.exe\"")] // device path
    [InlineData("\"C:\\Users\\x\\Program Files\\CompanyX\\NetworkTrafficManager\\x.exe\"")] // wrong root
    [InlineData("\"D:\\Program Files\\CompanyX\\NetworkTrafficManager\\x.exe\"")] // wrong drive
    [InlineData("\"C:\\Program Files\\CompanyX\\NetworkTrafficManager\\x.exe")] // unterminated quote
    [InlineData("\"C:\\Program Files\\CompanyX\\NetworkTrafficManager\\x.exe\"y.exe")] // junk glued after the closing quote
    [InlineData("\"\"")] // empty quoted path
    [InlineData("")]
    [InlineData("   ")]
    public void Evaluate_UntrustedBinaryPath_UntrustedBinaryPath(string binaryPath)
    {
        Assert.Equal(AuthenticityVerdict.UntrustedBinaryPath, Eval(Good() with { ServiceBinaryPathName = binaryPath }));
    }

    [Theory]
    [InlineData(@"NT AUTHORITY\LocalService")]
    [InlineData(@"NT AUTHORITY\NetworkService")]
    [InlineData(@"NT SERVICE\SomethingElse")]
    [InlineData(@"DOMAIN\svc-ntm")]
    [InlineData(@".\Administrator")]
    [InlineData("LocalSystemX")]
    [InlineData("")]
    public void Evaluate_UnknownStartName_UntrustedAccount(string startName)
    {
        Assert.Equal(AuthenticityVerdict.UntrustedAccount, Eval(Good() with { ServiceStartName = startName }));
    }

    [Theory]
    [InlineData("S-1-5-21-1-2-3-1001")] // an ordinary user
    [InlineData("S-1-5-32-544")] // BUILTIN\Administrators
    [InlineData("S-1-5-19")] // LocalService
    [InlineData("S-1-5-80-1-2-3-4-5")] // another service SID
    [InlineData("S-1-5-18 ")]
    [InlineData("")]
    public void Evaluate_UntrustedOwner_UntrustedOwner(string owner)
    {
        Assert.Equal(AuthenticityVerdict.UntrustedOwner, Eval(Good() with { PipeOwnerSid = owner }));
    }

    [Theory]
    [InlineData("ServerSessionId")]
    [InlineData("ServerProcessId")]
    [InlineData("ServiceProcessId")]
    [InlineData("ServiceBinaryPathName")]
    [InlineData("ServiceStartName")]
    [InlineData("PipeOwnerSid")]
    public void Evaluate_AnyNullFact_QueryFailed(string missing)
    {
        var facts = missing switch
        {
            "ServerSessionId" => Good() with { ServerSessionId = null },
            "ServerProcessId" => Good() with { ServerProcessId = null },
            "ServiceProcessId" => Good() with { ServiceProcessId = null },
            "ServiceBinaryPathName" => Good() with { ServiceBinaryPathName = null },
            "ServiceStartName" => Good() with { ServiceStartName = null },
            "PipeOwnerSid" => Good() with { PipeOwnerSid = null },
            _ => throw new ArgumentOutOfRangeException(nameof(missing)),
        };

        Assert.Equal(AuthenticityVerdict.QueryFailed, Eval(facts));
    }

    [Fact]
    public void Evaluate_SquatterWithMissingServiceFacts_NeverAuthentic()
    {
        var facts = new ServerFacts(1, 7, true, true, null, null, null, "S-1-5-21-1-2-3-1001");
        Assert.NotEqual(AuthenticityVerdict.Authentic, Eval(facts));
    }

    [Fact]
    public void Production_UsesProgramFilesAndTheTwoTrustedAccounts()
    {
        var production = ExpectedServer.Production();

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        Assert.Equal(Path.Combine(programFiles, "CompanyX", "NetworkTrafficManager") + Path.DirectorySeparatorChar, production.InstallDirectory);
        Assert.Equal(2, production.AllowedStartNames.Count);
        Assert.Contains("LocalSystem", production.AllowedStartNames);
        Assert.Contains(@"NT SERVICE\NetworkTrafficManager", production.AllowedStartNames);
        Assert.Equal(2, production.AllowedOwnerSids.Count);
        Assert.Contains("S-1-5-18", production.AllowedOwnerSids);
        Assert.Contains(ServiceSid.For(IpcProtocol.ServiceName), production.AllowedOwnerSids);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void GatherFacts_TestPipeOwnedByThisProcess_ReportsServerProcessSessionAndOwner()
    {
        using var server = NewServer(out var name);
        using var client = ConnectClient(name);

        var facts = ScmServerAuthenticityVerifier.GatherFacts(client, "CompanyX.NoSuchService." + Guid.NewGuid().ToString("N"));

        Assert.Equal((uint)Environment.ProcessId, facts.ServerProcessId);
        Assert.Equal((uint)System.Diagnostics.Process.GetCurrentProcess().SessionId, facts.ServerSessionId);
        Assert.StartsWith("S-1-", facts.PipeOwnerSid, StringComparison.Ordinal);
        Assert.False(facts.ServiceInstalled);
        Assert.Equal(AuthenticityVerdict.NotInstalled, Eval(facts));
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void GatherFacts_InstalledServiceEventLog_ReadsStatusAndConfigReadOnly()
    {
        using var server = NewServer(out var name);
        using var client = ConnectClient(name);

        var facts = ScmServerAuthenticityVerifier.GatherFacts(client, "EventLog");

        Assert.True(facts.ServiceInstalled);
        Assert.True(facts.ServiceRunning);
        Assert.True(facts.ServiceProcessId > 0);
        Assert.Contains("svchost", facts.ServiceBinaryPathName, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("LocalService", facts.ServiceStartName, StringComparison.OrdinalIgnoreCase);
        // a test pipe in this process is never the EventLog service
        Assert.NotEqual(AuthenticityVerdict.Authentic, Eval(facts));
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Verify_ProductionVerifierOnUserOwnedTestPipe_NeverAuthentic()
    {
        using var server = NewServer(out var name);
        using var client = ConnectClient(name);

        Assert.NotEqual(AuthenticityVerdict.Authentic, new ScmServerAuthenticityVerifier().Verify(client));
    }

    [Fact]
    public void Verify_UnconnectedPipe_QueryFailed()
    {
        using var client = new NamedPipeClientStream(".", "CompanyX.NetworkTrafficManager.test." + Guid.NewGuid().ToString("N"));

        Assert.Equal(AuthenticityVerdict.QueryFailed, new ScmServerAuthenticityVerifier().Verify(client));
    }

    private static NamedPipeServerStream NewServer(out string name)
    {
        name = "CompanyX.NetworkTrafficManager.test." + Guid.NewGuid().ToString("N");
        return new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
    }

    private static NamedPipeClientStream ConnectClient(string name)
    {
        var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        client.Connect(5000);
        return client;
    }
}
