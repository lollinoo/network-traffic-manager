using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Ntm.Contracts;
using Ntm.Ipc.SecurityTests.TestSupport;
using Ntm.Ui.Ipc;

namespace Ntm.Ipc.SecurityTests.Qa;

// QA cycle 2 (M5, SPEC 10.3 squatting, D2): edge cases of the client-side server-authenticity rules, the per-service SID
// and the NtmPipeClient failure mapping that the existing Unit/Integration classes do not cover.
public sealed class ClientAuthenticityEdgeTests
{
    private const string Dir = @"C:\Program Files\CompanyX\NetworkTrafficManager\";
    private const string Exe = Dir + "NetworkTrafficManager.Service.exe";
    private const uint Pid = 4242;

    private static readonly TimeSpan Long = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan Short = TimeSpan.FromMilliseconds(300);

    private static readonly ExpectedServer Expected = new(
        Dir,
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "LocalSystem", @"NT SERVICE\NetworkTrafficManager" },
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "S-1-5-18", ServiceSid.For("NetworkTrafficManager") });

    private static ServerFacts Good() => new(0, Pid, true, true, Pid, Quoted(Exe), "LocalSystem", "S-1-5-18");

    private static AuthenticityVerdict Eval(ServerFacts facts) => ServerAuthenticityRules.Evaluate(facts, Expected);

    private static string Quoted(string path) => "\"" + path + "\"";

    private static string NewPipeName() => $"CompanyX.NetworkTrafficManager.test.{Guid.NewGuid():N}";

    // ---------------------------------------------------------------- rule precedence (fail closed, first failure wins)

    [Fact]
    public void Evaluate_NotInstalledWithEveryOtherFactHostile_StillNotInstalled()
    {
        var facts = new ServerFacts(7, 1, false, true, 2, "x", "evil", "S-1-5-21-1-2-3-1001");
        Assert.Equal(AuthenticityVerdict.NotInstalled, Eval(facts));
    }

    [Fact]
    public void Evaluate_NotRunningWithNullAndHostileFacts_NotRunning()
    {
        var facts = new ServerFacts(null, null, true, false, null, null, null, null);
        Assert.Equal(AuthenticityVerdict.NotRunning, Eval(facts));
    }

    [Fact]
    public void Evaluate_WrongSessionAndWrongPidAndHostilePath_ReportsSessionFirst()
    {
        var facts = Good() with { ServerSessionId = 3, ServerProcessId = Pid + 1, ServiceBinaryPathName = "evil.exe", ServiceStartName = "x", PipeOwnerSid = "S-1-5-21-1" };
        Assert.Equal(AuthenticityVerdict.WrongSession, Eval(facts));
    }

    [Fact]
    public void Evaluate_WrongPidAndHostilePathAccountOwner_ReportsProcessFirst()
    {
        var facts = Good() with { ServerProcessId = Pid + 1, ServiceBinaryPathName = "evil.exe", ServiceStartName = "x", PipeOwnerSid = "S-1-5-21-1" };
        Assert.Equal(AuthenticityVerdict.WrongProcess, Eval(facts));
    }

    [Fact]
    public void Evaluate_HostilePathAccountOwner_ReportsPathFirst()
    {
        var facts = Good() with { ServiceBinaryPathName = "evil.exe", ServiceStartName = "x", PipeOwnerSid = "S-1-5-21-1" };
        Assert.Equal(AuthenticityVerdict.UntrustedBinaryPath, Eval(facts));
    }

    [Fact]
    public void Evaluate_HostileAccountAndOwner_ReportsAccountFirst()
    {
        var facts = Good() with { ServiceStartName = "x", PipeOwnerSid = "S-1-5-21-1" };
        Assert.Equal(AuthenticityVerdict.UntrustedAccount, Eval(facts));
    }

    [Fact]
    public void Evaluate_AnyNullFactTogetherWithWrongSession_QueryFailedNeverAuthentic()
    {
        var facts = Good() with { ServerSessionId = 5, PipeOwnerSid = null };
        Assert.Equal(AuthenticityVerdict.QueryFailed, Eval(facts));
    }

    [Fact]
    public void Evaluate_NullArguments_Throw()
    {
        Assert.Throws<ArgumentNullException>(() => ServerAuthenticityRules.Evaluate(null!, Expected));
        Assert.Throws<ArgumentNullException>(() => ServerAuthenticityRules.Evaluate(Good(), null!));
    }

    // ---------------------------------------------------------------- session / pid boundaries

    [Theory]
    [InlineData(1u)]
    [InlineData(255u)]
    [InlineData(65536u)]
    [InlineData(uint.MaxValue)]
    public void Evaluate_SessionBoundaryValues_WrongSession(uint session)
    {
        Assert.Equal(AuthenticityVerdict.WrongSession, Eval(Good() with { ServerSessionId = session }));
    }

    [Theory]
    [InlineData(1u)]
    [InlineData(4u)]
    [InlineData(uint.MaxValue)]
    public void Evaluate_SessionZeroWithMatchingPidBoundaryValues_Authentic(uint pid)
    {
        Assert.Equal(AuthenticityVerdict.Authentic, Eval(Good() with { ServerProcessId = pid, ServiceProcessId = pid }));
    }

    [Theory]
    [InlineData(0u, 4242u)]
    [InlineData(4242u, 0u)]
    [InlineData(4242u, 4243u)]
    [InlineData(4243u, 4242u)]
    [InlineData(uint.MaxValue, 0u)]
    [InlineData(0u, uint.MaxValue)]
    public void Evaluate_PidsDiffer_WrongProcess(uint serverPid, uint servicePid)
    {
        Assert.Equal(AuthenticityVerdict.WrongProcess, Eval(Good() with { ServerProcessId = serverPid, ServiceProcessId = servicePid }));
    }

    // ---------------------------------------------------------------- image path: unquoted with spaces / outside %ProgramFiles%

    [Theory]
    [InlineData(@"C:\Program Files (x86)\CompanyX\NetworkTrafficManager\x.exe")] // the 32-bit Program Files is not %ProgramFiles%
    [InlineData(@"C:\PROGRA~1\CompanyX\NetworkTrafficManager\x.exe")] // 8.3 alias of the install root
    [InlineData(@"C:\Program Files\CompanyX\NetworkTrafficManager\.\x.exe")] // dot segment
    [InlineData(@"C:\Program Files\\CompanyX\NetworkTrafficManager\x.exe")] // doubled separator
    [InlineData(@"C:\Program Files\CompanyX\NetworkTrafficManager\x.exe.")] // trailing dot is dropped by Windows
    [InlineData(@"C:\Program Files\CompanyX\NetworkTrafficManager\x.exe ")] // trailing blank is dropped by Windows
    [InlineData(@"\Program Files\CompanyX\NetworkTrafficManager\x.exe")] // root-relative: current drive
    [InlineData(@"C:Program Files\CompanyX\NetworkTrafficManager\x.exe")] // drive-relative
    [InlineData(@"C:\Program Files\CompanyX\NetworkTrafficManager\")] // the directory with a trailing separator
    [InlineData(@"C:\Program Files\CompanyX\NetworkTrafficManager\" + "\"x.exe")] // inner quote ends the path at the directory
    [InlineData(@"C:\Program Files\CompanyX\NetworkTrafficManager.exe")] // sibling file named like the directory
    [InlineData(@"C:\Program Files\CompanyX\x.exe")] // parent directory
    [InlineData(@"C:\Windows\System32\svchost.exe")] // a typical system service image
    [InlineData(@"C:\ProgramData\CompanyX\NetworkTrafficManager\x.exe")] // user-writable tree with the same tail
    public void Evaluate_QuotedPathOutsideOrNotNormalized_UntrustedBinaryPath(string exe)
    {
        Assert.Equal(AuthenticityVerdict.UntrustedBinaryPath, Eval(Good() with { ServiceBinaryPathName = Quoted(exe) }));
    }

    [Theory]
    [InlineData(@" ""C:\Program Files\CompanyX\NetworkTrafficManager\x.exe""")] // leading blank before the quote
    [InlineData(@"""C:\Program Files\CompanyX\NetworkTrafficManager\x.exe""""")] // second quote glued to the first
    [InlineData(@"C:\Program Files\CompanyX\NetworkTrafficManager\x.exe --service")] // unquoted with spaces: the classic hijack
    [InlineData(@"C:\Program Files\CompanyX\NetworkTrafficManager\x.exe""")] // only the closing quote
    [InlineData(@"""C:\Program Files\CompanyX\NetworkTrafficManager\x.exe""--service")] // arguments glued to the quote
    [InlineData("\"")]
    [InlineData("\"\"\"")]
    [InlineData("\t")]
    public void Evaluate_MalformedQuoting_UntrustedBinaryPath(string binaryPath)
    {
        Assert.Equal(AuthenticityVerdict.UntrustedBinaryPath, Eval(Good() with { ServiceBinaryPathName = binaryPath }));
    }

    [Theory]
    [InlineData(@"""C:\Program Files\CompanyX\NetworkTrafficManager\bin\x.exe""")] // sub-directory of the install directory
    [InlineData(@"""C:\Program Files\CompanyX\NetworkTrafficManager\x.exe"" --service --data-dir ""C:\x y""")] // quoted arguments after a blank
    [InlineData("\"C:\\Program Files\\CompanyX\\NetworkTrafficManager\\x.exe\"\t--service")] // tab separates the arguments
    [InlineData(@"""C:\PROGRAM FILES\COMPANYX\NETWORKTRAFFICMANAGER\X.EXE""")] // the file system is case-insensitive
    public void Evaluate_QuotedPathStrictlyInsideInstallDirectory_Authentic(string binaryPath)
    {
        Assert.Equal(AuthenticityVerdict.Authentic, Eval(Good() with { ServiceBinaryPathName = binaryPath }));
    }

    [Fact]
    public void Evaluate_InstallDirectoryFromOtherRoot_OnlyThatRootIsTrusted()
    {
        var other = new ExpectedServer(@"D:\Apps\Ntm\", Expected.AllowedStartNames, Expected.AllowedOwnerSids);

        Assert.Equal(AuthenticityVerdict.UntrustedBinaryPath, ServerAuthenticityRules.Evaluate(Good(), other));
        Assert.Equal(
            AuthenticityVerdict.Authentic,
            ServerAuthenticityRules.Evaluate(Good() with { ServiceBinaryPathName = Quoted(@"D:\Apps\Ntm\x.exe") }, other));
    }

    // ---------------------------------------------------------------- account and owner sets

    [Theory]
    [InlineData("localsystem")]
    [InlineData("LOCALSYSTEM")]
    [InlineData(@"NT SERVICE\NETWORKTRAFFICMANAGER")]
    public void Evaluate_AllowedStartNameInOtherCase_Authentic(string startName)
    {
        Assert.Equal(AuthenticityVerdict.Authentic, Eval(Good() with { ServiceStartName = startName }));
    }

    [Theory]
    [InlineData(" LocalSystem")]
    [InlineData("LocalSystem ")]
    [InlineData(@"NT AUTHORITY\SYSTEM")]
    [InlineData(@".\LocalSystem")]
    [InlineData("System")]
    [InlineData(@"NT SERVICE\NetworkTrafficManager ")]
    [InlineData(@"NT SERVICE\NetworkTrafficManagerEvil")]
    [InlineData(@"BUILTIN\Administrators")]
    [InlineData("LocalSystem\0")]
    public void Evaluate_StartNameNotExactlyAnAllowedOne_UntrustedAccount(string startName)
    {
        Assert.Equal(AuthenticityVerdict.UntrustedAccount, Eval(Good() with { ServiceStartName = startName }));
    }

    [Theory]
    [InlineData("S-1-5-18-0")]
    [InlineData("S-1-5-180")]
    [InlineData("S-1-5-1")]
    [InlineData("S-1-1-0")] // Everyone
    [InlineData("S-1-5-4")] // INTERACTIVE
    [InlineData("S-1-5-11")] // Authenticated Users
    [InlineData("S-1-5-80-0")] // service-SID prefix alone
    [InlineData(" S-1-5-18")]
    [InlineData("S-1-5-18\0")]
    [InlineData("SYSTEM")]
    [InlineData("NT AUTHORITY\\SYSTEM")]
    public void Evaluate_OwnerNotExactlyAnAllowedSid_UntrustedOwner(string owner)
    {
        Assert.Equal(AuthenticityVerdict.UntrustedOwner, Eval(Good() with { PipeOwnerSid = owner }));
    }

    [Fact]
    public void Evaluate_OwnerIsSidOfAnotherServiceName_UntrustedOwner()
    {
        Assert.Equal(AuthenticityVerdict.UntrustedOwner, Eval(Good() with { PipeOwnerSid = ServiceSid.For("NetworkTrafficManagerEvil") }));
        Assert.Equal(AuthenticityVerdict.UntrustedOwner, Eval(Good() with { PipeOwnerSid = ServiceSid.For("TrustedInstaller") }));
    }

    [Fact]
    public void Evaluate_OwnerIsOurServiceSidInLowerCase_Authentic()
    {
        var facts = Good() with { PipeOwnerSid = ServiceSid.For("NetworkTrafficManager").ToLowerInvariant() };
        Assert.Equal(AuthenticityVerdict.Authentic, Eval(facts));
    }

    [Fact]
    public void Evaluate_EmptyAllowedSets_NothingIsTrusted()
    {
        var none = new HashSet<string>();
        var noAccounts = new ExpectedServer(Dir, none, Expected.AllowedOwnerSids);
        var noOwners = new ExpectedServer(Dir, Expected.AllowedStartNames, none);

        Assert.Equal(AuthenticityVerdict.UntrustedAccount, ServerAuthenticityRules.Evaluate(Good(), noAccounts));
        Assert.Equal(AuthenticityVerdict.UntrustedOwner, ServerAuthenticityRules.Evaluate(Good(), noOwners));
    }

    [Fact]
    public void Production_SetsAreCaseInsensitiveAndTheDirectoryIsRootedWithTrailingSeparator()
    {
        var production = ExpectedServer.Production();

        Assert.True(Path.IsPathFullyQualified(production.InstallDirectory));
        Assert.EndsWith(Path.DirectorySeparatorChar.ToString(), production.InstallDirectory, StringComparison.Ordinal);
        Assert.True(production.AllowedStartNames.Contains("localsystem"));
        Assert.True(production.AllowedOwnerSids.Contains(ServiceSid.For(IpcProtocol.ServiceName).ToLowerInvariant()));
        Assert.Equal("NetworkTrafficManager", IpcProtocol.ServiceName);
    }

    [Fact]
    public void Evaluate_ProductionExpectation_RejectsAnImagePathUnderUsersProfile()
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var facts = Good() with { ServiceBinaryPathName = Quoted(Path.Combine(profile, "CompanyX", "NetworkTrafficManager", "x.exe")) };

        Assert.Equal(AuthenticityVerdict.UntrustedBinaryPath, ServerAuthenticityRules.Evaluate(facts, ExpectedServer.Production()));
    }

    // ---------------------------------------------------------------- ServiceSid

    [Theory]
    [InlineData("NetworkTrafficManager")]
    [InlineData("a")]
    [InlineData("Service With Spaces")]
    [InlineData("Servizio\u00e0\u00e8\u00ec")]
    [InlineData("\u30b5\u30fc\u30d3\u30b9")]
    public void For_AnyName_IsServiceSidWithFiveUInt32SubAuthorities(string name)
    {
        var sid = ServiceSid.For(name);

        var match = Regex.Match(sid, @"^S-1-5-80(?:-(\d+)){5}$", RegexOptions.CultureInvariant);
        Assert.True(match.Success, sid);
        Assert.All(match.Groups[1].Captures, c => Assert.True(uint.TryParse(c.ValueSpan, NumberStyles.None, CultureInfo.InvariantCulture, out _), c.Value));
    }

    [Fact]
    public void For_LongName_StillFiveSubAuthorities()
    {
        var sid = ServiceSid.For(new string('x', 256));
        Assert.Matches(@"^S-1-5-80(-\d+){5}$", sid);
        Assert.NotEqual(ServiceSid.For(new string('x', 255)), sid);
    }

    [Fact]
    public void For_TurkishCurrentCulture_StillInvariantUppercasing()
    {
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("tr-TR");

            // culture-sensitive upper-casing would turn "i" into U+0130 and change the SID
            Assert.Equal("S-1-5-80-1135194531-3996569926-1080618511-3878239485-1035814149", ServiceSid.For("networktrafficmanager"));
            Assert.Equal("S-1-5-80-1135194531-3996569926-1080618511-3878239485-1035814149", ServiceSid.For("NetworkTrafficManager"));
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    [Fact]
    public void For_NameAndNameWithTrailingBlank_AreDifferentSids()
    {
        Assert.NotEqual(ServiceSid.For("NetworkTrafficManager"), ServiceSid.For("NetworkTrafficManager "));
    }

    [Fact]
    public void For_IsDeterministicAcrossCalls()
    {
        Assert.Equal(ServiceSid.For(IpcProtocol.ServiceName), ServiceSid.For(IpcProtocol.ServiceName));
    }

    // Read-only: "sc.exe showsid" only computes the per-service SID, it does not touch any configuration.
    [Theory]
    [Trait("Category", "Integration")]
    [InlineData("NetworkTrafficManager")]
    [InlineData("networktrafficmanager")]
    [InlineData("EventLog")]
    [InlineData("Dnscache")]
    [InlineData("TrustedInstaller")]
    public async Task For_MatchesScShowSid(string name)
    {
        var scSid = await RunScShowSidAsync(name, TestContext.Current.CancellationToken);

        Assert.Equal(scSid, ServiceSid.For(name), ignoreCase: true);
    }

    private static async Task<string> RunScShowSidAsync(string name, CancellationToken ct)
    {
        var sc = Path.Combine(Environment.SystemDirectory, "sc.exe");
        var info = new ProcessStartInfo(sc)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        info.ArgumentList.Add("showsid");
        info.ArgumentList.Add(name);

        using var process = Process.Start(info) ?? throw new InvalidOperationException("sc.exe did not start");
        var output = await process.StandardOutput.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);

        var match = Regex.Match(output, @"S-1-5-80(?:-\d+){5}", RegexOptions.CultureInvariant);
        Assert.True(match.Success, $"sc showsid {name} printed: {output}");
        return match.Value;
    }

    // ---------------------------------------------------------------- NtmPipeClient: verdict mapping

    [Fact]
    public async Task Client_EveryVerdictValue_MapsToARejectionExceptAuthentic_AndNoByteIsWritten()
    {
        foreach (var verdict in Enum.GetValues<AuthenticityVerdict>().Where(v => v != AuthenticityVerdict.Authentic))
        {
            var expected = verdict switch
            {
                AuthenticityVerdict.NotInstalled => NtmClientFailure.NotInstalled,
                AuthenticityVerdict.NotRunning => NtmClientFailure.NotRunning,
                _ => NtmClientFailure.NotAuthentic,
            };

            await AssertRejectedWithoutBytes(verdict, expected);
        }
    }

    [Fact]
    public async Task Client_UndefinedVerdictValue_FailsClosedAsNotAuthentic()
    {
        await AssertRejectedWithoutBytes((AuthenticityVerdict)999, NtmClientFailure.NotAuthentic);
        await AssertRejectedWithoutBytes((AuthenticityVerdict)(-1), NtmClientFailure.NotAuthentic);
    }

    private static async Task AssertRejectedWithoutBytes(AuthenticityVerdict verdict, NtmClientFailure expected)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var server = new ScriptedServer(Long, async (pipe, token) =>
        {
            // the client must close without a byte: a clean EOF, not a frame
            return await IpcFrameCodec.ReadFrameAsync(pipe, IpcProtocol.MaxRequestBytes, token);
        });
        var client = new NtmPipeClient(server.Name, new FixedVerifier(verdict), Long, Long);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(ct));
        await server.Session;

        Assert.Equal(expected, ex.Failure);
        Assert.Null(ex.ServerError);
        Assert.Null(ex.RetryAfter);
        Assert.Null(server.Frame);
    }

    [Fact]
    public async Task Client_VerifierRunsOncePerConnection_NotCachedAcrossCalls()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var server = await TestPipeServer.StartAsync();
        var verifier = new CountingVerifier(new InProcessServerVerifier());
        var client = new NtmPipeClient(server.PipeName, verifier, Long, Long);

        _ = await client.GetStatusAsync(ct);
        _ = await client.GetSnapshotSummaryAsync(ct);
        _ = await client.GetStatusAsync(ct);

        // PID reuse / service restart between calls must be noticed: every call re-verifies its own connection
        Assert.Equal(3, verifier.Calls);
    }

    [Fact]
    public async Task Client_VerifierFlipsToRejectBetweenCalls_SecondCallIsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var server = await TestPipeServer.StartAsync();
        var verifier = new SequenceVerifier(AuthenticityVerdict.Authentic, AuthenticityVerdict.WrongProcess);
        var client = new NtmPipeClient(server.PipeName, verifier, Long, Long);

        _ = await client.GetStatusAsync(ct);
        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(ct));

        Assert.Equal(NtmClientFailure.NotAuthentic, ex.Failure);
        Assert.Single(server.Handler.Calls);
    }

    // ---------------------------------------------------------------- NtmPipeClient: Identification level

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Client_ConnectsAtIdentificationLevel_ServerSeesNoHigherImpersonationLevel()
    {
        var ct = TestContext.Current.CancellationToken;
        TokenImpersonationLevel? seen = null;
        await using var server = new ScriptedServer(Long, async (pipe, token) =>
        {
            var frame = await IpcFrameCodec.ReadFrameAsync(pipe, IpcProtocol.MaxRequestBytes, token);
            var request = IpcJson.DeserializeRequest(frame!);
            pipe.RunAsClient(() =>
            {
                using var identity = WindowsIdentity.GetCurrent();
                seen = identity.ImpersonationLevel;
            });
            await WriteErrorAsync(pipe, request.RequestId, "UNAVAILABLE", token);
            return frame;
        });
        var client = new NtmPipeClient(server.Name, new FixedVerifier(AuthenticityVerdict.Authentic), Long, Long);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(ct));
        await server.Session;

        Assert.Equal(NtmClientFailure.ServerError, ex.Failure);
        Assert.Equal(TokenImpersonationLevel.Identification, seen);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Client_EveryOperation_UsesIdentificationLevel()
    {
        var ct = TestContext.Current.CancellationToken;
        var levels = new List<TokenImpersonationLevel>();
        var calls = new Func<NtmPipeClient, Task>[]
        {
            c => c.GetStatusAsync(ct),
            c => c.GetSnapshotSummaryAsync(ct),
            c => c.RunApprovedDiagnosticsAsync(null, ct),
            c => c.GetRecentEventsAsync(null, 10, ct),
            c => c.ExportDiagnosticReportAsync(ct),
        };

        foreach (var call in calls)
        {
            await using var server = new ScriptedServer(Long, async (pipe, token) =>
            {
                var frame = await IpcFrameCodec.ReadFrameAsync(pipe, IpcProtocol.MaxRequestBytes, token);
                var request = IpcJson.DeserializeRequest(frame!);
                pipe.RunAsClient(() =>
                {
                    using var identity = WindowsIdentity.GetCurrent();
                    levels.Add(identity.ImpersonationLevel);
                });
                await WriteErrorAsync(pipe, request.RequestId, "UNAVAILABLE", token);
                return frame;
            });
            await Assert.ThrowsAsync<NtmServiceException>(() => call(new NtmPipeClient(server.Name, new FixedVerifier(AuthenticityVerdict.Authentic), Long, Long)));
            await server.Session;
        }

        Assert.Equal(5, levels.Count);
        Assert.All(levels, l => Assert.Equal(TokenImpersonationLevel.Identification, l));
    }

    // ---------------------------------------------------------------- NtmPipeClient: timeouts and connect failures

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Client_PipeExistsButAllInstancesBusy_ConnectTimeoutIsNotRunning_VerifierNeverCalled()
    {
        var ct = TestContext.Current.CancellationToken;
        var name = NewPipeName();
        await using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var connected = server.WaitForConnectionAsync(ct);
        await using var holder = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await holder.ConnectAsync(ct);
        await connected;

        var verifier = new CountingVerifier(new FixedVerifier(AuthenticityVerdict.Authentic));
        var client = new NtmPipeClient(name, verifier, Short, Long);
        var clock = Stopwatch.StartNew();

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(ct));

        Assert.Equal(NtmClientFailure.NotRunning, ex.Failure);
        Assert.IsType<TimeoutException>(ex.InnerException);
        Assert.Equal(0, verifier.Calls);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(5), $"took {clock.Elapsed}");
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Client_CallDeadlineShorterThanConnectTimeout_BusyPipeYieldsTimeout()
    {
        var ct = TestContext.Current.CancellationToken;
        var name = NewPipeName();
        await using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var connected = server.WaitForConnectionAsync(ct);
        await using var holder = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await holder.ConnectAsync(ct);
        await connected;

        var client = new NtmPipeClient(name, new FixedVerifier(AuthenticityVerdict.Authentic), Long, Short);
        var clock = Stopwatch.StartNew();

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(ct));

        Assert.Equal(NtmClientFailure.Timeout, ex.Failure);
        Assert.Null(ex.ServerError);
        Assert.Null(ex.RetryAfter);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(5), $"took {clock.Elapsed}");
    }

    [Fact]
    public async Task Client_ZeroCallTimeout_TimeoutWithoutHanging()
    {
        await using var server = new ScriptedServer(Long, (_, _) => Task.FromResult<byte[]?>(null));
        var client = new NtmPipeClient(server.Name, new FixedVerifier(AuthenticityVerdict.Authentic), Long, TimeSpan.Zero);
        var clock = Stopwatch.StartNew();

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.Timeout, ex.Failure);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(5), $"took {clock.Elapsed}");
    }

    [Fact]
    public async Task Client_PreCancelledToken_OperationCanceledNeverTimeout_NothingVerified()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        var verifier = new CountingVerifier(new FixedVerifier(AuthenticityVerdict.Authentic));
        await using var server = new ScriptedServer(Long, (_, _) => Task.FromResult<byte[]?>(null));
        var client = new NtmPipeClient(server.Name, verifier, Long, Long);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.GetStatusAsync(cts.Token));

        Assert.Equal(0, verifier.Calls);
    }

    [Fact]
    public async Task Client_ServerAnswersAfterTheCallDeadline_Timeout()
    {
        await using var server = new ScriptedServer(Long, async (pipe, token) =>
        {
            var frame = await IpcFrameCodec.ReadFrameAsync(pipe, IpcProtocol.MaxRequestBytes, token);
            await Task.Delay(TimeSpan.FromSeconds(2), token);
            var request = IpcJson.DeserializeRequest(frame!);
            await WriteErrorAsync(pipe, request.RequestId, "UNAVAILABLE", token);
            return frame;
        });
        var client = new NtmPipeClient(server.Name, new FixedVerifier(AuthenticityVerdict.Authentic), Long, Short);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.Timeout, ex.Failure);
    }

    [Fact]
    public async Task Client_ServerStallsAfterPartialHeader_Timeout()
    {
        await using var server = new ScriptedServer(Long, async (pipe, token) =>
        {
            var frame = await IpcFrameCodec.ReadFrameAsync(pipe, IpcProtocol.MaxRequestBytes, token);
            await pipe.WriteAsync(new byte[] { 0x10, 0x00 }, token);
            await pipe.FlushAsync(token);
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return frame;
        });
        var client = new NtmPipeClient(server.Name, new FixedVerifier(AuthenticityVerdict.Authentic), Long, Short);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.Timeout, ex.Failure);
    }

    [Fact]
    public async Task Client_ServerStallsAfterPartialBody_Timeout()
    {
        await using var server = new ScriptedServer(Long, async (pipe, token) =>
        {
            var frame = await IpcFrameCodec.ReadFrameAsync(pipe, IpcProtocol.MaxRequestBytes, token);
            await pipe.WriteAsync(new byte[] { 0x40, 0x00, 0x00, 0x00, (byte)'{', (byte)'"' }, token);
            await pipe.FlushAsync(token);
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return frame;
        });
        var client = new NtmPipeClient(server.Name, new FixedVerifier(AuthenticityVerdict.Authentic), Long, Short);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.Timeout, ex.Failure);
    }

    [Theory]
    [InlineData(2)] // truncated header
    [InlineData(6)] // header promises 64 bytes, 2 arrive
    public async Task Client_ServerClosesMidFrame_ProtocolMismatchNotTimeout(int bytesBeforeClose)
    {
        await using var server = new ScriptedServer(Long, async (pipe, token) =>
        {
            var frame = await IpcFrameCodec.ReadFrameAsync(pipe, IpcProtocol.MaxRequestBytes, token);
            var partial = new byte[] { 0x40, 0x00, 0x00, 0x00, (byte)'{', (byte)'"' }.AsMemory(0, bytesBeforeClose);
            await pipe.WriteAsync(partial, token);
            await pipe.FlushAsync(token);
            // Disconnect would discard what the client has not read yet
            pipe.WaitForPipeDrain();
            pipe.Disconnect();
            return frame;
        });
        var client = new NtmPipeClient(server.Name, new FixedVerifier(AuthenticityVerdict.Authentic), Long, Long);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.ProtocolMismatch, ex.Failure);
        Assert.NotNull(ex.InnerException);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    public async Task Client_ResponseHeaderWithNonPositiveLength_ProtocolMismatch(int length)
    {
        await using var server = new ScriptedServer(Long, async (pipe, token) =>
        {
            var frame = await IpcFrameCodec.ReadFrameAsync(pipe, IpcProtocol.MaxRequestBytes, token);
            await pipe.WriteAsync(BitConverter.GetBytes(length), token);
            await pipe.FlushAsync(token);
            return frame;
        });
        var client = new NtmPipeClient(server.Name, new FixedVerifier(AuthenticityVerdict.Authentic), Long, Long);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.ProtocolMismatch, ex.Failure);
    }

    [Fact]
    public async Task Client_ServerErrorMessageNeverLeaksIntoTheException()
    {
        const string Secret = "C:\\secret\\path\\stack trace";
        await using var server = new ScriptedServer(Long, async (pipe, token) =>
        {
            var frame = await IpcFrameCodec.ReadFrameAsync(pipe, IpcProtocol.MaxRequestBytes, token);
            var request = IpcJson.DeserializeRequest(frame!);
            var json = $$$"""{"version":1,"requestId":"{{{request.RequestId}}}","ok":false,"error":{"code":"INTERNAL_ERROR"}}""";
            await IpcFrameCodec.WriteFrameAsync(pipe, Encoding.UTF8.GetBytes(json), IpcProtocol.MaxResponseBytes, token);
            return frame;
        });
        var client = new NtmPipeClient(server.Name, new FixedVerifier(AuthenticityVerdict.Authentic), Long, Long);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal("ServerError", ex.Message);
        Assert.DoesNotContain(Secret, ex.ToString(), StringComparison.Ordinal);
    }

    // ---------------------------------------------------------------- NtmPipeClient: DACL refuses us

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Client_PipeDaclDeniesCurrentUser_NotAuthenticAndVerifierNeverCalled()
    {
        var ct = TestContext.Current.CancellationToken;
        using var identity = WindowsIdentity.GetCurrent();
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(identity.User!, PipeAccessRights.ReadWrite, AccessControlType.Deny));
        var name = NewPipeName();
        await using var server = NamedPipeServerStreamAcl.Create(
            name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, security);

        var verifier = new CountingVerifier(new FixedVerifier(AuthenticityVerdict.Authentic));
        var client = new NtmPipeClient(name, verifier, Long, Long);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(ct));

        Assert.Equal(NtmClientFailure.NotAuthentic, ex.Failure);
        Assert.IsType<UnauthorizedAccessException>(ex.InnerException);
        Assert.Equal(0, verifier.Calls);
    }

    // ---------------------------------------------------------------- helpers

    private static async Task WriteErrorAsync(Stream pipe, string? requestId, string code, CancellationToken ct)
    {
        var json = $$$"""{"version":1,"requestId":"{{{requestId}}}","ok":false,"error":{"code":"{{{code}}}"}}""";
        await IpcFrameCodec.WriteFrameAsync(pipe, Encoding.UTF8.GetBytes(json), IpcProtocol.MaxResponseBytes, ct);
    }

    private sealed class FixedVerifier(AuthenticityVerdict verdict) : IServerAuthenticityVerifier
    {
        public AuthenticityVerdict Verify(NamedPipeClientStream connectedPipe) => verdict;
    }

    private sealed class CountingVerifier(IServerAuthenticityVerifier inner) : IServerAuthenticityVerifier
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public AuthenticityVerdict Verify(NamedPipeClientStream connectedPipe)
        {
            Interlocked.Increment(ref _calls);
            return inner.Verify(connectedPipe);
        }
    }

    private sealed class SequenceVerifier(params AuthenticityVerdict[] verdicts) : IServerAuthenticityVerifier
    {
        private int _next;

        public AuthenticityVerdict Verify(NamedPipeClientStream connectedPipe) =>
            verdicts[Math.Min(Interlocked.Increment(ref _next) - 1, verdicts.Length - 1)];
    }

    // One-shot raw pipe server: accepts one client, reads the request frame itself (the responder may do so too; a
    // refused client yields Frame == null), runs the script, then waits for the client to close.
    private sealed class ScriptedServer : IAsyncDisposable
    {
        private readonly NamedPipeServerStream _pipe;
        private readonly CancellationTokenSource _stop;

        public ScriptedServer(TimeSpan lifetime, Func<NamedPipeServerStream, CancellationToken, Task<byte[]?>> script)
        {
            Name = NewPipeName();
            _stop = new CancellationTokenSource(lifetime);
            _pipe = new NamedPipeServerStream(Name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            Session = RunAsync(script);
        }

        public string Name { get; }

        public Task Session { get; }

        public byte[]? Frame { get; private set; }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            try
            {
                await Session;
            }
            catch (OperationCanceledException)
            {
                // stopped on purpose
            }

            await _pipe.DisposeAsync();
            _stop.Dispose();
        }

        private async Task RunAsync(Func<NamedPipeServerStream, CancellationToken, Task<byte[]?>> script)
        {
            try
            {
                await _pipe.WaitForConnectionAsync(_stop.Token);
                Frame = await script(_pipe, _stop.Token);
                if (_pipe.IsConnected)
                {
                    _ = await _pipe.ReadAsync(new byte[1], _stop.Token);
                }
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or InvalidOperationException)
            {
                // the client went away or the test is over
            }
        }
    }
}
