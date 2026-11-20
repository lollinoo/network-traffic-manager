using System.ComponentModel;
using System.Diagnostics;
using System.Security;
using System.ServiceProcess;
using Ntm.Service.Audit;

namespace Ntm.Service.Tests.Audit;

public sealed class EventLogSinkTests
{
    private static readonly IReadOnlyDictionary<string, string> NoContext = new Dictionary<string, string>();

    private static AuditRecord Record(
        int? eventId = 1200,
        AuditSeverity severity = AuditSeverity.Information,
        IReadOnlyDictionary<string, string>? context = null,
        string? policyId = "pol-1",
        long? revision = 7,
        string? state = "Monitoring",
        int suppressed = 0) =>
        new(1, new DateTimeOffset(2026, 11, 19, 12, 0, 0, TimeSpan.Zero), eventId, severity, "POLICY_ACCEPTED",
            "1.2.3", policyId, revision, "ABCDEFGHIJKL", state, context ?? NoContext, suppressed);

    private sealed class Writes
    {
        public List<(string Message, EventLogEntryType Type, int Id)> Items { get; } = [];

        public void Add(string message, EventLogEntryType type, int id) => Items.Add((message, type, id));
    }

    [Fact]
    public void Write_SourceNotRegistered_DoesNotWriteAndDoesNotThrow()
    {
        var writes = new Writes();
        var sink = new EventLogSink(() => false, writes.Add);

        sink.Write(Record());

        Assert.Empty(writes.Items);
    }

    [Fact]
    public void Write_SourceNotRegistered_ChecksRegistrationOnlyOnce()
    {
        var checks = 0;
        var sink = new EventLogSink(() => { checks++; return false; }, new Writes().Add);

        sink.Write(Record());
        sink.Write(Record());

        Assert.Equal(1, checks);
    }

    [Fact]
    public void Write_SourceRegistered_WritesExactMessageTypeAndId()
    {
        var writes = new Writes();
        var sink = new EventLogSink(() => true, writes.Add);

        sink.Write(Record(context: new Dictionary<string, string> { ["mode"] = "DiagnosticsOnly" }));

        var written = Assert.Single(writes.Items);
        Assert.Equal(
            "code=POLICY_ACCEPTED policy=pol-1@7 corr=ABCDEFGHIJKL ver=1.2.3 state=Monitoring\nmode=DiagnosticsOnly",
            written.Message);
        Assert.Equal(EventLogEntryType.Information, written.Type);
        Assert.Equal(1200, written.Id);
    }

    [Theory]
    [InlineData((int)AuditSeverity.Information, EventLogEntryType.Information)]
    [InlineData((int)AuditSeverity.Warning, EventLogEntryType.Warning)]
    [InlineData((int)AuditSeverity.Error, EventLogEntryType.Error)]
    public void Write_Severity_MapsToEntryType(int severity, EventLogEntryType expected)
    {
        var writes = new Writes();
        var sink = new EventLogSink(() => true, writes.Add);

        sink.Write(Record(severity: (AuditSeverity)severity));

        Assert.Equal(expected, Assert.Single(writes.Items).Type);
    }

    [Fact]
    public void Write_RecordWithoutEventId_IsSkippedWithoutCheckingTheSource()
    {
        var writes = new Writes();
        var checks = 0;
        var sink = new EventLogSink(() => { checks++; return true; }, writes.Add);

        sink.Write(Record(eventId: null));

        Assert.Empty(writes.Items);
        Assert.Equal(0, checks);
    }

    [Fact]
    public void Write_SecurityException_DisablesAfterFirstFailureAndNeverRethrows()
    {
        var attempts = 0;
        var sink = new EventLogSink(() => true, (_, _, _) => { attempts++; throw new SecurityException("source not registered"); });

        sink.Write(Record());
        sink.Write(Record());
        sink.Write(Record());

        Assert.Equal(1, attempts);
    }

    [Fact]
    public void Write_InvalidOperationException_DisablesAfterFirstFailureAndNeverRethrows()
    {
        var attempts = 0;
        var sink = new EventLogSink(() => true, (_, _, _) => { attempts++; throw new InvalidOperationException("log unavailable"); });

        sink.Write(Record());
        sink.Write(Record());

        Assert.Equal(1, attempts);
    }

    [Fact]
    public void Write_TransientFailure_IsSwallowedAndSinkKeepsTrying()
    {
        var attempts = 0;
        var sink = new EventLogSink(() => true, (_, _, _) => { attempts++; throw new Win32Exception(5); });

        sink.Write(Record());
        sink.Write(Record());

        Assert.Equal(2, attempts);
    }

    [Fact]
    public void Write_SourceCheckThrowsSecurityException_DisablesAndDoesNotThrow()
    {
        var writes = new Writes();
        var checks = 0;
        var sink = new EventLogSink(() => { checks++; throw new SecurityException("denied"); }, writes.Add);

        sink.Write(Record());
        sink.Write(Record());

        Assert.Empty(writes.Items);
        Assert.Equal(1, checks);
    }

    [Theory]
    [InlineData("io")]
    [InlineData("win32")]
    [InlineData("argument")]
    [InlineData("unauthorized")]
    [InlineData("invalid")]
    [InlineData("other")]
    public void Write_SourceCheckFails_FailsClosedForGoodAndDoesNotThrow(string failure)
    {
        var writes = new Writes();
        var checks = 0;
        var sink = new EventLogSink(
            () =>
            {
                checks++;
                throw failure switch
                {
                    "io" => new IOException("registry hive busy"),
                    "win32" => new Win32Exception(5),
                    "argument" => new ArgumentException("bad key"),
                    "unauthorized" => new UnauthorizedAccessException("denied"),
                    "invalid" => new InvalidOperationException("closed"),
                    _ => new NotSupportedException("other"),
                };
            },
            writes.Add);

        var ex = Xunit.Record.Exception(() =>
        {
            sink.Write(Record());
            sink.Write(Record());
        });

        Assert.Null(ex);
        Assert.Empty(writes.Items);
        Assert.Equal(1, checks);
    }

    [Fact]
    public void Format_AllFields_ProducesHeaderThenOneLinePerContextEntry()
    {
        var context = new Dictionary<string, string> { ["a"] = "1", ["b"] = "two" };

        var message = EventLogMessageFormatter.Format(Record(context: context, suppressed: 3));

        Assert.Equal(
            "code=POLICY_ACCEPTED policy=pol-1@7 corr=ABCDEFGHIJKL ver=1.2.3 state=Monitoring\na=1\nb=two\nsuppressed=3",
            message);
    }

    [Fact]
    public void Format_CallerIdentityKeys_AreNeverWritten()
    {
        // The Application log is readable by every interactive user: the identity stays in the JSONL file (T23).
        var context = new Dictionary<string, string>
        {
            ["operation"] = "ReloadPolicy",
            ["callerSid"] = "S-1-5-21-1111111111-2222222222-3333333333-1001",
            ["sessionId"] = "3",
            ["clientPid"] = "4242",
            ["reason"] = "ACCESS_DENIED",
        };

        var message = EventLogMessageFormatter.Format(Record(context: context));

        Assert.Equal(
            "code=POLICY_ACCEPTED policy=pol-1@7 corr=ABCDEFGHIJKL ver=1.2.3 state=Monitoring\noperation=ReloadPolicy\nreason=ACCESS_DENIED",
            message);
    }

    [Fact]
    public void Write_CallerIdentityKeys_AreNeverHandedToTheEventLog()
    {
        var writes = new Writes();
        var sink = new EventLogSink(() => true, writes.Add);
        var context = new Dictionary<string, string>
        {
            ["callerSid"] = "S-1-5-21-1111111111-2222222222-3333333333-1001",
            ["sessionId"] = "3",
            ["clientPid"] = "4242",
        };

        sink.Write(Record(eventId: 1600, context: context));

        var message = Assert.Single(writes.Items).Message;
        Assert.DoesNotContain("S-1-5", message, StringComparison.Ordinal);
        Assert.DoesNotContain("callerSid", message, StringComparison.Ordinal);
        Assert.DoesNotContain("sessionId", message, StringComparison.Ordinal);
        Assert.DoesNotContain("clientPid", message, StringComparison.Ordinal);
        Assert.Equal("code=POLICY_ACCEPTED policy=pol-1@7 corr=ABCDEFGHIJKL ver=1.2.3 state=Monitoring", message);
    }

    [Fact]
    public void Format_NoPolicyNoState_UsesDashPlaceholders()
    {
        var message = EventLogMessageFormatter.Format(Record(policyId: null, revision: null, state: null));

        Assert.Equal("code=POLICY_ACCEPTED policy=-@- corr=ABCDEFGHIJKL ver=1.2.3 state=-", message);
    }

    [Fact]
    public void Format_PercentNulAndLineBreaksInValues_AreNeutralised()
    {
        var context = new Dictionary<string, string> { ["addr"] = "fe80::1%12\0x\r\ny" };

        var message = EventLogMessageFormatter.Format(Record(context: context));

        var line = message.Split('\n')[1];
        Assert.Equal("addr=fe80::1％12x y", line);
        Assert.DoesNotContain('%', message);
        Assert.DoesNotContain('\0', message);
    }

    [Fact]
    public void Format_HugeContext_IsCappedAtEightKilobytes()
    {
        var context = new Dictionary<string, string>();
        for (var i = 0; i < 50; i++)
        {
            context["k" + i] = new string('x', 1000);
        }

        var message = EventLogMessageFormatter.Format(Record(context: context));

        Assert.Equal(EventLogMessageFormatter.MaxChars, message.Length);
        Assert.StartsWith("code=POLICY_ACCEPTED ", message, StringComparison.Ordinal);
    }

    [Fact]
    public void Format_CapFallsInsideSurrogatePair_DoesNotSplitIt()
    {
        var headerLength = EventLogMessageFormatter.Format(Record()).Length;
        var filler = EventLogMessageFormatter.MaxChars - 1 - headerLength - "\nk=".Length;
        var context = new Dictionary<string, string> { ["k"] = new string('x', filler) + "\U0001F600" };

        var message = EventLogMessageFormatter.Format(Record(context: context));

        Assert.Equal(EventLogMessageFormatter.MaxChars - 1, message.Length);
        Assert.Equal('x', message[^1]);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void IsSourceRegistered_RealMachine_MatchesWhetherTheMsiServiceIsInstalled()
    {
        // The MSI registers the event source and the service in the same component, so the service is an independent
        // witness: false on a clean build or CI machine, true where the product is installed.
        var serviceInstalled = ServiceController.GetServices().Any(s =>
            string.Equals(s.ServiceName, "NetworkTrafficManager", StringComparison.OrdinalIgnoreCase));

        Assert.Equal(serviceInstalled, EventLogSink.IsSourceRegistered());
    }
}
