using Ntm.Contracts;
using Ntm.Ui.Ipc;
using Ntm.Ui.Presentation;

namespace Ntm.Ui.Tests;

public class ServiceErrorMapperTests
{
    private const string Secret = "SECRET-DETAIL-C:\\Users\\mario\\policy.json";

    public static TheoryData<NtmClientFailure> Failures()
    {
        var data = new TheoryData<NtmClientFailure>();
        foreach (var failure in Enum.GetValues<NtmClientFailure>())
        {
            data.Add(failure);
        }

        return data;
    }

    public static TheoryData<IpcErrorCode> ServerErrors()
    {
        var data = new TheoryData<IpcErrorCode>();
        foreach (var code in Enum.GetValues<IpcErrorCode>())
        {
            data.Add(code);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Failures))]
    public void Map_EveryClientFailure_ReturnsSpecificMessage(NtmClientFailure failure)
    {
        var message = ServiceErrorMapper.Map(new NtmServiceException(failure));

        Assert.False(string.IsNullOrWhiteSpace(message.Text));
        Assert.NotEqual("UNEXPECTED_ERROR", message.Code);
        Assert.NotEqual("UNKNOWN", message.Code);
        Assert.DoesNotContain("Condizione segnalata", message.Text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(NtmClientFailure.NotInstalled, "CLIENT_NOT_INSTALLED", MessageSeverity.Error)]
    [InlineData(NtmClientFailure.NotRunning, "CLIENT_NOT_RUNNING", MessageSeverity.Error)]
    [InlineData(NtmClientFailure.NotAuthentic, "CLIENT_NOT_AUTHENTIC", MessageSeverity.Error)]
    [InlineData(NtmClientFailure.Timeout, "CLIENT_TIMEOUT", MessageSeverity.Warning)]
    [InlineData(NtmClientFailure.Busy, "CLIENT_BUSY", MessageSeverity.Warning)]
    [InlineData(NtmClientFailure.ProtocolMismatch, "CLIENT_PROTOCOL_MISMATCH", MessageSeverity.Error)]
    [InlineData(NtmClientFailure.ServerError, "CLIENT_SERVER_ERROR", MessageSeverity.Error)]
    public void Map_ClientFailure_UsesMatchingCodeAndSeverity(NtmClientFailure failure, string code, MessageSeverity severity)
    {
        var message = ServiceErrorMapper.Map(new NtmServiceException(failure));

        Assert.Equal(code, message.Code);
        Assert.Equal(severity, message.Severity);
        Assert.Equal(MessageCatalog.For(code), message);
    }

    [Theory]
    [MemberData(nameof(ServerErrors))]
    public void Map_EveryIpcErrorCode_ReturnsSpecificMessage(IpcErrorCode error)
    {
        var message = ServiceErrorMapper.Map(new NtmServiceException(NtmClientFailure.ServerError, error));

        Assert.False(string.IsNullOrWhiteSpace(message.Text));
        Assert.NotEqual("UNEXPECTED_ERROR", message.Code);
        Assert.NotEqual("UNKNOWN", message.Code);
        Assert.DoesNotContain("Condizione segnalata", message.Text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(IpcErrorCode.RateLimited, "RATE_LIMITED", MessageSeverity.Info)]
    [InlineData(IpcErrorCode.AccessDenied, "ACCESS_DENIED", MessageSeverity.Error)]
    [InlineData(IpcErrorCode.InternalError, "INTERNAL_ERROR", MessageSeverity.Error)]
    [InlineData(IpcErrorCode.UnsupportedVersion, "UNSUPPORTED_VERSION", MessageSeverity.Error)]
    [InlineData(IpcErrorCode.Busy, "BUSY", MessageSeverity.Warning)]
    [InlineData(IpcErrorCode.Timeout, "TIMEOUT", MessageSeverity.Warning)]
    public void Map_ServerError_UsesWireCode(IpcErrorCode error, string code, MessageSeverity severity)
    {
        var message = ServiceErrorMapper.Map(new NtmServiceException(NtmClientFailure.ServerError, error));

        Assert.Equal(code, message.Code);
        Assert.Equal(severity, message.Severity);
    }

    [Fact]
    public void Map_ServerFailureWithoutErrorCode_UsesGenericServerError()
    {
        var message = ServiceErrorMapper.Map(new NtmServiceException(NtmClientFailure.ServerError));

        Assert.Equal("CLIENT_SERVER_ERROR", message.Code);
    }

    [Fact]
    public void Map_UndefinedIpcErrorCode_UsesGenericServerError()
    {
        var message = ServiceErrorMapper.Map(new NtmServiceException(NtmClientFailure.ServerError, (IpcErrorCode)999));

        Assert.Equal("CLIENT_SERVER_ERROR", message.Code);
    }

    [Fact]
    public void Map_BusyWithRetryAfter_MentionsRoundedUpSeconds()
    {
        var message = ServiceErrorMapper.Map(
            new NtmServiceException(NtmClientFailure.Busy, IpcErrorCode.Busy, TimeSpan.FromSeconds(2.2)));

        Assert.Equal("CLIENT_BUSY_RETRY", message.Code);
        Assert.Equal(MessageSeverity.Warning, message.Severity);
        Assert.Contains("3 secondi", message.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Map_BusyWithZeroRetryAfter_UsesPlainBusyMessage()
    {
        var message = ServiceErrorMapper.Map(new NtmServiceException(NtmClientFailure.Busy, null, TimeSpan.Zero));

        Assert.Equal("CLIENT_BUSY", message.Code);
    }

    [Fact]
    public void Map_UndefinedFailure_ReturnsGenericError()
    {
        var message = ServiceErrorMapper.Map(new NtmServiceException((NtmClientFailure)99));

        Assert.Equal("UNEXPECTED_ERROR", message.Code);
    }

    [Theory]
    [InlineData(typeof(InvalidOperationException))]
    [InlineData(typeof(IOException))]
    [InlineData(typeof(NullReferenceException))]
    public void Map_OtherException_ReturnsGenericErrorWithoutExceptionText(Type type)
    {
        var ex = (Exception)Activator.CreateInstance(type, Secret)!;

        var message = ServiceErrorMapper.Map(ex);

        Assert.Equal("UNEXPECTED_ERROR", message.Code);
        Assert.Equal(MessageSeverity.Error, message.Severity);
        Assert.StartsWith("Errore: ", message.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("SECRET", message.Text, StringComparison.Ordinal);
        Assert.DoesNotContain(type.Name, message.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Map_ServiceExceptionWithSecretInnerException_DoesNotLeakIt()
    {
        var ex = new NtmServiceException(
            NtmClientFailure.NotRunning, null, null, new InvalidOperationException(Secret));

        var message = ServiceErrorMapper.Map(ex);

        Assert.DoesNotContain("SECRET", message.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("SECRET", message.Code, StringComparison.Ordinal);
    }

    [Fact]
    public void Map_ServiceExceptionFromMessageConstructor_DoesNotLeakMessage()
    {
        var message = ServiceErrorMapper.Map(new NtmServiceException(Secret));

        Assert.DoesNotContain("SECRET", message.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Map_Null_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => ServiceErrorMapper.Map(null!));
    }
}
