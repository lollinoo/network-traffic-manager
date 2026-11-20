using System.Text.Json;
using Ntm.Contracts.Dto;
using Ntm.Ui.Presentation;

namespace Ntm.Ui.Tests;

public class MessageCatalogTests
{
    private static readonly string[] ForbiddenWords = ["protett", "sicur", "garantit", "certificat"];

    public static TheoryData<NtmStatusCode> StatusCodes()
    {
        var data = new TheoryData<NtmStatusCode>();
        foreach (var code in Enum.GetValues<NtmStatusCode>())
        {
            data.Add(code);
        }

        return data;
    }

    private static string Wire(NtmStatusCode code) => JsonSerializer.Deserialize<string>(JsonSerializer.Serialize(code))!;

    [Theory]
    [MemberData(nameof(StatusCodes))]
    public void For_EveryStatusCodeWireString_ReturnsSpecificMessage(NtmStatusCode status)
    {
        var wire = Wire(status);

        var message = MessageCatalog.For(wire);

        Assert.Equal(wire, message.Code);
        Assert.False(string.IsNullOrWhiteSpace(message.Text));
        Assert.DoesNotContain("Condizione segnalata", message.Text, StringComparison.Ordinal);
        Assert.DoesNotContain(wire, message.Text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("VPN_STATE_UNKNOWN", MessageSeverity.Warning)]
    [InlineData("POLICY_INVALID", MessageSeverity.Error)]
    [InlineData("NO_APPROVAL", MessageSeverity.Info)]
    [InlineData("ROUTE_CONFLICT", MessageSeverity.Error)]
    [InlineData("ENFORCEMENT_SUSPECTED", MessageSeverity.Warning)]
    [InlineData("PROXY_UNAVAILABLE", MessageSeverity.Warning)]
    [InlineData("DNS_FAILURE", MessageSeverity.Warning)]
    [InlineData("ROLLBACK_INCOMPLETE", MessageSeverity.Error)]
    [InlineData("EXPORT_DONE", MessageSeverity.Info)]
    [InlineData("EXPORT_FAILED", MessageSeverity.Error)]
    [InlineData("RATE_LIMITED", MessageSeverity.Info)]
    [InlineData("ACCESS_DENIED", MessageSeverity.Error)]
    public void For_KnownCode_HasExpectedSeverity(string code, MessageSeverity severity)
    {
        Assert.Equal(severity, MessageCatalog.For(code).Severity);
    }

    [Theory]
    [InlineData("NO_APPROVAL", MessageSeverity.Info, "Informazione:")]
    [InlineData("DNS_FAILURE", MessageSeverity.Warning, "Attenzione:")]
    [InlineData("ROUTE_CONFLICT", MessageSeverity.Error, "Errore:")]
    public void For_KnownCode_TextStartsWithSeverityPrefix(string code, MessageSeverity severity, string prefix)
    {
        var message = MessageCatalog.For(code);

        Assert.Equal(severity, message.Severity);
        Assert.StartsWith(prefix + " ", message.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void For_UnknownCode_ReturnsGenericWarningWithCode()
    {
        var message = MessageCatalog.For("SOMETHING_NEW");

        Assert.Equal("SOMETHING_NEW", message.Code);
        Assert.Equal(MessageSeverity.Warning, message.Severity);
        Assert.StartsWith("Attenzione: ", message.Text, StringComparison.Ordinal);
        Assert.Contains("SOMETHING_NEW", message.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void For_CodeWithFormatSyntax_IsTreatedAsUnknown()
    {
        var message = MessageCatalog.For("{0}");

        Assert.Equal(MessageSeverity.Warning, message.Severity);
        Assert.Contains("{0}", message.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void For_ExportFailedWithDetail_FillsPlaceholder()
    {
        var message = MessageCatalog.For("EXPORT_FAILED", "accesso negato");

        Assert.Equal(MessageSeverity.Error, message.Severity);
        Assert.Contains("accesso negato", message.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("{0}", message.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void For_EveryKnownMessage_AvoidsCertificationWording()
    {
        var codes = Enum.GetValues<NtmStatusCode>().Select(Wire)
            .Concat(["EXPORT_DONE", "EXPORT_FAILED", "RATE_LIMITED", "ACCESS_DENIED", "SOMETHING_NEW"]);

        foreach (var code in codes)
        {
            var text = MessageCatalog.For(code).Text;
            foreach (var word in ForbiddenWords)
            {
                Assert.DoesNotContain(word, text, StringComparison.OrdinalIgnoreCase);
            }
        }
    }
}
