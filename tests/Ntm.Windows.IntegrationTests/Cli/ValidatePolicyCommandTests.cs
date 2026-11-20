using System.Text;
using System.Text.Json;
using Ntm.Cli.Commands;
using Ntm.Windows.IntegrationTests.TestSupport;

namespace Ntm.Windows.IntegrationTests.Cli;

public class ValidatePolicyCommandTests
{
    private static string Example(string name) => Path.Combine(AppContext.BaseDirectory, "policies", "examples", name);

    private static (int Exit, JsonDocument Out, string Err) Run(string path)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var exit = new ValidatePolicyCommand(TimeProvider.System, stdout, stderr).Run(path);
        return (exit, JsonDocument.Parse(stdout.ToString().Length == 0 ? "{}" : stdout.ToString()), stderr.ToString());
    }

    [Theory]
    [InlineData("diagnostics-only.json", "ntm-x-pilot")]
    [InlineData("approved-routes-inert.json", "ntm-x-example")]
    public void Run_InertExample_ExitsZeroValidDiagnosticsOnly(string example, string policyId)
    {
        var (exit, output, err) = Run(Example(example));

        Assert.Equal(0, exit);
        Assert.Equal("", err);
        var root = output.RootElement;
        Assert.True(root.GetProperty("valid").GetBoolean());
        Assert.Equal("DiagnosticsOnly", root.GetProperty("mode").GetString());
        Assert.Equal(policyId, root.GetProperty("policyId").GetString());
        Assert.Equal(1, root.GetProperty("revision").GetInt64());
        Assert.True(root.TryGetProperty("killSwitch", out _));
        Assert.Equal(JsonValueKind.Array, root.GetProperty("issues").ValueKind);
    }

    [Fact]
    public void Run_UnknownField_ExitsOneWithUnknownFieldIssueAndNoValue()
    {
        using var temp = new TempDirectory();
        var path = temp.Combine("bad.json");
        var json = File.ReadAllText(Example("diagnostics-only.json"));
        File.WriteAllText(path, "{\"bogusField\":\"SECRET-VALUE\"," + json.TrimStart()[1..]);

        var (exit, output, _) = Run(path);

        Assert.Equal(1, exit);
        var root = output.RootElement;
        Assert.False(root.GetProperty("valid").GetBoolean());
        Assert.Equal("DiagnosticsOnly", root.GetProperty("mode").GetString());
        Assert.Equal(JsonValueKind.Null, root.GetProperty("policyId").ValueKind);
        var issue = root.GetProperty("issues").EnumerateArray().Single(i => i.GetProperty("code").GetString() == "UNKNOWN_FIELD");
        Assert.Equal("Error", issue.GetProperty("severity").GetString());
        Assert.StartsWith("/", issue.GetProperty("path").GetString(), StringComparison.Ordinal);
        Assert.DoesNotContain("SECRET-VALUE", output.RootElement.GetRawText(), StringComparison.Ordinal);
    }

    [Fact]
    public void Run_MalformedJson_ExitsOneWithPolicyMalformed()
    {
        using var temp = new TempDirectory();
        var path = temp.Combine("garbage.json");
        File.WriteAllText(path, "{ not json", Encoding.UTF8);

        var (exit, output, _) = Run(path);

        Assert.Equal(1, exit);
        Assert.Contains(output.RootElement.GetProperty("issues").EnumerateArray(), i => i.GetProperty("code").GetString() == "POLICY_MALFORMED");
    }

    [Fact]
    public void Run_MissingFile_ExitsThreeWithMissingCodeOnStderr()
    {
        using var temp = new TempDirectory();

        var (exit, _, err) = Run(temp.Combine("nope.json"));

        Assert.Equal(3, exit);
        using var error = JsonDocument.Parse(err);
        Assert.False(error.RootElement.GetProperty("ok").GetBoolean());
        Assert.Equal("MISSING", error.RootElement.GetProperty("code").GetString());
        Assert.False(string.IsNullOrEmpty(error.RootElement.GetProperty("message").GetString()));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Run_BlankPath_ExitsThreeWithPathInvalidCode(string path)
    {
        var (exit, output, err) = Run(path);

        Assert.Equal(3, exit);
        Assert.Equal(JsonValueKind.Object, output.RootElement.ValueKind);
        Assert.False(output.RootElement.TryGetProperty("valid", out _));
        using var error = JsonDocument.Parse(err);
        Assert.Equal("PATH_INVALID", error.RootElement.GetProperty("code").GetString());
    }

    [Fact]
    public void Run_EmptyFile_ExitsThreeWithEmptyCode()
    {
        using var temp = new TempDirectory();
        var path = temp.Combine("empty.json");
        File.WriteAllBytes(path, []);

        var (exit, _, err) = Run(path);

        Assert.Equal(3, exit);
        using var error = JsonDocument.Parse(err);
        Assert.Equal("EMPTY", error.RootElement.GetProperty("code").GetString());
    }

    [Fact]
    public void Run_TooLargeFile_ExitsThreeWithTooLargeCode()
    {
        using var temp = new TempDirectory();
        var path = temp.Combine("big.json");
        File.WriteAllBytes(path, new byte[300 * 1024]);

        var (exit, _, err) = Run(path);

        Assert.Equal(3, exit);
        using var error = JsonDocument.Parse(err);
        Assert.Equal("TOO_LARGE", error.RootElement.GetProperty("code").GetString());
    }
}
