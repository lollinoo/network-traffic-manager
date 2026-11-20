using System.Text;
using Microsoft.Extensions.Time.Testing;
using Ntm.Core.Policy;
using Ntm.Service.State;

namespace Ntm.Service.Tests.State;

public sealed class ServiceStateFileTests : IDisposable
{
    private const string ValidJson =
        """{"schemaVersion":1,"accepted":{"policyId":"p","revision":3,"contentSha256":"abc","acceptedUtc":"2026-11-19T20:00:00+00:00"}}""";

    private readonly string dir = Path.Combine(Path.GetTempPath(), "ntm-state-" + Guid.NewGuid().ToString("N"));
    private readonly FakeTimeProvider time = new(new DateTimeOffset(2026, 11, 19, 20, 0, 0, TimeSpan.Zero));
    private readonly string path;

    public ServiceStateFileTests()
    {
        Directory.CreateDirectory(dir);
        path = Path.Combine(dir, "service-state.json");
    }

    public void Dispose() => Directory.Delete(dir, recursive: true);

    private AcceptedRevision Revision(long revision = 7) =>
        new("policy-a", revision, new string('a', 64), time.GetUtcNow());

    [Fact]
    public void Read_MissingFile_ReturnsNullAndNotCorrupt()
    {
        var file = new ServiceStateFile(path);

        Assert.Null(file.Read());
        Assert.False(file.IsCorrupt);
    }

    [Fact]
    public void Read_MissingDirectory_ReturnsNullAndNotCorrupt()
    {
        var file = new ServiceStateFile(Path.Combine(dir, "nope", "service-state.json"));

        Assert.Null(file.Read());
        Assert.False(file.IsCorrupt);
    }

    [Fact]
    public void Write_ThenRead_RoundTrips()
    {
        var file = new ServiceStateFile(path);
        var expected = Revision();

        file.Write(expected);

        Assert.Equal(expected, new ServiceStateFile(path).Read());
        Assert.False(file.IsCorrupt);
    }

    [Fact]
    public void Write_UsesCamelCaseSchemaVersionOne()
    {
        new ServiceStateFile(path).Write(Revision());

        var text = File.ReadAllText(path);
        Assert.Contains("\"schemaVersion\": 1", text, StringComparison.Ordinal);
        Assert.Contains("\"accepted\"", text, StringComparison.Ordinal);
        Assert.Contains("\"policyId\": \"policy-a\"", text, StringComparison.Ordinal);
        Assert.Contains("\"contentSha256\"", text, StringComparison.Ordinal);
        Assert.Contains("\"acceptedUtc\"", text, StringComparison.Ordinal);
        Assert.False(File.ReadAllBytes(path).AsSpan().StartsWith(Encoding.UTF8.GetPreamble()));
    }

    [Fact]
    public void Write_OverExistingFile_ReplacesAndLeavesNoTempFile()
    {
        var file = new ServiceStateFile(path);
        file.Write(Revision(1));

        file.Write(Revision(2));

        Assert.Equal(2, file.Read()!.Revision);
        Assert.Equal([path], Directory.GetFiles(dir));
    }

    [Fact]
    public void Write_ReplaceFails_KeepsOldFileAndLeavesNoTempFile()
    {
        var file = new ServiceStateFile(path);
        file.Write(Revision(1));

        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Assert.ThrowsAny<IOException>(() => file.Write(Revision(2)));
        }

        Assert.Equal([path], Directory.GetFiles(dir));
        Assert.Equal(1, file.Read()!.Revision);
    }

    [Fact]
    public void Write_MoveFails_LeavesNoTempFile()
    {
        Directory.CreateDirectory(path);

        Assert.ThrowsAny<Exception>(() => new ServiceStateFile(path).Write(Revision()));

        Assert.Empty(Directory.GetFiles(dir));
    }

    [Fact]
    public void Read_StrayTempFile_IsIgnored()
    {
        File.WriteAllText(path + ".deadbeef.tmp", "{ half");
        var file = new ServiceStateFile(path);

        Assert.Null(file.Read());
        Assert.False(file.IsCorrupt);
    }

    [Fact]
    public void Read_ValidDocument_ParsesIt()
    {
        File.WriteAllText(path, ValidJson);

        var read = new ServiceStateFile(path).Read();

        Assert.Equal(new AcceptedRevision("p", 3, "abc", time.GetUtcNow()), read);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("{ \"schemaVersion\": 1, \"accepted\": ")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("""{"schemaVersion":2,"accepted":{"policyId":"p","revision":3,"contentSha256":"abc","acceptedUtc":"2026-11-19T20:00:00+00:00"}}""")]
    [InlineData("""{"schemaVersion":0,"accepted":{"policyId":"p","revision":3,"contentSha256":"abc","acceptedUtc":"2026-11-19T20:00:00+00:00"}}""")]
    [InlineData("""{"schemaVersion":1}""")]
    [InlineData("""{"schemaVersion":1,"accepted":null}""")]
    [InlineData("""{"schemaVersion":1,"accepted":{"policyId":"p","revision":3,"contentSha256":"abc"}}""")]
    [InlineData("""{"schemaVersion":1,"accepted":{"policyId":null,"revision":3,"contentSha256":"abc","acceptedUtc":"2026-11-19T20:00:00+00:00"}}""")]
    [InlineData("""{"schemaVersion":1,"accepted":{"policyId":"","revision":3,"contentSha256":"abc","acceptedUtc":"2026-11-19T20:00:00+00:00"}}""")]
    [InlineData("""{"schemaVersion":1,"accepted":{"policyId":"p","revision":0,"contentSha256":"abc","acceptedUtc":"2026-11-19T20:00:00+00:00"}}""")]
    [InlineData("""{"schemaVersion":1,"accepted":{"policyId":"p","revision":-4,"contentSha256":"abc","acceptedUtc":"2026-11-19T20:00:00+00:00"}}""")]
    [InlineData("""{"schemaVersion":1,"accepted":{"policyId":"p","revision":"3","contentSha256":"abc","acceptedUtc":"2026-11-19T20:00:00+00:00"}}""")]
    [InlineData("""{"schemaVersion":1,"accepted":{"policyId":"p","revision":3,"contentSha256":"","acceptedUtc":"2026-11-19T20:00:00+00:00"}}""")]
    [InlineData("""{"schemaVersion":1,"accepted":{"policyId":"p","revision":3,"contentSha256":"abc","acceptedUtc":"yesterday"}}""")]
    public void Read_CorruptContent_ReturnsNullAndIsCorrupt(string content)
    {
        File.WriteAllText(path, content);
        var file = new ServiceStateFile(path);

        Assert.Null(file.Read());
        Assert.True(file.IsCorrupt);
    }

    [Theory]
    [InlineData("""{"schemaVersion":1,"latch":null,"accepted":{"policyId":"p","revision":3,"contentSha256":"abc","acceptedUtc":"2026-11-19T20:00:00+00:00"}}""")]
    [InlineData("""{"schemaVersion":1,"accepted":{"policyId":"p","revision":3,"contentSha256":"abc","acceptedUtc":"2026-11-19T20:00:00+00:00","extra":1}}""")]
    [InlineData("""{"schemaVersion":1,"schemaVersion":1,"accepted":{"policyId":"p","revision":3,"contentSha256":"abc","acceptedUtc":"2026-11-19T20:00:00+00:00"}}""")]
    [InlineData("""{"schemaVersion":1,"accepted":{"policyId":"p","policyId":"q","revision":3,"contentSha256":"abc","acceptedUtc":"2026-11-19T20:00:00+00:00"}}""")]
    public void Read_UnknownOrDuplicateMember_ReturnsNullAndIsCorrupt(string content)
    {
        File.WriteAllText(path, content);
        var file = new ServiceStateFile(path);

        Assert.Null(file.Read());
        Assert.True(file.IsCorrupt);
    }

    [Fact]
    public void Read_Utf8Bom_IsCorrupt()
    {
        File.WriteAllBytes(path, [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(ValidJson)]);
        var file = new ServiceStateFile(path);

        Assert.Null(file.Read());
        Assert.True(file.IsCorrupt);
    }

    [Fact]
    public void Read_TamperedAfterWrite_IsCorrupt()
    {
        var file = new ServiceStateFile(path);
        file.Write(Revision());
        File.WriteAllText(path, File.ReadAllText(path).Replace("\"revision\": 7", "\"revision\": 7, \"admin\": true", StringComparison.Ordinal));

        Assert.Null(file.Read());
        Assert.True(file.IsCorrupt);
    }

    [Fact]
    public void Read_CorruptFile_IsNotDeleted()
    {
        File.WriteAllText(path, "garbage");

        new ServiceStateFile(path).Read();

        Assert.Equal("garbage", File.ReadAllText(path));
    }

    [Fact]
    public void Read_FileLockedByAnotherProcess_IsCorruptAndKeepsFile()
    {
        File.WriteAllText(path, ValidJson);
        var file = new ServiceStateFile(path);

        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Assert.Null(file.Read());
            Assert.True(file.IsCorrupt);
        }

        Assert.NotNull(file.Read());
        Assert.False(file.IsCorrupt);
    }

    [Fact]
    public void Write_OverCorruptFile_ReplacesItAndNextReadIsClean()
    {
        File.WriteAllText(path, "garbage");
        var file = new ServiceStateFile(path);
        Assert.Null(file.Read());
        Assert.True(file.IsCorrupt);

        file.Write(Revision());

        Assert.Equal(Revision(), file.Read());
        Assert.False(file.IsCorrupt);
    }
}
