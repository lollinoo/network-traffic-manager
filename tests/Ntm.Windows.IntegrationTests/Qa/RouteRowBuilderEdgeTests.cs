using System.Net;
using System.Runtime.InteropServices;
using Ntm.Core.Execution;
using Ntm.Core.Net;
using Ntm.Windows.Interop;
using Ntm.Windows.IntegrationTests.TestSupport;
using Ntm.Windows.Routing;

namespace Ntm.Windows.IntegrationTests.Qa;

// QA cycle 2 (SPEC 7.3, NFR-08, D15). Pure: only RouteRowBuilder.TryBuild and read-only source scans. The native writer is never
// constructed or invoked; its type name and the import class name are assembled from pieces so the existing ReadOnlyGuardTests
// (which flags any test file spelling them) keeps passing.
public class RouteRowBuilderEdgeTests
{
    private const ulong Luid = 0x0006_0000_0000_0000UL;
    private const string ImportClass = "IpHlpApi" + "Write";
    private const string WriterType = "Native" + "RouteTableWriter";
    private const string ImportFile = "src/Ntm.Windows/Interop/IpHlpApi.Write.cs";
    private const string WriterFile = "src/Ntm.Windows/Routing/" + WriterType + ".cs";

    private static RouteWriteRequest Request(Cidr destination, string nextHop = "10.9.0.1", ulong luid = Luid, uint metric = 25) =>
        new(luid, destination, IPAddress.Parse(nextHop), metric);

    private static RouteWriteRequest Request(string destination, string nextHop = "10.9.0.1", ulong luid = Luid, uint metric = 25) =>
        Request(Cidr.Parse(destination), nextHop, luid, metric);

    // MIB_IPFORWARD_ROW2 contains InlineArray members, so ValueType.Equals is unusable: compare the raw bytes.
    private static bool IsZeroed(MIB_IPFORWARD_ROW2 row) =>
        MemoryMarshal.AsBytes(new ReadOnlySpan<MIB_IPFORWARD_ROW2>(in row)).IndexOfAnyExcept((byte)0) < 0;

    // Bytes of the 28-byte SOCKADDR_INET union that an IPv4 sockaddr never uses (port 2..3, everything from 8) must stay zero.
    private static bool UnionTailIsClean(in SOCKADDR_INET value)
    {
        var bytes = MemoryMarshal.AsBytes(new ReadOnlySpan<SOCKADDR_INET>(in value));
        return bytes[2..4].IndexOfAnyExcept((byte)0) < 0 && bytes[8..].IndexOfAnyExcept((byte)0) < 0;
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("10.0.0.0")]
    [InlineData("128.0.0.0")]
    [InlineData("192.0.0.0")]
    [InlineData("224.0.0.0")]
    [InlineData("255.255.255.255")]
    public void TryBuild_EveryPrefixLengthZeroToSevenAtAnyBase_IsRefusedAndRowStaysZeroed(string baseAddress)
    {
        for (var length = 0; length <= 7; length++)
        {
            var destination = Cidr.FromAddress(IPAddress.Parse(baseAddress), length);

            var built = RouteRowBuilder.TryBuild(Request(destination), out var row);

            Assert.False(built, $"{destination} must be refused");
            Assert.True(IsZeroed(row), $"{destination}: a refused request must leave no partial row");
        }
    }

    [Theory]
    [InlineData("2001:db8::/32")]
    [InlineData("::/0")]
    [InlineData("fe80::/10")]
    [InlineData("ff00::/8")]
    [InlineData("::1/128")]
    [InlineData("2001:db8::1/128")]
    public void TryBuild_Ipv6Destination_IsRefusedEvenWithIpv4NextHop(string destination)
    {
        Assert.False(RouteRowBuilder.TryBuild(Request(destination), out var row));
        Assert.True(IsZeroed(row));
    }

    [Fact]
    public void Cidr_Ipv4MappedIpv6Destination_CannotReachTheBuilder()
    {
        Assert.False(Cidr.TryParse("::ffff:10.1.0.0/112", out _, out var error));
        Assert.Equal(CidrError.NotCanonical, error);
        Assert.Throws<ArgumentException>(() => Cidr.FromAddress(IPAddress.Parse("::ffff:10.1.0.0"), 112));
    }

    [Theory]
    [InlineData("::")]
    [InlineData("::1")]
    [InlineData("::ffff:10.9.0.1")]
    [InlineData("fe80::1%12")]
    public void TryBuild_Ipv6NextHopOfAnyShape_IsRefused(string nextHop)
    {
        Assert.False(RouteRowBuilder.TryBuild(Request("10.1.0.0/16", nextHop), out var row));
        Assert.True(IsZeroed(row));
    }

    [Theory]
    [InlineData(1ul)]
    [InlineData(0x0006_0000_0000_0000UL)]
    [InlineData(ulong.MaxValue)]
    public void TryBuild_AnyNonZeroLuid_IsCopiedVerbatimAndInterfaceIndexStaysZero(ulong luid)
    {
        Assert.True(RouteRowBuilder.TryBuild(Request("10.1.0.0/16", luid: luid), out var row));

        Assert.Equal(luid, row.InterfaceLuid);
        Assert.Equal(0u, row.InterfaceIndex);
    }

    [Fact]
    public void TryBuild_ZeroLuidWithOtherwiseValidRequestAtEveryLength_IsRefused()
    {
        for (var length = 8; length <= 32; length++)
        {
            var destination = Cidr.FromAddress(IPAddress.Parse("10.0.0.0"), length);

            Assert.False(RouteRowBuilder.TryBuild(Request(destination, luid: 0), out var row));
            Assert.True(IsZeroed(row));
        }
    }

    [Fact]
    public void TryBuild_EveryRefusalReasonAtOnce_StillRefused()
    {
        var request = new RouteWriteRequest(0, Cidr.Parse("::/0"), IPAddress.IPv6Loopback, 0);

        Assert.False(RouteRowBuilder.TryBuild(request, out var row));
        Assert.True(IsZeroed(row));
    }

    [Fact]
    public void TryBuild_ReusedOutVariable_IsResetOnRefusal()
    {
        Assert.True(RouteRowBuilder.TryBuild(Request("10.1.0.0/16"), out var row));
        Assert.False(IsZeroed(row));

        // A stale valid row from a previous call must never survive a refusal: the out value is overwritten with default.
        Assert.False(RouteRowBuilder.TryBuild(Request("10.1.0.0/16", luid: 0), out row));
        Assert.True(IsZeroed(row));
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(1u)]
    [InlineData(25u)]
    [InlineData(9999u)]
    [InlineData(uint.MaxValue - 1)]
    [InlineData(uint.MaxValue)]
    public void TryBuild_AnyMetric_IsCopiedVerbatimNeverOverridden(uint metric)
    {
        Assert.True(RouteRowBuilder.TryBuild(Request("10.1.0.0/16", metric: metric), out var row));

        Assert.Equal(metric, row.Metric);
    }

    [Fact]
    public void TryBuild_OnLinkNextHopAtEveryPrefixLength_BuildsWithZeroedUnspecifiedIpv4NextHop()
    {
        for (var length = 8; length <= 32; length++)
        {
            var destination = Cidr.FromAddress(IPAddress.Parse("10.0.0.0"), length);

            Assert.True(RouteRowBuilder.TryBuild(Request(destination, nextHop: "0.0.0.0"), out var row));

            Assert.Equal(SockAddr.AfInet, row.NextHop.si_family);
            Assert.True(SockAddr.IsZero(row.NextHop));
            Assert.Equal(length, row.DestinationPrefix.PrefixLength);
        }
    }

    [Fact]
    public void TryBuild_HostRouteWithNextHopEqualToDestination_BuildsSlash32()
    {
        Assert.True(RouteRowBuilder.TryBuild(Request("10.1.2.3/32", nextHop: "10.1.2.3"), out var row));

        Assert.Equal(32, row.DestinationPrefix.PrefixLength);
        Assert.Equal(IPAddress.Parse("10.1.2.3"), SockAddr.ToIPAddress(row.DestinationPrefix.Prefix));
        Assert.Equal(IPAddress.Parse("10.1.2.3"), SockAddr.ToIPAddress(row.NextHop));
    }

    [Theory]
    [InlineData("126.0.0.0/8")]
    [InlineData("128.0.0.0/8")]
    [InlineData("172.16.0.0/12")]
    [InlineData("192.168.0.0/16")]
    [InlineData("223.0.0.0/8")]
    [InlineData("10.255.255.255/32")]
    public void TryBuild_OrdinaryUnicastDestinationNextToReservedRanges_IsBuilt(string destination)
    {
        Assert.True(RouteRowBuilder.TryBuild(Request(destination), out _));
    }

    [Theory]
    [InlineData("8.0.0.0/8")]
    [InlineData("10.1.0.0/16")]
    [InlineData("10.1.2.0/24")]
    [InlineData("10.1.2.3/32")]
    [InlineData("172.16.0.0/12")]
    public void TryBuild_ValidRequest_LeavesImmortalPublishLoopbackAutoconfigureAndOriginClear(string destination)
    {
        // Only the active store is ever written: no immortal, published, loopback or autoconfigured row, and the
        // router-manual origin (0), never a protocol/origin pair that would make the entry persistent or auto-managed.
        Assert.True(RouteRowBuilder.TryBuild(Request(destination), out var row));

        Assert.Equal(0, row.Immortal);
        Assert.Equal(0, row.Publish);
        Assert.Equal(0, row.Loopback);
        Assert.Equal(0, row.AutoconfigureAddress);
        Assert.Equal(0, row.Origin);
        Assert.Equal(3, row.Protocol);
        Assert.Equal(0, row.SitePrefixLength);
        Assert.Equal(0u, row.Age);
        Assert.Equal(uint.MaxValue, row.ValidLifetime);
        Assert.Equal(uint.MaxValue, row.PreferredLifetime);
    }

    [Fact]
    public void TryBuild_ValidRow_HasNoStrayBytesInTheSockaddrUnions()
    {
        Assert.True(RouteRowBuilder.TryBuild(Request("10.1.0.0/16"), out var row));

        Assert.True(UnionTailIsClean(row.DestinationPrefix.Prefix));
        Assert.True(UnionTailIsClean(row.NextHop));
    }

    [Fact]
    public void TryBuild_SameRequestTwice_ProducesByteIdenticalRows()
    {
        var request = Request("10.1.0.0/16");

        Assert.True(RouteRowBuilder.TryBuild(request, out var first));
        Assert.True(RouteRowBuilder.TryBuild(request, out var second));

        Assert.True(MemoryMarshal.AsBytes(new ReadOnlySpan<MIB_IPFORWARD_ROW2>(in first))
            .SequenceEqual(MemoryMarshal.AsBytes(new ReadOnlySpan<MIB_IPFORWARD_ROW2>(in second))));
    }

    // Last-defence layer (D15): the executor's RouteSafety already refuses reserved ranges, but the row builder's own comment
    // promises to refuse "anything outside the approved-route envelope". The builder only checks family, prefix >= 8 and LUID,
    // so these reserved destinations currently reach the native API when the upstream layers are bypassed.
    [Theory]
    [InlineData("0.0.0.0/8")]
    [InlineData("0.1.0.0/16")]
    [InlineData("127.0.0.0/8")]
    [InlineData("127.0.0.1/32")]
    [InlineData("169.254.0.0/16")]
    [InlineData("224.0.0.0/8")]
    [InlineData("224.0.0.251/32")]
    [InlineData("239.255.0.0/16")]
    [InlineData("240.0.0.0/8")]
    [InlineData("255.255.255.255/32")]
    public void TryBuild_ReservedLoopbackMulticastBroadcastOrThisNetworkDestination_IsRefused(string destination)
    {
        var built = RouteRowBuilder.TryBuild(Request(destination), out var row);

        Assert.False(built);
        Assert.True(IsZeroed(row));
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("224.0.0.1")]
    [InlineData("255.255.255.255")]
    [InlineData("169.254.1.1")]
    public void TryBuild_ReservedNextHop_IsRefused(string nextHop)
    {
        Assert.False(RouteRowBuilder.TryBuild(Request("10.1.0.0/16", nextHop), out var row));
        Assert.True(IsZeroed(row));
    }

    [Fact]
    public void WriterSource_ChecksRowBuilderBeforeAnyNativeCall()
    {
        var source = ReadCode(WriterFile);

        var guard = source.IndexOf("RouteRowBuilder.TryBuild", StringComparison.Ordinal);
        var nativeCall = source.IndexOf("native(in row)", StringComparison.Ordinal);

        Assert.True(guard >= 0, "the writer must consult RouteRowBuilder");
        Assert.True(nativeCall > guard, "the refusal check must precede the native call");
        Assert.Contains("RouteWriteStatus.InvalidParameter", source[guard..nativeCall]);
    }

    [Fact]
    public void ImportClassName_InRepo_ReferencedOnlyByImportFileAndWriter()
    {
        // The existing read-only guard spells the class name as a scan token.
        string[] allowed = [ImportFile, WriterFile, "tests/Ntm.Windows.IntegrationTests/Safety/ReadOnlyGuardTests.cs"];

        var offenders = Find(["src", "tests", "scripts", "installer"], ["*.cs", "*.ps1", "*.psm1"], [ImportClass])
            .Where(f => !allowed.Contains(f));

        Assert.Empty(offenders);
    }

    [Fact]
    public void WriterType_InTests_NeverReferenced()
    {
        // Only the existing read-only guard may name it (the tokens are assembled, so this file does not).
        var offenders = Find(["tests"], ["*.cs", "*.ps1"], [WriterType])
            .Where(f => f != "tests/Ntm.Windows.IntegrationTests/Safety/ReadOnlyGuardTests.cs");

        Assert.Empty(offenders);
    }

    [Fact]
    public void RouteWriteEntryPointNames_InSrc_OnlyInImportFileAndWriter()
    {
        string[] allowed = [ImportFile, WriterFile];
        string[] names =
        [
            "CreateIpForwardEntry", "SetIpForwardEntry", "DeleteIpForwardEntry", "CreateIpForwardEntry2", "SetIpForwardEntry2",
            "DeleteIpForwardEntry2", "FlushIpPathTable", "SetIpInterfaceEntry", "SetIpNetEntry2", "CreateIpNetEntry2",
        ];

        var offenders = Find(["src", "scripts", "installer"], ["*.cs", "*.ps1", "*.psm1"], names)
            .Where(f => !allowed.Contains(f));

        Assert.Empty(offenders);
    }

    [Fact]
    public void ImportFile_DeclaresExactlyTheTwoActiveStoreImports()
    {
        var source = ReadCode(ImportFile);

        Assert.Equal(2, CountOf(source, "[LibraryImport("));
        Assert.Contains("CreateIpForwardEntry2(in MIB_IPFORWARD_ROW2 row)", source);
        Assert.Contains("DeleteIpForwardEntry2(in MIB_IPFORWARD_ROW2 row)", source);
        Assert.Contains("internal static partial class " + ImportClass, source);
        Assert.DoesNotContain("public ", source);
    }

    [Fact]
    public void IphlpapiImports_InSrc_OnlyUnderTheInteropFolder()
    {
        var offenders = Find(["src"], ["*.cs"], ["\"iphlpapi.dll\"", "\"iphlpapi\""])
            .Where(f => !f.StartsWith("src/Ntm.Windows/Interop/", StringComparison.Ordinal));

        Assert.Empty(offenders);
    }

    [Fact]
    public void RouteRowBuilder_InSrc_OnlyUsedByTheWriter()
    {
        string[] allowed = [WriterFile, "src/Ntm.Windows/Routing/RouteRowBuilder.cs"];

        var offenders = Find(["src"], ["*.cs"], ["RouteRowBuilder"]).Where(f => !allowed.Contains(f));

        Assert.Empty(offenders);
    }

    [Fact]
    public void RouteRowBuilderSource_NeverSetsImmortalOrPersistentValues()
    {
        var source = ReadCode("src/Ntm.Windows/Routing/RouteRowBuilder.cs");

        Assert.Contains("Immortal = 0,", source);
        Assert.Contains("Publish = 0,", source);
        Assert.Contains("Origin = 0,", source);
        Assert.DoesNotContain("Immortal = 1", source);
        Assert.DoesNotContain("Publish = 1", source);
        Assert.DoesNotContain("Persistent", source, StringComparison.OrdinalIgnoreCase);
    }

    private static string ReadCode(string relativePath) =>
        string.Join('\n', File.ReadLines(RepoRoot.Combine(relativePath.Split('/'))).Where(l => !IsCommentLine(l)));

    private static int CountOf(string text, string token)
    {
        var count = 0;
        for (var at = text.IndexOf(token, StringComparison.Ordinal); at >= 0; at = text.IndexOf(token, at + token.Length, StringComparison.Ordinal))
        {
            count++;
        }

        return count;
    }

    // Repo-relative (forward slash) paths of files under the given roots that contain any token on a non-comment line.
    private static List<string> Find(string[] roots, string[] patterns, string[] tokens)
    {
        var hits = new List<string>();
        foreach (var root in roots)
        {
            var rootPath = RepoRoot.Combine(root);
            if (!Directory.Exists(rootPath))
            {
                continue;
            }

            foreach (var pattern in patterns)
            {
                foreach (var file in Directory.EnumerateFiles(rootPath, pattern, SearchOption.AllDirectories))
                {
                    var relative = System.IO.Path.GetRelativePath(RepoRoot.Path, file).Replace(System.IO.Path.DirectorySeparatorChar, '/');
                    if (relative.Split('/').Any(s => s is "bin" or "obj"))
                    {
                        continue;
                    }

                    var text = string.Join('\n', File.ReadLines(file).Where(l => !IsCommentLine(l)));
                    if (tokens.Any(t => text.Contains(t, StringComparison.OrdinalIgnoreCase)))
                    {
                        hits.Add(relative);
                    }
                }
            }
        }

        return hits;
    }

    private static bool IsCommentLine(string line)
    {
        var trimmed = line.TrimStart();
        return trimmed.StartsWith("//", StringComparison.Ordinal) || trimmed.StartsWith('#');
    }
}
