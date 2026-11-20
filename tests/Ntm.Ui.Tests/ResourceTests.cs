using System.Globalization;
using System.Reflection;
using System.Resources;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Ui.Ipc;
using Ntm.Ui.Resources;

namespace Ntm.Ui.Tests;

public class ResourceTests
{
    private static readonly string[] ForbiddenWords = ["protett", "sicur", "garantit", "certificat"];

    private static readonly Dictionary<string, string> ResxEntries = LoadResxEntries();

    public static TheoryData<string> StatusCodeKeys() => KeysFor<NtmStatusCode>();

    public static TheoryData<string> IpcErrorKeys() => KeysFor<IpcErrorCode>();

    public static TheoryData<string> ClientFailureKeys()
    {
        var keys = new TheoryData<string>();
        foreach (var failure in Enum.GetValues<NtmClientFailure>())
        {
            // NotInstalled -> NOT_INSTALLED
            keys.Add("Code_CLIENT_" + Regex.Replace(failure.ToString(), "(?<=.)(?=[A-Z])", "_").ToUpperInvariant());
        }

        return keys;
    }

    public static TheoryData<string> StateKeys()
    {
        var keys = new TheoryData<string>();
        var enums = typeof(StatusDto).Assembly.GetTypes()
            .Where(t => t.IsEnum && t.IsPublic && t.Namespace == "Ntm.Contracts.Dto" && t != typeof(NtmStatusCode));
        foreach (var type in enums)
        {
            foreach (var name in Enum.GetNames(type))
            {
                keys.Add($"State_{type.Name}_{name}");
            }
        }

        return keys;
    }

    [Fact]
    public void ResxKeys_Always_EqualDesignerProperties()
    {
        var designer = typeof(Strings)
            .GetProperties(BindingFlags.Public | BindingFlags.Static)
            .Where(p => p.PropertyType == typeof(string))
            .Select(p => p.Name)
            .Order(StringComparer.Ordinal);

        Assert.Equal(ResxEntries.Keys.Order(StringComparer.Ordinal), designer);
    }

    [Fact]
    public void DesignerProperties_Always_ReturnTheResxValue()
    {
        foreach (var property in typeof(Strings).GetProperties(BindingFlags.Public | BindingFlags.Static)
                     .Where(p => p.PropertyType == typeof(string)))
        {
            Assert.Equal(ResxEntries[property.Name], (string?)property.GetValue(null));
        }
    }

    [Fact]
    public void ResxValues_Always_AreNotEmpty()
    {
        Assert.NotEmpty(ResxEntries);
        Assert.All(ResxEntries, e => Assert.False(string.IsNullOrWhiteSpace(e.Value), e.Key));
    }

    [Fact]
    public void ResxValues_Always_AvoidCertificationWording()
    {
        foreach (var (key, value) in ResxEntries)
        {
            foreach (var word in ForbiddenWords)
            {
                Assert.False(value.Contains(word, StringComparison.OrdinalIgnoreCase), $"{key} contains '{word}'");
            }
        }
    }

    [Theory]
    [MemberData(nameof(StatusCodeKeys))]
    public void ResxKeys_ForEveryStatusCode_Exist(string key) => Assert.Contains(key, ResxEntries.Keys);

    [Theory]
    [MemberData(nameof(IpcErrorKeys))]
    public void ResxKeys_ForEveryIpcErrorCode_Exist(string key) => Assert.Contains(key, ResxEntries.Keys);

    [Theory]
    [MemberData(nameof(ClientFailureKeys))]
    public void ResxKeys_ForEveryClientFailure_Exist(string key) => Assert.Contains(key, ResxEntries.Keys);

    [Theory]
    [MemberData(nameof(StateKeys))]
    public void ResxKeys_ForEveryContractsEnumValue_Exist(string key) => Assert.Contains(key, ResxEntries.Keys);

    [Fact]
    public void StateKeys_Always_CoverEveryContractsEnum()
    {
        // guards the theory itself: an empty enum scan would pass vacuously
        Assert.True(StateKeys().Count >= 40);
    }

    [Fact]
    public void ResxKeys_Always_FollowTheNamingScheme()
    {
        Assert.All(
            ResxEntries.Keys,
            key => Assert.Matches(@"^(Code_[A-Z][A-Z0-9_]*|State_[A-Za-z]+_[A-Za-z]+|[A-Z][A-Za-z]+_[A-Za-z0-9]+)$", key));
    }

    [Fact]
    public void ExportFilter_Always_HasPairedParts()
    {
        Assert.Equal(0, Strings.Support_ExportFilter.Split('|').Length % 2);
    }

    [Fact]
    public void Assembly_Always_HasItalianNeutralLanguage()
    {
        var neutral = typeof(Strings).Assembly.GetCustomAttribute<NeutralResourcesLanguageAttribute>();

        Assert.NotNull(neutral);
        Assert.Equal("it", neutral.CultureName);
    }

    private static TheoryData<string> KeysFor<TEnum>()
        where TEnum : struct, Enum
    {
        var keys = new TheoryData<string>();
        foreach (var value in Enum.GetValues<TEnum>())
        {
            var member = typeof(TEnum).GetField(value.ToString(), BindingFlags.Public | BindingFlags.Static)!;
            var wire = member.GetCustomAttribute<JsonStringEnumMemberNameAttribute>()!.Name;
            keys.Add("Code_" + wire);
        }

        return keys;
    }

    private static Dictionary<string, string> LoadResxEntries()
    {
        var set = Strings.ResourceManager.GetResourceSet(CultureInfo.InvariantCulture, createIfNotExists: true, tryParents: false)
            ?? throw new InvalidOperationException("Strings.resx is not embedded.");
        var entries = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var entry in set.Cast<System.Collections.DictionaryEntry>())
        {
            entries.Add((string)entry.Key, (string)entry.Value!);
        }

        return entries;
    }
}
