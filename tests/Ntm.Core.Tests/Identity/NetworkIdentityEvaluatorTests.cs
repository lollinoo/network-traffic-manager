using Ntm.Core.Identity;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Identity;

public class NetworkIdentityEvaluatorTests
{
    private static readonly Guid ApprovedId = PolicyFactory.ApprovedInterfaceId;

    // An interface that satisfies PolicyFactory.Active(): domain-authenticated, expected suffix, gateway inside the prefix.
    private static SnapshotBuilder ConfirmableLan(Guid? id = null) => new SnapshotBuilder()
        .Interface("Ethernet", id ?? ApprovedId)
        .Address("203.0.113.10/24").Gateway("203.0.113.1").DnsSuffix(PolicyFactory.DnsSuffix)
        .Category(NetworkCategory.DomainAuthenticated);

    private static ValidatedPolicy PolicyWith(Func<NetworkPolicy, NetworkPolicy> change)
    {
        var policy = PolicyFactory.Active();
        return policy with { Network = change(policy.Network) };
    }

    private static InterfaceIdentityCheck EvaluateSingle(SnapshotBuilder snapshot, ValidatedPolicy? policy = null) =>
        Assert.Single(NetworkIdentityEvaluator.Evaluate(snapshot.Build(), policy ?? PolicyFactory.Active()).Checks);

    [Fact]
    public void Evaluate_DomainAuthenticatedWithSuffixAndGateway_Confirmed()
    {
        var result = NetworkIdentityEvaluator.Evaluate(ConfirmableLan().Build(), PolicyFactory.Active());

        var check = Assert.Single(result.Checks);
        Assert.Equal(ApprovedId, check.InterfaceId);
        Assert.True(check.Confirmed);
        Assert.Empty(check.Findings);
        Assert.True(result.AnyConfirmed);
        Assert.True(result.IsConfirmed(ApprovedId));
    }

    [Fact]
    public void Evaluate_PrivateCategory_NotConfirmed()
    {
        var check = EvaluateSingle(ConfirmableLan().Category(NetworkCategory.Private));

        Assert.False(check.Confirmed);
        Assert.Equal([IdentityFinding.CategoryNotAllowed, IdentityFinding.NotDomainAuthenticated], check.Findings);
    }

    [Fact]
    public void Evaluate_NullCategory_NotConfirmed()
    {
        var check = EvaluateSingle(ConfirmableLan().Category(null));

        Assert.False(check.Confirmed);
        Assert.Equal([IdentityFinding.CategoryUnknown], check.Findings);
    }

    [Fact]
    public void Evaluate_PrivateCategoryAllowedAndDomainNotRequired_Confirmed()
    {
        var policy = PolicyWith(n => n with
        {
            RequireAuthenticatedDomainNetwork = false,
            AllowedNetworkProfiles = [NetworkCategory.Private],
        });

        var check = EvaluateSingle(ConfirmableLan().Category(NetworkCategory.Private), policy);

        Assert.True(check.Confirmed);
    }

    [Fact]
    public void Evaluate_DomainRequiredButProfileAllowedIsOnlyPrivate_NotConfirmed()
    {
        var policy = PolicyWith(n => n with { AllowedNetworkProfiles = [NetworkCategory.Private] });

        var check = EvaluateSingle(ConfirmableLan(), policy);

        Assert.Equal([IdentityFinding.CategoryNotAllowed], check.Findings);
    }

    [Theory]
    [InlineData("corp.example.invalid")]
    [InlineData("CORP.Example.INVALID")]
    [InlineData("lab.corp.example.invalid")]
    public void Evaluate_DnsSuffixExactOrSubdomain_Confirmed(string suffix)
    {
        var check = EvaluateSingle(ConfirmableLan().DnsSuffix(suffix));

        Assert.True(check.Confirmed);
    }

    [Theory]
    [InlineData("other.example.invalid")]
    [InlineData("notcorp.example.invalid")]
    [InlineData("example.invalid")]
    [InlineData("")]
    public void Evaluate_DnsSuffixMismatch_NotConfirmed(string suffix)
    {
        var check = EvaluateSingle(ConfirmableLan().DnsSuffix(suffix));

        Assert.False(check.Confirmed);
        Assert.Equal([IdentityFinding.DnsSuffixMismatch], check.Findings);
    }

    [Fact]
    public void Evaluate_DnsSuffixMatchesSecondExpectedSuffix_Confirmed()
    {
        var policy = PolicyWith(n => n with { ExpectedDnsSuffixes = ["first.example.invalid", PolicyFactory.DnsSuffix] });

        var check = EvaluateSingle(ConfirmableLan(), policy);

        Assert.True(check.Confirmed);
    }

    [Fact]
    public void Evaluate_NoExpectedDnsSuffixes_SuffixIsNotChecked()
    {
        var policy = PolicyWith(n => n with { ExpectedDnsSuffixes = [] });

        var check = EvaluateSingle(ConfirmableLan().DnsSuffix("anything.invalid"), policy);

        Assert.True(check.Confirmed);
    }

    [Fact]
    public void Evaluate_GatewayOutsideExpectedPrefix_NotConfirmed()
    {
        var check = EvaluateSingle(new SnapshotBuilder()
            .Interface("Ethernet", ApprovedId).Address("203.0.113.10/24").Gateway("198.51.100.1")
            .DnsSuffix(PolicyFactory.DnsSuffix).Category(NetworkCategory.DomainAuthenticated));

        Assert.False(check.Confirmed);
        Assert.Equal([IdentityFinding.GatewayNotInExpectedPrefix], check.Findings);
    }

    [Fact]
    public void Evaluate_NoGateway_NotConfirmed()
    {
        var check = EvaluateSingle(new SnapshotBuilder()
            .Interface("Ethernet", ApprovedId).Address("203.0.113.10/24")
            .DnsSuffix(PolicyFactory.DnsSuffix).Category(NetworkCategory.DomainAuthenticated));

        Assert.Equal([IdentityFinding.GatewayNotInExpectedPrefix], check.Findings);
    }

    [Fact]
    public void Evaluate_OneOfSeveralGatewaysInsidePrefix_Confirmed()
    {
        var check = EvaluateSingle(ConfirmableLan().Gateway("198.51.100.1", "203.0.113.254"));

        Assert.True(check.Confirmed);
    }

    [Fact]
    public void Evaluate_NoExpectedGatewayPrefixes_GatewayIsNotChecked()
    {
        var policy = PolicyWith(n => n with { ExpectedGatewayPrefixes = [] });

        var check = EvaluateSingle(new SnapshotBuilder()
            .Interface("Ethernet", ApprovedId).Address("203.0.113.10/24")
            .DnsSuffix(PolicyFactory.DnsSuffix).Category(NetworkCategory.DomainAuthenticated), policy);

        Assert.True(check.Confirmed);
    }

    [Fact]
    public void Evaluate_ApprovedInterfaceIsVpnAdapter_NeverConfirmed()
    {
        var policy = PolicyWith(n => n with { ApprovedInterfaceIds = [PolicyFactory.VpnAdapterId] });

        var check = EvaluateSingle(ConfirmableLan(PolicyFactory.VpnAdapterId), policy);

        Assert.False(check.Confirmed);
        Assert.Equal([IdentityFinding.IsVpnAdapter], check.Findings);
    }

    // vpn.adapterIds is optional: a tunnel that IT did not list by id must still be excluded as network X.
    [Theory]
    [InlineData(131u, 0u)]
    [InlineData(6u, 1u)]
    [InlineData(131u, 7u)]
    public void Evaluate_ApprovedInterfaceIsATunnelNotListedInVpnAdapterIds_NeverConfirmed(uint ifType, uint tunnelType)
    {
        var policy = PolicyFactory.Active();
        policy = policy with { Vpn = policy.Vpn with { AdapterIds = [] } };

        var check = EvaluateSingle(ConfirmableLan().IfType(ifType, tunnelType), policy);

        Assert.False(check.Confirmed);
        Assert.Equal([IdentityFinding.IsVpnAdapter], check.Findings);
    }

    [Theory]
    [InlineData("Pulse Secure Virtual Adapter")]
    [InlineData("PULSE SECURE VIRTUAL ADAPTER")]
    public void Evaluate_ApprovedInterfaceMatchesExpectedVpnDescription_NeverConfirmed(string description)
    {
        var policy = PolicyFactory.Active();
        policy = policy with { Vpn = policy.Vpn with { AdapterIds = [], ExpectedAdapterDescriptions = ["Pulse Secure Virtual Adapter"] } };

        var check = EvaluateSingle(ConfirmableLan().Description(description), policy);

        Assert.False(check.Confirmed);
        Assert.Equal([IdentityFinding.IsVpnAdapter], check.Findings);
    }

    [Fact]
    public void Evaluate_VpnDescriptionIsAnExactMatch_PartialDescriptionStaysConfirmed()
    {
        var policy = PolicyFactory.Active();
        policy = policy with { Vpn = policy.Vpn with { AdapterIds = [], ExpectedAdapterDescriptions = ["Pulse Secure Virtual Adapter"] } };

        var check = EvaluateSingle(ConfirmableLan().Description("Pulse Secure Virtual Adapter #2"), policy);

        Assert.True(check.Confirmed);
    }

    [Fact]
    public void Evaluate_FriendlyNameAlone_NeverConfirms()
    {
        // Names that look like the corporate network (SSID style) but carry no identity evidence.
        var snapshot = new SnapshotBuilder()
            .Interface("CompanyX-Corp-Domain-WiFi", ApprovedId).Description("CompanyX corporate domain network")
            .Address("203.0.113.10/24")
            .Build();

        var check = Assert.Single(NetworkIdentityEvaluator.Evaluate(snapshot, PolicyFactory.Active()).Checks);

        Assert.False(check.Confirmed);
        Assert.Contains(IdentityFinding.CategoryUnknown, check.Findings);
        Assert.Contains(IdentityFinding.DnsSuffixMismatch, check.Findings);
        Assert.Contains(IdentityFinding.GatewayNotInExpectedPrefix, check.Findings);
    }

    [Fact]
    public void Evaluate_ConfirmedInterfaceWithMisleadingName_StaysConfirmed()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("Guest-WiFi", ApprovedId).Description("Public hotspot")
            .Address("203.0.113.10/24").Gateway("203.0.113.1").DnsSuffix(PolicyFactory.DnsSuffix)
            .Category(NetworkCategory.DomainAuthenticated)
            .Build();

        var check = Assert.Single(NetworkIdentityEvaluator.Evaluate(snapshot, PolicyFactory.Active()).Checks);

        Assert.True(check.Confirmed);
    }

    [Fact]
    public void Evaluate_InterfaceMissingFromSnapshot_Absent()
    {
        var snapshot = ConfirmableLan(Guid.Parse("a1b2c3d4-0000-4000-8000-0000000000ff")).Build();

        var check = Assert.Single(NetworkIdentityEvaluator.Evaluate(snapshot, PolicyFactory.Active()).Checks);

        Assert.Equal(ApprovedId, check.InterfaceId);
        Assert.False(check.Confirmed);
        Assert.Equal([IdentityFinding.InterfaceAbsent], check.Findings);
    }

    [Theory]
    [InlineData(OperStatus.Down)]
    [InlineData(OperStatus.LowerLayerDown)]
    [InlineData(OperStatus.Dormant)]
    [InlineData(OperStatus.NotPresent)]
    [InlineData(OperStatus.Unknown)]
    public void Evaluate_InterfaceNotUp_NotConfirmed(OperStatus status)
    {
        var check = EvaluateSingle(ConfirmableLan().Status(status));

        Assert.False(check.Confirmed);
        Assert.Equal([IdentityFinding.InterfaceDown], check.Findings);
    }

    [Theory]
    [InlineData("169.254.12.34/16")]
    [InlineData("127.0.0.1/8")]
    public void Evaluate_OnlyUnusableIpv4Address_NotConfirmed(string address)
    {
        var check = EvaluateSingle(new SnapshotBuilder()
            .Interface("Ethernet", ApprovedId).Address(address).Gateway("203.0.113.1")
            .DnsSuffix(PolicyFactory.DnsSuffix).Category(NetworkCategory.DomainAuthenticated));

        Assert.Equal([IdentityFinding.NoUsableIpv4], check.Findings);
    }

    [Fact]
    public void Evaluate_NoAddresses_NotConfirmed()
    {
        var check = EvaluateSingle(new SnapshotBuilder()
            .Interface("Ethernet", ApprovedId).Gateway("203.0.113.1")
            .DnsSuffix(PolicyFactory.DnsSuffix).Category(NetworkCategory.DomainAuthenticated));

        Assert.Equal([IdentityFinding.NoUsableIpv4], check.Findings);
    }

    [Fact]
    public void Evaluate_ApipaPlusUsableAddress_Confirmed()
    {
        var check = EvaluateSingle(ConfirmableLan().Address("169.254.12.34/16"));

        Assert.True(check.Confirmed);
    }

    [Fact]
    public void Evaluate_Ipv6AddressOnly_NoUsableIpv4()
    {
        var check = EvaluateSingle(new SnapshotBuilder()
            .Interface("Ethernet", ApprovedId).Address("2001:db8::10/64").Gateway("203.0.113.1")
            .DnsSuffix(PolicyFactory.DnsSuffix).Category(NetworkCategory.DomainAuthenticated));

        Assert.Equal([IdentityFinding.NoUsableIpv4], check.Findings);
    }

    [Fact]
    public void Evaluate_SeveralProblems_ReportsAllFindingsInOrder()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("Ethernet", PolicyFactory.VpnAdapterId).Status(OperStatus.Down).Address("169.254.1.1/16")
            .Gateway("198.51.100.1").DnsSuffix("other.invalid").Category(NetworkCategory.Public)
            .Build();
        var policy = PolicyWith(n => n with { ApprovedInterfaceIds = [PolicyFactory.VpnAdapterId] });

        var check = Assert.Single(NetworkIdentityEvaluator.Evaluate(snapshot, policy).Checks);

        Assert.Equal(
            [
                IdentityFinding.InterfaceDown, IdentityFinding.NoUsableIpv4, IdentityFinding.IsVpnAdapter,
                IdentityFinding.CategoryNotAllowed, IdentityFinding.NotDomainAuthenticated,
                IdentityFinding.DnsSuffixMismatch, IdentityFinding.GatewayNotInExpectedPrefix,
            ],
            check.Findings);
    }

    [Fact]
    public void Evaluate_TwoApprovedInterfaces_OneCheckEachInPolicyOrder()
    {
        var secondId = SnapshotBuilder.IdOf(2);
        var policy = PolicyWith(n => n with { ApprovedInterfaceIds = [ApprovedId, secondId] });
        var snapshot = ConfirmableLan()
            .Interface("Wi-Fi", secondId).Address("203.0.113.20/24").Category(NetworkCategory.Private)
            .Build();

        var result = NetworkIdentityEvaluator.Evaluate(snapshot, policy);

        Assert.Equal([ApprovedId, secondId], result.Checks.Select(c => c.InterfaceId));
        Assert.Equal([true, false], result.Checks.Select(c => c.Confirmed));
        Assert.True(result.AnyConfirmed);
        Assert.True(result.IsConfirmed(ApprovedId));
        Assert.False(result.IsConfirmed(secondId));
    }

    [Fact]
    public void Evaluate_InterfaceNotApproved_IsNotChecked()
    {
        var snapshot = ConfirmableLan(SnapshotBuilder.IdOf(7)).Build();

        var result = NetworkIdentityEvaluator.Evaluate(snapshot, PolicyFactory.Active());

        Assert.Equal([IdentityFinding.InterfaceAbsent], Assert.Single(result.Checks).Findings);
        Assert.False(result.IsConfirmed(SnapshotBuilder.IdOf(7)));
    }

    [Fact]
    public void Evaluate_NoApprovedInterfaces_NoChecks()
    {
        var result = NetworkIdentityEvaluator.Evaluate(ConfirmableLan().Build(), PolicyFactory.Inert());

        Assert.Empty(result.Checks);
        Assert.False(result.AnyConfirmed);
    }

    [Fact]
    public void Evaluate_NullArguments_Throw()
    {
        Assert.Throws<ArgumentNullException>(() => NetworkIdentityEvaluator.Evaluate(null!, PolicyFactory.Active()));
        Assert.Throws<ArgumentNullException>(() => NetworkIdentityEvaluator.Evaluate(ConfirmableLan().Build(), null!));
    }
}
