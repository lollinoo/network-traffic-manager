using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using Ntm.Core.Inventory;

namespace Ntm.Windows.Inventory;

// Reads vendor (Ivanti) connection events from the Event Log. Read-only: only Id and TimeCreated are touched, never the message text.
internal static class VendorEventReader
{
    // Applications and Services Logs > Ivanti > Operational (reports/recon/r-ivanti.md).
    public const string IvantiOperationalChannel = "Ivanti/Operational";

    private const int MaxEvents = 1000;
    private static readonly TimeSpan Window = TimeSpan.FromHours(24);

    public static IReadOnlyList<VendorEvent>? Read(DateTimeOffset now) => Read(now, IvantiOperationalChannel);

    // Events of the last 24 h with IDs 100-110 and 300-308, oldest first. Null when the channel is absent or unreadable.
    internal static IReadOnlyList<VendorEvent>? Read(DateTimeOffset now, string channel)
    {
        try
        {
            var cutoff = now - Window;
            var since = cutoff.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
            var query = new EventLogQuery(channel, PathType.LogName,
                $"*[System[(EventID>=100 and EventID<=110 or EventID>=300 and EventID<=308) and TimeCreated[@SystemTime>='{since}']]]")
            {
                ReverseDirection = true,
            };

            var events = new List<VendorEvent>();
            using var reader = new EventLogReader(query);
            while (events.Count < MaxEvents)
            {
                using var record = reader.ReadEvent();
                if (record is null)
                {
                    break;
                }

                if (record.TimeCreated is { } created && record.Id is >= 100 and <= 110 or >= 300 and <= 308)
                {
                    var utc = new DateTimeOffset(created).ToUniversalTime();
                    if (utc >= cutoff)
                    {
                        events.Add(new VendorEvent(record.Id, utc));
                    }
                }
            }

            events.Reverse();
            return events;
        }
        catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException or InvalidOperationException)
        {
            return null;
        }
    }
}
