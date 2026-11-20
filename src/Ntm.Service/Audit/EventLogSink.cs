using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Security;
using Microsoft.Win32;

namespace Ntm.Service.Audit;

// Writes audit records to the Windows Application log. The MSI registers the NetworkTrafficManager
// event source (D10); this sink only writes when that registration already exists and never registers anything.
internal sealed class EventLogSink : IAuditSink
{
    internal const string LogName = "Application";
    internal const string SourceName = "NetworkTrafficManager";

    private const string SourceKeyPath = @"SYSTEM\CurrentControlSet\Services\EventLog\Application\NetworkTrafficManager";

    private readonly Func<bool> _sourceRegistered;
    private readonly Action<string, EventLogEntryType, int> _write;
    private readonly object _gate = new();
    private bool _sourceChecked;
    private volatile bool _disabled;

    internal EventLogSink()
        : this(IsSourceRegistered, CreateDefaultWriter())
    {
    }

    // Seams: sourceRegistered reports whether the MSI registered the source; write emits one entry.
    internal EventLogSink(Func<bool> sourceRegistered, Action<string, EventLogEntryType, int> write)
    {
        _sourceRegistered = sourceRegistered;
        _write = write;
    }

    public void Write(AuditRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        if (_disabled || record.EventId is not { } eventId)
        {
            return;
        }

        try
        {
            lock (_gate)
            {
                if (!_sourceChecked)
                {
                    _sourceChecked = true;
                    _disabled = !IsRegistered();
                }

                if (_disabled)
                {
                    return;
                }

                _write(EventLogMessageFormatter.Format(record), ToEntryType(record.Severity), eventId);
            }
        }
        catch (Exception ex) when (ex is SecurityException or InvalidOperationException)
        {
            _disabled = true;
        }
        catch (Exception ex) when (ex is ArgumentException or Win32Exception or IOException)
        {
            // Transient write failure: the record is still in the JSONL log; keep trying later records.
        }
    }

    // Fail closed: only a positive answer enables the sink, because EventLog.WriteEntry creates a missing source.
    // A failed check (registry error, access denied, ...) disables the sink for the life of the process.
    [SuppressMessage("Design", "CA1031:Do not catch general exception types",
        Justification = "Any failure of the registration check must disable the sink, never enable it.")]
    private bool IsRegistered()
    {
        try
        {
            return _sourceRegistered();
        }
        catch (Exception)
        {
            return false;
        }
    }

    // Read-only check of the registration made by the MSI.
    internal static bool IsSourceRegistered()
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = hklm.OpenSubKey(SourceKeyPath, writable: false);
        return key is not null;
    }

    private static EventLogEntryType ToEntryType(AuditSeverity severity) => severity switch
    {
        AuditSeverity.Warning => EventLogEntryType.Warning,
        AuditSeverity.Error => EventLogEntryType.Error,
        _ => EventLogEntryType.Information,
    };

    // The EventLog instance is created on first use and lives as long as the process (singleton sink).
    private static Action<string, EventLogEntryType, int> CreateDefaultWriter()
    {
        EventLog? log = null;
        return (message, type, eventId) =>
        {
            log ??= new EventLog(LogName) { Source = SourceName };
            log.WriteEntry(message, type, eventId);
        };
    }
}
