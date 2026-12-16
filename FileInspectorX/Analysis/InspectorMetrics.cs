using System.Threading;

namespace FileInspectorX;

/// <summary>
/// Lightweight, process-wide metrics for instrumentation. Hosts may read these in heartbeats.
/// </summary>
public static class InspectorMetrics
{
    /// <summary>
    /// MSI enrichment counters.
    /// </summary>
    public static class Msi
    {
        /// <summary>Total MSI enrichment attempts.</summary>
        private static long _attempts;
        /// <summary>Total MSI enrichments that completed successfully.</summary>
        private static long _success;
        /// <summary>Total MSI enrichments that failed to read one or more requested stages.</summary>
        private static long _fail;
        /// <summary>Total MSI enrichments that were skipped (e.g., no Property table).</summary>
        private static long _skipped;

        private static readonly long[] Summary = new long[(int)MsiStageStatus.Failed + 1];
        private static readonly long[] Actions = new long[(int)MsiStageStatus.Failed + 1];
        private static readonly long[] Properties = new long[(int)MsiStageStatus.Failed + 1];

        internal static void Record(MsiInspectionResult result)
        {
            Interlocked.Increment(ref Properties[(int)result.Properties]);
            Interlocked.Increment(ref Summary[(int)result.Summary]);
            Interlocked.Increment(ref Actions[(int)result.CustomActions]);
            if (result.Properties is MsiStageStatus.Unavailable or MsiStageStatus.Failed ||
                result.Summary is MsiStageStatus.Unavailable or MsiStageStatus.Failed ||
                result.CustomActions is MsiStageStatus.Unavailable or MsiStageStatus.Failed)
                IncFail();
            else if (result.Properties == MsiStageStatus.Absent) IncSkipped();
            else IncSuccess();
        }

        /// <summary>Return per-stage counts for an outcome, including absent optional sections.</summary>
        public static (long Properties, long Summary, long CustomActions) StageCounts(MsiStageStatus outcome)
        {
            int index = (int)outcome;
            if ((uint)index >= Properties.Length) throw new ArgumentOutOfRangeException(nameof(outcome));
            return (Interlocked.Read(ref Properties[index]), Interlocked.Read(ref Summary[index]), Interlocked.Read(ref Actions[index]));
        }

        /// <summary>Increment attempt counter.</summary>
        public static void IncAttempt() => Interlocked.Increment(ref _attempts);
        /// <summary>Increment success counter.</summary>
        public static void IncSuccess() => Interlocked.Increment(ref _success);
        /// <summary>Increment failure counter.</summary>
        public static void IncFail() => Interlocked.Increment(ref _fail);
        /// <summary>Increment skipped counter.</summary>
        public static void IncSkipped() => Interlocked.Increment(ref _skipped);

        /// <summary>Return a snapshot of MSI counters (Attempts, Success, Fail, Skipped).</summary>
        public static (long Attempts, long Success, long Fail, long Skipped) Snapshot()
            => (Interlocked.Read(ref _attempts), Interlocked.Read(ref _success), Interlocked.Read(ref _fail), Interlocked.Read(ref _skipped));
    }
}
