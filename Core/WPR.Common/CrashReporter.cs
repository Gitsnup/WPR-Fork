using System;
using System.IO;
using System.Runtime.ExceptionServices;
using System.Text;
using System.Threading.Tasks;

namespace WPR.Common
{
    /// <summary>
    /// Global crash handler: captures unhandled exceptions, writes timestamped
    /// crash reports under "CrashLogs" inside the WPR data folder, and shows a
    /// user-facing dialog where a UI thread is available.
    /// </summary>
    public static class CrashReporter
    {
        private const string CrashLogFolder = "CrashLogs";
        private static readonly object WriteLock = new object();
        /// <summary>
        /// Optional UI hook: the app layer sets this to show a crash dialog
        /// (e.g. via MessageBoxUtils). Invoked from the crashing thread.
        /// </summary>
        public static Action<string, string>? DialogSink { get; set; }

        /// <summary>
        /// Install process-wide handlers. Call once, as early as possible.
        /// Safe to call before Configuration.Current exists (falls back to
        /// writing crash reports next to the executable).
        /// </summary>
        public static void Install()
        {
            AppDomain.CurrentDomain.UnhandledException += (_, args) =>
                Report("UnhandledException", args.ExceptionObject as Exception ??
                    new Exception(args.ExceptionObject?.ToString() ?? "Unknown non-exception failure"), args.IsTerminating);

            TaskScheduler.UnobservedTaskException += (_, args) =>
            {
                Report("UnobservedTaskException", args.Exception, false);
                args.SetObserved();
            };
        }

        /// <summary>Log a fatal startup failure that escaped Main's try/catch surface.</summary>
        public static void HandleFatalStartup(Exception exception)
        {
            Report("FatalStartup", exception, true);
            TryShowDialog("WPR failed to start",
                $"WPR crashed during startup and has to close.\n\nA crash report was written to:\n{GetCrashLogFolder()}\n\n{exception.GetType().Name}: {Truncate(exception.Message, 300)}");
        }

        /// <summary>Log a crash on a thread that owns the Avalonia UI (shows a dialog).</summary>
        public static void ReportOnUiThread(string context, Exception exception)
        {
            Report(context, exception, true);
            TryShowDialog("WPR crashed",
                $"An unexpected error occurred ({context}) and WPR has to close.\n\nA crash report was written to:\n{GetCrashLogFolder()}\n\n{exception.GetType().Name}: {Truncate(exception.Message, 300)}");
        }

        /// <summary>Log a crash on a background thread (no dialog).</summary>
        public static void Report(string context, Exception exception, bool isTerminating)
        {
            try
            {
                string report = BuildReport(context, exception, isTerminating);
                string folder = GetCrashLogFolder();
                Directory.CreateDirectory(folder);
                string file = Path.Combine(folder,
                    $"crash-{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..8]}.log");
                lock (WriteLock)
                {
                    File.WriteAllText(file, report);
                }
            }
            catch
            {
                // Never let crash reporting itself throw.
            }
        }

        private static string BuildReport(string context, Exception exception, bool isTerminating)
        {
            var builder = new StringBuilder();
            builder.AppendLine("=== WPR crash report ===");
            builder.AppendLine($"Time:         {DateTime.Now:yyyy-MM-dd HH:mm:ss zzz}");
            builder.AppendLine($"Context:      {context}");
            builder.AppendLine($"Terminating:  {isTerminating}");
            builder.AppendLine($"Runtime:      {Environment.Version} ({Environment.OSVersion})");
            builder.AppendLine($"Is64Bit:      {Environment.Is64BitProcess}");
            builder.AppendLine();

            var current = exception;
            int level = 0;
            while (current != null)
            {
                builder.AppendLine($"--- Exception level {level} ---");
                builder.AppendLine($"Type:    {current.GetType().FullName}");
                builder.AppendLine($"Message: {current.Message}");
                builder.AppendLine($"Source:  {current.Source}");
                builder.AppendLine("Stack trace:");
                builder.AppendLine(current.StackTrace ?? "(none)");
                builder.AppendLine();
                current = current.InnerException;
                level++;
            }

            return builder.ToString();
        }

        private static string GetCrashLogFolder()
        {
            try
            {
                return Configuration.Current?.DataPath(CrashLogFolder) ?? CrashLogFolder;
            }
            catch
            {
                return CrashLogFolder;
            }
        }

        private static void TryShowDialog(string title, string message)
        {
            try
            {
                DialogSink?.Invoke(title, message);
            }
            catch
            {
                // No UI available (console crash, headless host, or UI not started);
                // the report file is all we can do.
            }
        }

        private static string Truncate(string value, int maxLength)
        {
            if (string.IsNullOrEmpty(value))
            {
                return "(no message)";
            }
            return value.Length <= maxLength ? value : value[..maxLength] + "…";
        }
    }
}
