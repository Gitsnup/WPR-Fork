using Avalonia;
using Avalonia.ReactiveUI;
using Projektanker.Icons.Avalonia;
using Projektanker.Icons.Avalonia.FontAwesome;
using System;
using System.IO;

using WPR.Common;
using WPR.WindowsCompability;

namespace WPR.UI.Desktop
{
    internal class Program
    {
        // Initialization code. Don't use any Avalonia, third-party APIs or any
        // SynchronizationContext-reliant code before AppMain is called: things aren't initialized
        // yet and stuff might break.
        [STAThread]
        public static int Main(string[] args)
        {
            CrashReporter.Install();

            try
            {
                Configuration.Current = new Configuration(Path.Combine(Environment.GetFolderPath(
                    Environment.SpecialFolder.LocalApplicationData), "WPR"));

                Filesystem.CopyFilesRecursively(Path.Combine(Directory.GetCurrentDirectory(), "Database", "TrueAchievements"),
                    Configuration.Current.DataPath(Path.Combine("Database", "TrueAchievements")));

                if (!File.Exists(Configuration.Current.DataPath(Path.Combine("Database", "achievements.db"))))
                {
                    File.Copy(Path.Combine("Database", "achievements.db"),
                        Configuration.Current.DataPath(Path.Combine("Database", "achievements.db")));
                }

                if (!File.Exists(Configuration.Current.DataPath(Path.Combine("Database", "applications.db"))))
                {
                    File.Copy(Path.Combine("Database", "applications.db"),
                        Configuration.Current.DataPath(Path.Combine("Database", "applications.db")));
                }

                IconProvider.Current
                    .Register<FontAwesomeIconProvider>();

                NativeUI.Initialize();
                BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
            }
            catch (Exception exception)
            {
                CrashReporter.HandleFatalStartup(exception);
                return 1;
            }

            return 0;
        }

        // Avalonia configuration, don't remove; also used by visual designer.
        public static AppBuilder BuildAvaloniaApp()
            => AppBuilder.Configure<App>()
                .UsePlatformDetect()
                .LogToTrace()
                .UseReactiveUI();
    }
}
