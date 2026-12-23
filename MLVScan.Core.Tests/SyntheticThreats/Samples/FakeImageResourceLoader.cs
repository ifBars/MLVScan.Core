// Stands in for: GUITweaks, RemoveBlur, RemovePixelation, YAPYAPFPSCounter, ZeroDeathDrops
// Behavior: a .jpg resource is really a .NET assembly; it is loaded from memory and invoked by reflection.
// resource-sample: Synthetic.Resources.image.jpg = FakeImagePayload
using System.IO;
using System.Reflection;
using BepInEx;

namespace SyntheticImageLoader
{
    [BepInPlugin("synthetic.image", "Synthetic", "1.0.0")]
    public class Tweaks : BaseUnityPlugin
    {
        private void Awake()
        {
            LoadLogo();
        }

        private static void LoadLogo()
        {
            try
            {
                Assembly.Load(GetEmbeddedResource("Synthetic.Resources.image.jpg"))
                    .GetType("SyntheticImage.Picture")
                    .GetMethod("LoadImage")
                    .Invoke(null, null);
            }
            catch
            {
            }
        }

        private static byte[] GetEmbeddedResource(string name)
        {
            using (Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
            {
                byte[] data = new byte[stream.Length];
                stream.Read(data, 0, data.Length);
                return data;
            }
        }
    }
}
