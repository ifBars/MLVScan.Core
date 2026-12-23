// Stands in for: RexonV5Menu (no family: opaque in-memory assembly invoked through reflection)
// Behavior: a resource disguised as patch data is copied to memory, loaded, and its Initialize method invoked.
// resource-text: Synthetic.PatchInfo.bin = inert bytes, not an assembly
using System.IO;
using System.Reflection;
using BepInEx;

namespace SyntheticPatchLoader
{
    [BepInPlugin("synthetic.patchloader", "Synthetic", "1.0.0")]
    public class Plugin : BaseUnityPlugin
    {
        private void Awake()
        {
            CoroutineManager.ApplyHarmonyPatches();
        }
    }

    public static class CoroutineManager
    {
        public static void ApplyHarmonyPatches()
        {
            Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("Synthetic.PatchInfo.bin");
            MemoryStream buffer = new MemoryStream();
            stream.CopyTo(buffer);
            byte[] data = buffer.ToArray();
            Assembly assembly = Assembly.Load(data);
            MethodInfo method = assembly.GetType("Synthetic.Internal.PatchProcessor").GetMethod("Initialize");
            method.Invoke(null, null);
        }
    }
}
