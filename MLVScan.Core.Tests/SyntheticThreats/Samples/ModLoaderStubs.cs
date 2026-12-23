// Minimal stand-ins for the mod-loader types the original samples derived from. No behavior.
using System;

namespace MelonLoader
{
    public abstract class MelonMod
    {
        public virtual void OnInitializeMelon() { }
        public virtual void OnApplicationStart() { }
        public virtual void OnUpdate() { }
    }

    public static class MelonLogger
    {
        public static void Msg(string text) { }
        public static void Error(string text) { }
    }
}

namespace BepInEx
{
    public abstract class BaseUnityPlugin { }

    [AttributeUsage(AttributeTargets.Class)]
    public sealed class BepInPlugin : Attribute
    {
        public BepInPlugin(string guid, string name, string version) { }
    }
}

namespace StardewModdingAPI
{
    public interface IModHelper
    {
        string DirectoryPath { get; }
    }

    public abstract class Mod
    {
        public abstract void Entry(IModHelper helper);
    }
}

namespace TaleWorlds.MountAndBlade
{
    public abstract class MBSubModuleBase
    {
        protected virtual void OnSubModuleLoad() { }
    }
}
