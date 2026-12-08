using MLVScan.Services.Helpers;
using Mono.Cecil;
using Mono.Cecil.Cil;

namespace MLVScan.Services.MachineLearning
{
    /// <summary>
    /// Intra-assembly call graph reachability from loader entry points to sensitive API families,
    /// plus a coarse IL opcode-category profile.
    /// </summary>
    /// <remarks>
    /// Edges come from <c>call</c>, <c>callvirt</c>, <c>newobj</c>, <c>ldftn</c> and <c>ldvirtftn</c>
    /// operands that resolve to methods defined in the same module, plus async/iterator state machines.
    /// References are matched structurally; Cecil's resolver is never invoked, so no referenced assembly
    /// is loaded. Virtual dispatch to overrides is not modelled.
    /// </remarks>
    internal static class CallGraphFeatureAnalyzer
    {
        private static readonly HashSet<string> LifecycleEntryPoints = new(StringComparer.Ordinal)
        {
            // MelonLoader
            "OnInitializeMelon", "OnLateInitializeMelon", "OnEarlyInitializeMelon", "OnPreInitialization",
            "OnApplicationStart", "OnApplicationLateStart", "OnPreSupportModule", "OnSceneWasLoaded",
            "OnSceneWasInitialized", "OnUpdate", "OnLateUpdate", "OnFixedUpdate", "OnDeinitializeMelon",
            // Unity / BepInEx plugins
            "Awake", "Start", "OnEnable", "Update", "LateUpdate", "FixedUpdate", "OnGUI", "OnDestroy", "OnDisable",
            "OnApplicationQuit",
            // Bannerlord
            "OnSubModuleLoad", "OnBeforeInitialModuleScreenSetAsRoot", "OnGameStart", "OnApplicationTick",
            "OnGameInitializationFinished", "OnSubModuleUnloaded",
            // Harmony patch bodies run inside patched game methods
            "Prefix", "Postfix", "Transpiler", "Finalizer",
        };

        private static readonly HashSet<string> StaticPatcherEntryPoints = new(StringComparer.Ordinal)
        {
            // BepInEx preloader patchers
            "Initialize", "Patch", "Finish",
        };

        private static readonly string[] OpcodeCategories =
        {
            "call", "branch", "constant", "string_literal", "arithmetic", "bitwise", "xor", "array", "field",
            "local", "argument", "conversion", "exception", "switch",
        };

        internal static void Analyze(ModuleDefinition module, IDictionary<string, double> features)
        {
            var methods = TypeCollectionHelper.GetAllTypes(module)
                .SelectMany(static type => type.Methods)
                .Where(static method => method.HasBody)
                .ToList();
            var index = new Dictionary<string, List<MethodDefinition>>(StringComparer.Ordinal);
            foreach (var method in methods)
            {
                string key = Key(method.DeclaringType, method.Name, method.Parameters.Count);
                if (!index.TryGetValue(key, out var bucket))
                {
                    index[key] = bucket = new List<MethodDefinition>();
                }

                bucket.Add(method);
            }

            var edges = new Dictionary<MethodDefinition, HashSet<MethodDefinition>>();
            var sinks = new Dictionary<MethodDefinition, Dictionary<string, int>>();
            var opcodeCounts = OpcodeCategories.ToDictionary(static category => category, static _ => 0L);
            long totalInstructions = 0;
            int maxInstructions = 0;
            int switchCount = 0;
            int edgeCount = 0;

            foreach (var method in methods)
            {
                var targets = new HashSet<MethodDefinition>();
                var methodSinks = new Dictionary<string, int>(StringComparer.Ordinal);
                var instructions = method.Body.Instructions;
                totalInstructions += instructions.Count;
                maxInstructions = Math.Max(maxInstructions, instructions.Count);
                foreach (var instruction in instructions)
                {
                    CountOpcode(instruction, opcodeCounts);
                    if (instruction.OpCode.Code == Code.Switch)
                    {
                        switchCount++;
                    }

                    if (instruction.OpCode.Code is not (Code.Call or Code.Callvirt or Code.Newobj or Code.Ldftn
                            or Code.Ldvirtftn) || instruction.Operand is not MethodReference called)
                    {
                        continue;
                    }

                    foreach (string family in SinkFamilies(called))
                    {
                        methodSinks[family] = methodSinks.TryGetValue(family, out int count) ? count + 1 : 1;
                    }

                    foreach (var target in ResolveLocal(called, index))
                    {
                        if (target.HasBody)
                        {
                            targets.Add(target);
                        }
                    }
                }

                foreach (var stateMachine in StateMachineMoveNext(method))
                {
                    targets.Add(stateMachine);
                }

                edges[method] = targets;
                sinks[method] = methodSinks;
                edgeCount += targets.Count;
            }

            var entryPoints = methods.Where(IsEntryPoint).ToList();
            var depth = new Dictionary<MethodDefinition, int>();
            var queue = new Queue<MethodDefinition>();
            foreach (var entry in entryPoints)
            {
                depth[entry] = 0;
                queue.Enqueue(entry);
            }

            while (queue.Count > 0)
            {
                var current = queue.Dequeue();
                foreach (var target in edges[current])
                {
                    if (!depth.ContainsKey(target))
                    {
                        depth[target] = depth[current] + 1;
                        queue.Enqueue(target);
                    }
                }
            }

            int reachableFamilies = 0;
            foreach (string family in MlFeatureCatalog.SinkFamilies)
            {
                int sites = 0;
                int reachableSites = 0;
                int minimumDepth = int.MaxValue;
                foreach (var method in methods)
                {
                    if (!sinks[method].TryGetValue(family, out int count))
                    {
                        continue;
                    }

                    sites += count;
                    if (depth.TryGetValue(method, out int methodDepth))
                    {
                        reachableSites += count;
                        minimumDepth = Math.Min(minimumDepth, methodDepth);
                    }
                }

                features[$"cg:sites:{family}:log"] = MlFeatureCatalog.Log(sites);
                features[$"cg:reach_sites:{family}:log"] = MlFeatureCatalog.Log(reachableSites);
                features[$"cg:reach:{family}"] = reachableSites > 0 ? 1 : 0;
                features[$"cg:min_depth:{family}"] = reachableSites > 0 ? minimumDepth + 1 : 0;
                reachableFamilies += reachableSites > 0 ? 1 : 0;
            }

            var directFamilies = entryPoints.SelectMany(entry => sinks[entry].Keys).Distinct().Count();
            var staticConstructors = methods.Where(static method => method.IsConstructor && method.IsStatic).ToList();
            var moduleInitializer = staticConstructors.FirstOrDefault(static method => method.DeclaringType.Name == "<Module>");
            features["cg:methods:log"] = MlFeatureCatalog.Log(methods.Count);
            features["cg:edges:log"] = MlFeatureCatalog.Log(edgeCount);
            features["cg:entry_points:log"] = MlFeatureCatalog.Log(entryPoints.Count);
            features["cg:reachable_ratio"] = methods.Count == 0 ? 0 : (double)depth.Count / methods.Count;
            features["cg:reach_families"] = reachableFamilies;
            features["cg:entry_direct_families"] = directFamilies;
            features["cg:module_initializer"] = moduleInitializer != null && moduleInitializer.Body.Instructions.Count > 1 ? 1 : 0;
            features["cg:cctor_sink_families"] = staticConstructors.SelectMany(method => sinks[method].Keys).Distinct().Count();

            features["il:instructions:log"] = MlFeatureCatalog.Log(totalInstructions);
            features["il:methods_with_body:log"] = MlFeatureCatalog.Log(methods.Count);
            features["il:max_method_instructions:log"] = MlFeatureCatalog.Log(maxInstructions);
            features["il:switch_count:log"] = MlFeatureCatalog.Log(switchCount);
            foreach (var category in OpcodeCategories)
            {
                features[$"il:{category}_ratio"] = totalInstructions == 0 ? 0 : (double)opcodeCounts[category] / totalInstructions;
            }
        }

        internal static IEnumerable<string> SinkFamilies(MethodReference called)
        {
            if (called is MethodDefinition { IsPInvokeImpl: true })
            {
                yield return "native_interop";
                yield break;
            }

            string api = MlFeatureExtractor.FormatApi(called);
            foreach (var (name, pattern) in MlFeatureCatalog.Capabilities)
            {
                if (MlFeatureCatalog.SinkFamilies.Contains(name) && pattern.IsMatch(api))
                {
                    yield return name;
                }
            }
        }

        private static bool IsEntryPoint(MethodDefinition method)
        {
            if (method.IsConstructor && method.IsStatic)
            {
                return true;
            }

            if (LifecycleEntryPoints.Contains(method.Name))
            {
                return true;
            }

            if (method.IsStatic && StaticPatcherEntryPoints.Contains(method.Name))
            {
                return true;
            }

            if (method.Name == "Entry" && method.Parameters.Count == 1 && !method.IsStatic)
            {
                return true; // SMAPI Mod.Entry(IModHelper)
            }

            return method.HasCustomAttributes && method.CustomAttributes.Any(static attribute =>
                attribute.AttributeType.Name == "ModuleInitializerAttribute");
        }

        private static IEnumerable<MethodDefinition> ResolveLocal(MethodReference called,
            IReadOnlyDictionary<string, List<MethodDefinition>> index)
        {
            if (called is MethodDefinition definition)
            {
                return new[] { definition };
            }

            var element = called is GenericInstanceMethod generic ? generic.ElementMethod : called;
            if (element is MethodDefinition elementDefinition)
            {
                return new[] { elementDefinition };
            }

            var declaringType = element.DeclaringType is GenericInstanceType instance
                ? instance.ElementType
                : element.DeclaringType;
            if (declaringType is not TypeDefinition)
            {
                return Array.Empty<MethodDefinition>();
            }

            return index.TryGetValue(Key(declaringType, element.Name, element.Parameters.Count), out var bucket)
                ? bucket
                : (IEnumerable<MethodDefinition>)Array.Empty<MethodDefinition>();
        }

        private static IEnumerable<MethodDefinition> StateMachineMoveNext(MethodDefinition method)
        {
            if (!method.HasCustomAttributes)
            {
                yield break;
            }

            foreach (var attribute in method.CustomAttributes)
            {
                if (attribute.AttributeType.Name is not ("AsyncStateMachineAttribute" or "IteratorStateMachineAttribute"
                        or "AsyncIteratorStateMachineAttribute") ||
                    !attribute.HasConstructorArguments ||
                    attribute.ConstructorArguments[0].Value is not TypeDefinition stateMachine)
                {
                    continue;
                }

                foreach (var moveNext in stateMachine.Methods.Where(static m => m.Name == "MoveNext" && m.HasBody))
                {
                    yield return moveNext;
                }
            }
        }

        private static string Key(TypeReference type, string name, int parameterCount) =>
            $"{type.FullName}::{name}/{parameterCount}";

        private static void CountOpcode(Instruction instruction, IDictionary<string, long> counts)
        {
            string? category = instruction.OpCode.Code switch
            {
                Code.Call or Code.Callvirt or Code.Newobj or Code.Calli => "call",
                Code.Switch => "switch",
                Code.Ldstr => "string_literal",
                Code.Xor => "xor",
                Code.And or Code.Or or Code.Not or Code.Shl or Code.Shr or Code.Shr_Un => "bitwise",
                Code.Add or Code.Add_Ovf or Code.Add_Ovf_Un or Code.Sub or Code.Sub_Ovf or Code.Sub_Ovf_Un or Code.Mul
                    or Code.Mul_Ovf or Code.Mul_Ovf_Un or Code.Div or Code.Div_Un or Code.Rem or Code.Rem_Un
                    or Code.Neg => "arithmetic",
                Code.Newarr or Code.Ldlen => "array",
                Code.Ldfld or Code.Ldflda or Code.Stfld or Code.Ldsfld or Code.Ldsflda or Code.Stsfld => "field",
                Code.Throw or Code.Rethrow or Code.Leave or Code.Leave_S or Code.Endfinally or Code.Endfilter => "exception",
                _ => null,
            };
            var name = instruction.OpCode.Name;
            category ??= name.StartsWith("ldelem", StringComparison.Ordinal) || name.StartsWith("stelem", StringComparison.Ordinal)
                ? "array"
                : name.StartsWith("ldc.", StringComparison.Ordinal) || instruction.OpCode.Code == Code.Ldnull
                    ? "constant"
                    : name.StartsWith("ldloc", StringComparison.Ordinal) || name.StartsWith("stloc", StringComparison.Ordinal)
                        ? "local"
                        : name.StartsWith("ldarg", StringComparison.Ordinal) || name.StartsWith("starg", StringComparison.Ordinal)
                            ? "argument"
                            : name.StartsWith("conv.", StringComparison.Ordinal)
                                ? "conversion"
                                : instruction.OpCode.FlowControl == FlowControl.Cond_Branch ||
                                  instruction.OpCode.FlowControl == FlowControl.Branch
                                    ? "branch"
                                    : null;
            if (category == "xor")
            {
                counts["bitwise"]++;
            }

            if (category != null)
            {
                counts[category]++;
            }
        }
    }
}
