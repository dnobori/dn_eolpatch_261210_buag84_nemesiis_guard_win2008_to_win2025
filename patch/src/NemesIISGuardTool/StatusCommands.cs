// ============================================================================
//  NemesIIS Guard 管理ツール - StatusCommands.cs
//  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
//
//  導入状態の表示 (status) と、適用範囲の確認 (coverage)。
//
//    status   ... GAC・applicationHost.config・ルート web.config・イベント ログ・追加の緩和設定の
//                 現在の状態を一覧表示する。
//    coverage ... アプリケーション プールごと / アプリケーションごとに、本パッチが実際に効く
//                 構成になっているかを調べる。本パッチのモジュールを取り消す記述
//                 (web.config の <clear/> や <remove>) も探す。
//
//  どちらも「読むだけ」で、何も変更しない。
//
//  構文は C# 2.0 の範囲のみ。
// ============================================================================
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Xml;

namespace NemesIISGuard
{
    /// <summary>
    /// 「本パッチのモジュールを取り消している記述」を探す処理。導入前の確認と coverage で使う。
    /// </summary>
    internal static class CoverageAnalyzer
    {
        /// <summary>
        /// 指定の CLR / パイプラインのプールで動くすべてのアプリケーションについて、
        /// モジュールを取り消している記述を集める。
        /// </summary>
        /// <param name="snapshot">読み取り済みの IIS の構成。</param>
        /// <param name="isClr4">CLR 4 のプールを対象にするなら true、CLR 2.0 なら false。</param>
        /// <param name="integrated">統合パイプラインのプールを対象にするなら true、クラシックなら false。</param>
        /// <param name="moduleName">モジュール名。</param>
        /// <returns>見つかった記述の説明の一覧 (重複なし)。</returns>
        public static List<string> FindRemovalsForRuntime(IisConfigSnapshot snapshot, bool isClr4, bool integrated, string moduleName)
        {
            List<string> result = new List<string>();
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < snapshot.Applications.Count; i++)
            {
                ApplicationInfo application = snapshot.Applications[i];
                AppPoolInfo pool = snapshot.FindPool(application.PoolName);
                if (pool == null || pool.IsNoManagedCode) { continue; }
                if (pool.IsClr4 != isClr4 || pool.IsIntegrated != integrated) { continue; }
                List<string> findings = FindRemovals(snapshot, application, integrated, moduleName);
                for (int k = 0; k < findings.Count; k++)
                {
                    string text = findings[k] + "  [アプリケーション: " + application.DisplayName() + "]";
                    if (seen.ContainsKey(findings[k])) { continue; }
                    seen[findings[k]] = true;
                    result.Add(text);
                }
            }
            return result;
        }

        /// <summary>
        /// 1 つのアプリケーションについて、モジュールを取り消している記述を探す。
        /// 調べる場所: applicationHost.config の &lt;location&gt;、サイトのルートの web.config、
        ///             アプリケーションのルートの web.config。
        /// (サブフォルダーの web.config までは調べない。)
        /// </summary>
        /// <param name="snapshot">読み取り済みの IIS の構成。</param>
        /// <param name="application">アプリケーション。</param>
        /// <param name="integrated">統合パイプラインなら true、クラシックなら false。</param>
        /// <param name="moduleName">モジュール名。</param>
        /// <returns>見つかった記述の説明の一覧 (0 件なら問題なし)。</returns>
        public static List<string> FindRemovals(IisConfigSnapshot snapshot, ApplicationInfo application, bool integrated, string moduleName)
        {
            List<string> findings = new List<string>();

            // (a) applicationHost.config の <location> (統合パイプラインの <modules> のみが書かれる)
            if (integrated)
            {
                for (int i = 0; i < snapshot.ModuleOverrides.Count; i++)
                {
                    ModuleOverride item = snapshot.ModuleOverrides[i];
                    if (!LocationApplies(item.LocationPath, application)) { continue; }
                    bool targetsModule = item.IsClear
                        || String.Compare(item.Name, moduleName, StringComparison.OrdinalIgnoreCase) == 0;
                    if (!targetsModule) { continue; }
                    if (IsReAddedInLocation(snapshot, item.LocationPath, moduleName)) { continue; }
                    findings.Add("applicationHost.config の <location path=\"" + item.LocationPath + "\"> の <modules> に "
                        + (item.IsClear ? "<clear/>" : "<remove name=\"" + item.Name + "\"/>") + " があります");
                }
            }

            // (b) サイトのルートの web.config と、アプリケーションのルートの web.config
            InspectWebConfig(application.SiteRootPhysicalPath, integrated, moduleName, findings);
            if (String.Compare(application.PhysicalPath, application.SiteRootPhysicalPath, StringComparison.OrdinalIgnoreCase) != 0)
            {
                InspectWebConfig(application.PhysicalPath, integrated, moduleName, findings);
            }
            return findings;
        }

        /// <summary>location のパスが、指定のアプリケーション (またはその上位) を指しているか。</summary>
        private static bool LocationApplies(string locationPath, ApplicationInfo application)
        {
            if (String.IsNullOrEmpty(locationPath)) { return false; }
            string location = locationPath.Trim().TrimEnd('/');
            string full = (application.SiteName + application.AppPath).TrimEnd('/');
            if (String.Compare(full, location, StringComparison.OrdinalIgnoreCase) == 0) { return true; }
            return full.StartsWith(location + "/", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>同じ location の中で、モジュールが登録し直されているか。</summary>
        private static bool IsReAddedInLocation(IisConfigSnapshot snapshot, string locationPath, string moduleName)
        {
            for (int i = 0; i < snapshot.Modules.Count; i++)
            {
                if (String.Compare(snapshot.Modules[i].LocationPath, locationPath, StringComparison.OrdinalIgnoreCase) == 0
                    && String.Compare(snapshot.Modules[i].Name, moduleName, StringComparison.OrdinalIgnoreCase) == 0)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>
        /// フォルダーの web.config を読み、モジュール一覧の取り消し (clear / remove) を探す。
        /// </summary>
        /// <param name="directory">フォルダー (空なら何もしない)。</param>
        /// <param name="integrated">true なら system.webServer/modules、false なら system.web/httpModules を調べる。</param>
        /// <param name="moduleName">モジュール名。</param>
        /// <param name="findings">見つかった記述の説明を追加する一覧。</param>
        private static void InspectWebConfig(string directory, bool integrated, string moduleName, List<string> findings)
        {
            if (String.IsNullOrEmpty(directory)) { return; }
            string file;
            try
            {
                file = Path.Combine(directory, "web.config");
                if (!File.Exists(file)) { return; }
            }
            catch (Exception)
            {
                return;
            }
            try
            {
                XmlDocument document = IisConfigReader.LoadXmlShared(file);
                // 名前空間付きの web.config (古い Visual Studio が作るもの) にも対応するため、local-name() で探す。
                string query = integrated
                    ? "//*[local-name()='system.webServer']/*[local-name()='modules']"
                    : "//*[local-name()='system.web']/*[local-name()='httpModules']";
                string sectionLabel = integrated ? "<system.webServer>/<modules>" : "<system.web>/<httpModules>";
                XmlNodeList sections = document.SelectNodes(query);
                foreach (XmlNode section in sections)
                {
                    string removal = null;   // 最後に見つかった取り消しの記述 (後で登録し直されたら null に戻す)
                    for (XmlNode node = section.FirstChild; node != null; node = node.NextSibling)
                    {
                        if (node.NodeType != XmlNodeType.Element) { continue; }
                        XmlElement element = (XmlElement)node;
                        if (element.LocalName == "clear")
                        {
                            removal = "<clear/>";
                        }
                        else if (element.LocalName == "remove"
                            && String.Compare(element.GetAttribute("name"), moduleName, StringComparison.OrdinalIgnoreCase) == 0)
                        {
                            removal = "<remove name=\"" + moduleName + "\"/>";
                        }
                        else if (element.LocalName == "add"
                            && String.Compare(element.GetAttribute("name"), moduleName, StringComparison.OrdinalIgnoreCase) == 0)
                        {
                            removal = null;
                        }
                    }
                    if (removal != null)
                    {
                        findings.Add(file + " の " + sectionLabel + " に " + removal + " があります");
                    }
                }
            }
            catch (Exception error)
            {
                findings.Add(file + " を読み取れないため確認できません (" + error.Message + ")");
            }
        }

        /// <summary>
        /// 型名 ("型, アセンブリ名, Version=..., Culture=..., PublicKeyToken=...") が指すアセンブリが、
        /// GAC の一覧の中にあるかを調べる。
        /// </summary>
        /// <param name="typeName">型名。</param>
        /// <param name="entries">GAC の中にある本パッチのアセンブリの一覧。</param>
        /// <returns>あれば true。</returns>
        public static bool IsTypeAssemblyInGac(string typeName, List<GacEntry> entries)
        {
            if (String.IsNullOrEmpty(typeName)) { return false; }
            string[] parts = typeName.Split(',');
            if (parts.Length < 2) { return false; }
            string assemblyName = parts[1].Trim();
            string version = null;
            string token = null;
            for (int i = 2; i < parts.Length; i++)
            {
                string part = parts[i].Trim();
                if (part.StartsWith("Version=", StringComparison.OrdinalIgnoreCase)) { version = part.Substring(8).Trim(); }
                else if (part.StartsWith("PublicKeyToken=", StringComparison.OrdinalIgnoreCase)) { token = part.Substring(15).Trim(); }
            }
            for (int i = 0; i < entries.Count; i++)
            {
                GacEntry entry = entries[i];
                if (String.Compare(entry.Name, assemblyName, StringComparison.OrdinalIgnoreCase) != 0) { continue; }
                if (version != null && String.Compare(entry.Version, version, StringComparison.OrdinalIgnoreCase) != 0) { continue; }
                if (token != null && String.Compare(entry.PublicKeyToken, token, StringComparison.OrdinalIgnoreCase) != 0) { continue; }
                return true;
            }
            return false;
        }

        /// <summary>"モジュール名 | 型名 | ..." 形式の文字列 (RootConfigEditor.ListGuardHttpModules の要素) から型名を取り出す。</summary>
        /// <param name="listed">一覧の 1 要素。</param>
        /// <returns>型名 (取り出せなければ空文字列)。</returns>
        public static string TypeNameOfListedModule(string listed)
        {
            string[] parts = listed.Split('|');
            return (parts.Length >= 2) ? parts[1].Trim() : "";
        }
    }

    /// <summary>status / coverage コマンド。</summary>
    internal static class StatusCommands
    {
        // ------------------------------------------------------------------
        // status
        // ------------------------------------------------------------------

        /// <summary>
        /// 導入状態を一覧表示する。何も変更しない。
        /// </summary>
        /// <returns>終了コード (表示のみなので常に 0)。</returns>
        public static int Status()
        {
            Report.Section(ProductInfo.DisplayName + " の導入状態");
            Console.WriteLine("  パッチ ID : " + ProductInfo.PatchId);
            Console.WriteLine("  版        : " + ProductInfo.Version + " (" + ProductInfo.ReleaseDate + ")");

            // ---- GAC ----
            Report.Section("GAC (グローバル アセンブリ キャッシュ) にあるモジュール");
            List<GacEntry> gacEntries = AssemblyStore.FindGuardAssemblies();
            if (gacEntries.Count == 0) { Console.WriteLine("  [登録なし]"); }
            for (int i = 0; i < gacEntries.Count; i++)
            {
                Console.WriteLine("  [登録あり] " + gacEntries[i].FullName());
                Console.WriteLine("             " + gacEntries[i].FilePath);
            }

            // ---- 統合パイプライン ----
            Report.Section("統合パイプライン用の登録 (applicationHost.config の <modules>)");
            IisConfigSnapshot snapshot = null;
            try
            {
                snapshot = IisConfigReader.Load();
                if (snapshot == null)
                {
                    Console.WriteLine("  [IIS なし] applicationHost.config が見つかりません: " + ToolEnvironment.ApplicationHostConfigPath());
                }
            }
            catch (Exception error)
            {
                Console.WriteLine("  [読み取り不可] " + error.Message);
            }
            List<ModuleEntry> serverModules = (snapshot == null) ? new List<ModuleEntry>() : snapshot.ServerLevelGuardModules();
            if (snapshot != null)
            {
                if (snapshot.IsSharedConfiguration)
                {
                    Console.WriteLine("  [注意] 共有構成 (Shared Configuration) が有効です: " + snapshot.SharedConfigurationPath);
                }
                if (serverModules.Count == 0) { Console.WriteLine("  [登録なし]"); }
                for (int i = 0; i < serverModules.Count; i++)
                {
                    ModuleEntry module = serverModules[i];
                    Console.WriteLine("  [登録あり] " + module.Name
                        + "  preCondition=" + (module.PreCondition.Length == 0 ? "(なし)" : module.PreCondition)
                        + (module.IsLocked ? "  lockItem=true" : "  (ロックなし)"));
                    Console.WriteLine("             " + module.TypeName);
                    if (!CoverageAnalyzer.IsTypeAssemblyInGac(module.TypeName, gacEntries))
                    {
                        Report.Warn("この登録が指すアセンブリが GAC に見つかりません。このままでは ASP.NET アプリケーションがエラーになります。");
                        Report.Detail("Install.cmd をもう一度実行するか、Uninstall.cmd で登録を外してください。");
                    }
                }
            }

            // ---- クラシック パイプライン ----
            Report.Section("クラシック パイプライン用の登録 (ルート web.config の <httpModules>)");
            RootConfigLocation[] rootConfigs = ToolEnvironment.RootWebConfigs();
            List<string>[] classicModules = new List<string>[rootConfigs.Length];
            for (int i = 0; i < rootConfigs.Length; i++)
            {
                string label = "  " + rootConfigs[i].Label.PadRight(18);
                try
                {
                    classicModules[i] = RootConfigEditor.ListGuardHttpModules(rootConfigs[i].Path);
                    if (classicModules[i] == null)
                    {
                        Console.WriteLine(label + " [ファイルなし] このランタイムは未導入: " + rootConfigs[i].Path);
                        continue;
                    }
                    if (classicModules[i].Count == 0)
                    {
                        Console.WriteLine(label + " [登録なし] " + rootConfigs[i].Path);
                        continue;
                    }
                    Console.WriteLine(label + " [登録あり] " + rootConfigs[i].Path);
                    for (int k = 0; k < classicModules[i].Count; k++)
                    {
                        Console.WriteLine("                       " + classicModules[i][k]);
                        if (!CoverageAnalyzer.IsTypeAssemblyInGac(CoverageAnalyzer.TypeNameOfListedModule(classicModules[i][k]), gacEntries))
                        {
                            Report.Warn("この登録が指すアセンブリが GAC に見つかりません。このままでは ASP.NET アプリケーションがエラーになります。");
                        }
                    }
                }
                catch (Exception error)
                {
                    Console.WriteLine(label + " [読み取り不可] " + rootConfigs[i].Path + " : " + error.Message);
                }
            }

            // ---- イベント ログ ----
            Report.Section("イベント ログのソース");
            try
            {
                Console.WriteLine(EventLog.SourceExists(ProductInfo.EventSourceName)
                    ? "  [登録あり] " + ProductInfo.EventSourceName + " (アプリケーション ログ)"
                    : "  [登録なし] " + ProductInfo.EventSourceName);
            }
            catch (Exception error)
            {
                Console.WriteLine("  [確認不可] " + error.Message);
            }

            // ---- 動作設定 ----
            Report.Section("動作設定 (ルート web.config の <appSettings> の " + ProductInfo.SettingsPrefix + "*)");
            for (int i = 0; i < rootConfigs.Length; i++)
            {
                string label = "  " + rootConfigs[i].Label.PadRight(18) + " ";
                try
                {
                    List<string> settings = RootConfigEditor.ListAppSettings(rootConfigs[i].Path, ProductInfo.SettingsPrefix);
                    if (settings == null) { Console.WriteLine(label + "(ファイルなし)"); continue; }
                    if (settings.Count == 0) { Console.WriteLine(label + "(設定なし = すべて既定値: 遮断モード)"); continue; }
                    Console.WriteLine(label + String.Join(" ; ", settings.ToArray()));
                }
                catch (Exception error)
                {
                    Console.WriteLine(label + "(読み取り不可: " + error.Message + ")");
                }
            }

            // ---- 追加の緩和設定 ----
            Report.Section("追加の緩和設定 (任意)");
            Console.WriteLine("  レガシー パス処理の無効化 (.NET Framework 4.6.2 以降で有効):");
            for (int i = 0; i < rootConfigs.Length; i++)
            {
                if (!rootConfigs[i].IsClr4) { continue; }
                Console.WriteLine("    " + rootConfigs[i].Label.PadRight(18) + " " + RootConfigEditor.DescribeLegacyPathState(rootConfigs[i].Path));
            }
            Console.WriteLine("  X-AspNet-Version ヘッダーの抑止 (httpRuntime enableVersionHeader):");
            for (int i = 0; i < rootConfigs.Length; i++)
            {
                Console.WriteLine("    " + rootConfigs[i].Label.PadRight(18) + " " + RootConfigEditor.DescribeVersionHeaderState(rootConfigs[i].Path));
            }
            if (snapshot != null)
            {
                Console.WriteLine("  ASP.NET の ISAPI フィルター (aspnet_filter.dll。cookieless トークンの書き換えを行う):");
                InstallCommands.PrintCookielessFilterState(snapshot);
            }

            // ---- まとめ ----
            Report.Section("まとめ");
            SummarizeRuntime(true, ProductInfo.ModuleNameClr4, serverModules, rootConfigs, classicModules, gacEntries, snapshot != null);
            SummarizeRuntime(false, ProductInfo.ModuleNameClr2, serverModules, rootConfigs, classicModules, gacEntries, snapshot != null);
            Report.Info("アプリケーション プールごとの適用状況は coverage コマンドで確認できます。");
            return 0;
        }

        /// <summary>
        /// 1 つの CLR (4 または 2.0) について、導入が揃っているかを 1 行にまとめて表示する。
        /// </summary>
        /// <param name="isClr4">CLR 4 なら true、CLR 2.0 なら false。</param>
        /// <param name="moduleName">その CLR 用のモジュール名。</param>
        /// <param name="serverModules">applicationHost.config に登録されている本パッチのモジュール。</param>
        /// <param name="rootConfigs">ルート web.config の一覧 (4 つ)。</param>
        /// <param name="classicModules">各ルート web.config に登録されている本パッチのモジュール (ファイルなしは null)。</param>
        /// <param name="gacEntries">GAC にある本パッチのアセンブリ。</param>
        /// <param name="iisPresent">IIS の構成を読み取れたか。</param>
        private static void SummarizeRuntime(bool isClr4, string moduleName, List<ModuleEntry> serverModules,
            RootConfigLocation[] rootConfigs, List<string>[] classicModules, List<GacEntry> gacEntries, bool iisPresent)
        {
            string runtimeLabel = isClr4 ? "CLR 4 (.NET Framework 4.x)" : "CLR 2.0 (.NET Framework 2.0 / 3.0 / 3.5)";
            bool runtimeInstalled = false;
            List<string> missing = new List<string>();
            for (int i = 0; i < rootConfigs.Length; i++)
            {
                if (rootConfigs[i].IsClr4 != isClr4) { continue; }
                if (classicModules[i] == null) { continue; }   // ファイルなし
                runtimeInstalled = true;
                bool registered = false;
                for (int k = 0; k < classicModules[i].Count; k++)
                {
                    if (classicModules[i][k].StartsWith(moduleName + " ", StringComparison.OrdinalIgnoreCase)
                        && CoverageAnalyzer.IsTypeAssemblyInGac(CoverageAnalyzer.TypeNameOfListedModule(classicModules[i][k]), gacEntries))
                    {
                        registered = true;
                    }
                }
                if (!registered) { missing.Add("クラシック用 (" + (rootConfigs[i].Is64Bit ? "64" : "32") + " ビットのルート web.config)"); }
            }
            if (!runtimeInstalled)
            {
                Report.Info(runtimeLabel + ": このランタイムの ASP.NET は入っていません (この CLR 用のモジュールは不要です)。");
                return;
            }
            bool integratedRegistered = false;
            for (int i = 0; i < serverModules.Count; i++)
            {
                if (String.Compare(serverModules[i].Name, moduleName, StringComparison.OrdinalIgnoreCase) == 0
                    && CoverageAnalyzer.IsTypeAssemblyInGac(serverModules[i].TypeName, gacEntries))
                {
                    integratedRegistered = true;
                }
            }
            if (!integratedRegistered && iisPresent) { missing.Insert(0, "統合パイプライン用 (applicationHost.config)"); }

            if (missing.Count == 0)
            {
                Report.Ok(runtimeLabel + ": " + moduleName + " は、統合・クラシック (64 ビット / 32 ビット) のすべてに登録されています。");
            }
            else
            {
                Report.Warn(runtimeLabel + ": 次の登録がありません → " + String.Join("、", missing.ToArray()));
            }
        }

        // ------------------------------------------------------------------
        // coverage
        // ------------------------------------------------------------------

        /// <summary>
        /// アプリケーション プールごと / アプリケーションごとに、本パッチが効く構成かを調べて表示する。
        /// </summary>
        /// <returns>終了コード (0 = すべて適用 / 3 = 適用されないものがある / 1 = IIS の構成を読めない)。</returns>
        public static int Coverage()
        {
            IisConfigSnapshot snapshot = IisConfigReader.Load();
            if (snapshot == null)
            {
                Report.Error("IIS の構成ファイル (applicationHost.config) が見つかりません: " + ToolEnvironment.ApplicationHostConfigPath());
                return 1;
            }
            List<GacEntry> gacEntries = AssemblyStore.FindGuardAssemblies();
            List<ModuleEntry> serverModules = snapshot.ServerLevelGuardModules();
            RootConfigLocation[] rootConfigs = ToolEnvironment.RootWebConfigs();
            int gaps = 0;

            Report.Section("アプリケーション プールごとの適用状況");
            // プール名 → そのプールに適用されるモジュール名 (適用なしなら空文字列、対象外なら null)。
            Dictionary<string, string> appliedModuleByPool = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < snapshot.Pools.Count; i++)
            {
                AppPoolInfo pool = snapshot.Pools[i];
                int applicationCount = CountApplications(snapshot, pool.Name);
                string title = pool.Name + " (" + pool.Describe() + "、アプリケーション数 " + applicationCount + ")";
                if (pool.IsNoManagedCode)
                {
                    Report.Info(title + " : 対象外 (ASP.NET が動かないプール)");
                    appliedModuleByPool[pool.Name] = null;
                    continue;
                }
                string reason;
                string applied = pool.IsIntegrated
                    ? FindIntegratedModuleForPool(pool, serverModules, gacEntries, out reason)
                    : FindClassicModuleForPool(pool, rootConfigs, gacEntries, out reason);
                appliedModuleByPool[pool.Name] = (applied == null) ? "" : applied;
                if (applied != null)
                {
                    Report.Ok(title + " : " + applied + " が適用されます" + reason);
                }
                else
                {
                    Report.Warn(title + " : 適用されません - " + reason);
                    if (applicationCount > 0) { gaps++; }
                }
            }
            if (snapshot.Pools.Count == 0) { Console.WriteLine("  (アプリケーション プールがありません)"); }

            Report.Section("アプリケーションごとの確認 (モジュールを取り消す記述の有無)");
            int removalCount = 0;
            for (int i = 0; i < snapshot.Applications.Count; i++)
            {
                ApplicationInfo application = snapshot.Applications[i];
                AppPoolInfo pool = snapshot.FindPool(application.PoolName);
                if (pool == null)
                {
                    Report.Warn(application.DisplayName() + " : アプリケーション プール \"" + application.PoolName + "\" が見つかりません。");
                    continue;
                }
                string applied;
                if (!appliedModuleByPool.TryGetValue(pool.Name, out applied) || String.IsNullOrEmpty(applied)) { continue; }
                List<string> removals = CoverageAnalyzer.FindRemovals(snapshot, application, pool.IsIntegrated, applied);
                if (removals.Count == 0) { continue; }
                removalCount++;
                gaps++;
                Report.Warn(application.DisplayName() + " (プール: " + pool.Name + ") : 本パッチのモジュールを取り消す記述があります。");
                for (int k = 0; k < removals.Count; k++) { Report.Detail("- " + removals[k]); }
                Report.Detail("ロック付きで登録している場合、このアプリケーションは構成エラーになります。");
                Report.Detail("ロックなしの場合、このアプリケーションには本パッチが効きません。該当の記述を取り除くか、");
                Report.Detail("その直後に本パッチのモジュールの <add> を書き足してください");
                Report.Detail("(README の「モジュールを外す記述 (clear や remove) があるアプリケーションの場合」を参照)。");
            }
            if (removalCount == 0)
            {
                Report.Ok("モジュールを取り消す記述は見つかりませんでした (各サイト・各アプリケーションのルートの web.config を調査)。");
            }

            Console.WriteLine();
            if (gaps == 0)
            {
                Report.Ok("ASP.NET が動くすべてのアプリケーション プールに、本パッチが適用される構成です。");
                Report.Info("導入や設定変更の直後は、iisreset を実行してから動作確認 (CheckInstall.cmd) を行ってください。");
                return 0;
            }
            Report.Warn("本パッチが適用されない箇所が " + gaps + " 件あります。上の [WARN] を確認してください。");
            return 3;
        }

        /// <summary>指定のプールで動くアプリケーションの数を数える。</summary>
        private static int CountApplications(IisConfigSnapshot snapshot, string poolName)
        {
            int count = 0;
            for (int i = 0; i < snapshot.Applications.Count; i++)
            {
                if (String.Compare(snapshot.Applications[i].PoolName, poolName, StringComparison.OrdinalIgnoreCase) == 0) { count++; }
            }
            return count;
        }

        /// <summary>
        /// 統合パイプラインのプールに適用される本パッチのモジュールを探す。
        /// </summary>
        /// <param name="pool">アプリケーション プール。</param>
        /// <param name="serverModules">applicationHost.config に登録されている本パッチのモジュール。</param>
        /// <param name="gacEntries">GAC にある本パッチのアセンブリ。</param>
        /// <param name="reason">出力: 補足 (適用される場合) または理由 (適用されない場合)。</param>
        /// <returns>適用されるモジュール名。適用されなければ null。</returns>
        private static string FindIntegratedModuleForPool(AppPoolInfo pool, List<ModuleEntry> serverModules,
            List<GacEntry> gacEntries, out string reason)
        {
            reason = "applicationHost.config の <modules> に、このプールに合う登録がありません";
            for (int i = 0; i < serverModules.Count; i++)
            {
                bool handlerOnly;
                if (!IisConfigReader.PreConditionMatches(serverModules[i].PreCondition, pool, out handlerOnly)) { continue; }
                // CLR の版が合うモジュールであること (前提条件に runtimeVersion が無い登録への備え)。
                bool moduleIsClr4 = String.Compare(serverModules[i].Name, ProductInfo.ModuleNameClr2, StringComparison.OrdinalIgnoreCase) != 0;
                if (moduleIsClr4 != pool.IsClr4) { continue; }
                if (!CoverageAnalyzer.IsTypeAssemblyInGac(serverModules[i].TypeName, gacEntries))
                {
                    reason = "登録はありますが、アセンブリが GAC に見つかりません (" + serverModules[i].Name + ")";
                    continue;
                }
                reason = handlerOnly ? " (ASP.NET のハンドラー宛ての要求が対象)" : " (すべての要求が対象)";
                return serverModules[i].Name;
            }
            return null;
        }

        /// <summary>
        /// クラシック パイプラインのプールに適用される本パッチのモジュールを探す。
        /// プールの CLR の版とビット数に対応するルート web.config の &lt;httpModules&gt; を見る。
        /// </summary>
        /// <param name="pool">アプリケーション プール。</param>
        /// <param name="rootConfigs">ルート web.config の一覧 (4 つ)。</param>
        /// <param name="gacEntries">GAC にある本パッチのアセンブリ。</param>
        /// <param name="reason">出力: 補足 (適用される場合) または理由 (適用されない場合)。</param>
        /// <returns>適用されるモジュール名。適用されなければ null。</returns>
        private static string FindClassicModuleForPool(AppPoolInfo pool, RootConfigLocation[] rootConfigs,
            List<GacEntry> gacEntries, out string reason)
        {
            for (int i = 0; i < rootConfigs.Length; i++)
            {
                if (rootConfigs[i].IsClr4 != pool.IsClr4 || rootConfigs[i].Is64Bit == pool.Is32Bit) { continue; }
                List<string> modules;
                try { modules = RootConfigEditor.ListGuardHttpModules(rootConfigs[i].Path); }
                catch (Exception error)
                {
                    reason = "ルート web.config を読み取れません: " + error.Message;
                    return null;
                }
                if (modules == null)
                {
                    reason = "ルート web.config がありません (このランタイムは未導入): " + rootConfigs[i].Path;
                    return null;
                }
                for (int k = 0; k < modules.Count; k++)
                {
                    if (!CoverageAnalyzer.IsTypeAssemblyInGac(CoverageAnalyzer.TypeNameOfListedModule(modules[k]), gacEntries)) { continue; }
                    reason = " (ASP.NET に届くすべての要求が対象)";
                    int separator = modules[k].IndexOf(' ');
                    return (separator > 0) ? modules[k].Substring(0, separator) : modules[k];
                }
                reason = "ルート web.config (" + rootConfigs[i].Label + ") の <httpModules> に有効な登録がありません";
                return null;
            }
            reason = "対応するルート web.config を特定できません";
            return null;
        }
    }
}
