// ============================================================================
//  NemesIIS Guard 管理ツール - InstallCommands.cs
//  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
//
//  導入 (install) と解除 (uninstall)、およびそれらを構成する個別の操作。
//
//  導入の順序 (安全のため、この順序を守る):
//    (1) GAC へモジュールを登録する
//    (2) GAC に入ったことを確認する
//    (3) applicationHost.config へ登録する        ... 統合パイプラインのアプリケーション プール用
//    (4) ルート web.config (64 ビット用 / 32 ビット用) へ登録する ... クラシック パイプライン用
//    (5) イベント ログのソースを登録する
//  GAC に入ったことを確認できない限り、設定ファイルは書き換えない。
//  (読み込めないモジュールを登録すると、すべての ASP.NET アプリケーションがエラーになるため。)
//
//  解除は逆の順序: 設定ファイルの登録を先に外し、その後で GAC から削除する。
//
//  構文は C# 2.0 の範囲のみ。
// ============================================================================
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;

namespace NemesIISGuard
{
    /// <summary>
    /// モジュール DLL の種類 (CLR 2.0 用か CLR 4 用か) に応じた登録計画。
    /// データ構造: DLL のパス、識別名、CLR の別、モジュール名、型の完全名、前提条件、
    ///             編集するルート web.config (64 ビット用 / 32 ビット用)。
    /// </summary>
    internal sealed class ModulePlan
    {
        /// <summary>モジュール DLL のフル パス。</summary>
        public string DllPath;
        /// <summary>アセンブリの識別名。</summary>
        public AssemblyName Name;
        /// <summary>CLR 4 用なら true、CLR 2.0 用なら false。</summary>
        public bool IsClr4;
        /// <summary>IIS に登録するモジュール名 (= アセンブリ名)。</summary>
        public string ModuleName;
        /// <summary>型の完全名 ("NemesIISGuard.GuardModule, アセンブリ完全名")。</summary>
        public string TypeName;
        /// <summary>統合パイプライン用の前提条件 (preCondition)。</summary>
        public string PreCondition;
        /// <summary>ASP.NET のハンドラー宛ての要求だけを検査するなら true。</summary>
        public bool HandlerOnly;
        /// <summary>編集するルート web.config ([0] 64 ビット用、[1] 32 ビット用)。</summary>
        public RootConfigLocation[] RootConfigs;
    }

    /// <summary>導入・解除のコマンド群。</summary>
    internal static class InstallCommands
    {
        // ------------------------------------------------------------------
        // 登録計画
        // ------------------------------------------------------------------

        /// <summary>
        /// DLL を調べて登録計画を作る。
        /// </summary>
        /// <param name="dllPath">モジュール DLL のフル パス。</param>
        /// <param name="handlerOnly">ASP.NET ハンドラー宛ての要求だけを対象にするなら true。</param>
        /// <param name="allRequests">すべての要求を対象にするなら true。</param>
        /// <returns>登録計画。DLL に問題があれば null (エラーは表示済み)。</returns>
        public static ModulePlan BuildPlan(string dllPath, bool handlerOnly, bool allRequests)
        {
            if (!File.Exists(dllPath))
            {
                Report.Error("ファイルが見つかりません: " + dllPath);
                Report.Detail("先に Build.cmd を実行して、モジュールをコンパイルしてください。");
                return null;
            }
            ModulePlan plan = new ModulePlan();
            plan.DllPath = dllPath;
            try
            {
                plan.Name = AssemblyName.GetAssemblyName(dllPath);
            }
            catch (BadImageFormatException)
            {
                Report.Error("この DLL を読み取れません: " + dllPath);
                Report.Detail("CLR 4 用の DLL は、CLR 4 用のツール (" + ProductInfo.BaseName + "ToolClr4.exe) で扱ってください。");
                return null;
            }
            if (!AssemblyStore.HasStrongName(plan.Name))
            {
                Report.Error("アセンブリに厳密名がありません (/keyfile を付けてコンパイルしてください): " + dllPath);
                return null;
            }
            plan.IsClr4 = AssemblyStore.IsClr4Image(dllPath);
            if (plan.IsClr4 && Environment.Version.Major < 4)
            {
                Report.Error("CLR 4 用の DLL は、CLR 4 用のツール (" + ProductInfo.BaseName + "ToolClr4.exe) で扱ってください。");
                return null;
            }
            plan.ModuleName = plan.Name.Name;
            plan.TypeName = ProductInfo.ModuleTypeName + ", " + plan.Name.FullName;

            string runtimeCondition = plan.IsClr4 ? "runtimeVersionv4.0" : "runtimeVersionv2.0";
            // 既定 (CLR 4 用 / CLR 2.0 用とも): ASP.NET のハンドラーに割り当てられた要求だけを検査する
            //   (preCondition に "managedHandler" を付ける。ASP.NET 標準のモジュールと同じ指定)。
            //   - 攻撃は必ず ASP.NET のハンドラー (ページのコンパイル) を経由するので、攻撃の経路はすべて検査対象に入る。
            //   - クラシック パイプラインで検査対象になる範囲 (ASP.NET に届いた要求) と同じになる。
            //   - 静的ファイルや PHP など、ASP.NET を通らない要求の動作は一切変わらない。
            // --all-requests を指定すると、すべての要求を検査する ("managedHandler" を付けない)。
            //   その場合、静的ファイルなどの要求もマネージド コードを通るようになり、ASP.NET 自身の URL 検証
            //   (パスの長さ 260 文字・クエリ文字列の長さ 2048 文字・パス中の & や % などの禁止) が
            //   それらの要求にも掛かるようになる点に注意 (公開リファレンス ソースで確認した ASP.NET の動作)。
            plan.HandlerOnly = true;
            if (handlerOnly) { plan.HandlerOnly = true; }
            if (allRequests) { plan.HandlerOnly = false; }
            plan.PreCondition = plan.HandlerOnly ? ("managedHandler," + runtimeCondition) : runtimeCondition;

            RootConfigLocation[] all = ToolEnvironment.RootWebConfigs();
            plan.RootConfigs = plan.IsClr4
                ? new RootConfigLocation[] { all[0], all[1] }
                : new RootConfigLocation[] { all[2], all[3] };
            return plan;
        }

        // ------------------------------------------------------------------
        // install
        // ------------------------------------------------------------------

        /// <summary>
        /// 導入を 1 コマンドで行う。
        /// </summary>
        /// <param name="args">args[1] = モジュール DLL、以降はオプション。</param>
        /// <returns>終了コード (0 = 成功 / 1 = 失敗、または手作業が残っている)。</returns>
        public static int Install(string[] args)
        {
            bool dryRun = ToolEnvironment.HasFlag(args, 2, "--dry-run");
            bool noGac = ToolEnvironment.HasFlag(args, 2, "--no-gac");
            bool force = ToolEnvironment.HasFlag(args, 2, "--force");
            bool noIntegrated = ToolEnvironment.HasFlag(args, 2, "--no-integrated");
            bool noClassic = ToolEnvironment.HasFlag(args, 2, "--no-classic");
            bool lockClassic = ToolEnvironment.HasFlag(args, 2, "--lock-classic");
            bool noLock = ToolEnvironment.HasFlag(args, 2, "--no-lock");
            bool allowSharedConfiguration = ToolEnvironment.HasFlag(args, 2, "--allow-shared-config");

            string dllPath = Path.GetFullPath(args[1]);
            ModulePlan plan = BuildPlan(dllPath,
                ToolEnvironment.HasFlag(args, 2, "--handler-only"), ToolEnvironment.HasFlag(args, 2, "--all-requests"));
            if (plan == null) { return 1; }

            // ---- 現在の IIS の構成を読む (事前確認用) ----
            IisConfigSnapshot snapshot = null;
            string snapshotError = null;
            try { snapshot = IisConfigReader.Load(); }
            catch (Exception error) { snapshotError = error.Message; }

            // ---- 行う内容の表示 ----
            Report.Section("導入内容: " + plan.ModuleName + (plan.IsClr4 ? " (CLR 4 = .NET Framework 4.x 用)" : " (CLR 2.0 = .NET Framework 2.0 / 3.0 / 3.5 用)"));
            Console.WriteLine("  モジュール DLL       : " + plan.DllPath);
            Console.WriteLine("  型                   : " + plan.TypeName);
            Console.WriteLine("  GAC への登録         : " + (noGac ? "行わない (--no-gac)" : "行う"));
            Console.WriteLine("  統合パイプライン用   : " + (noIntegrated ? "登録しない (--no-integrated)"
                : "applicationHost.config の <modules> へ登録 (preCondition=" + plan.PreCondition
                    + (noLock ? "、ロックなし" : "、lockItem=true") + ")"));
            for (int i = 0; i < plan.RootConfigs.Length; i++)
            {
                string label = "  クラシック用 (" + (plan.RootConfigs[i].Is64Bit ? "64" : "32") + " ビット): ";
                if (noClassic) { Console.WriteLine(label + "登録しない (--no-classic)"); continue; }
                Console.WriteLine(label + plan.RootConfigs[i].Path
                    + (File.Exists(plan.RootConfigs[i].Path) ? "" : "  [ファイルなし: 対象外]")
                    + (lockClassic ? "  (lockItem=true)" : ""));
            }
            Console.WriteLine("  検査の対象           : " + (plan.HandlerOnly
                ? "ASP.NET が処理する要求 (統合パイプラインでは ASP.NET のハンドラーに割り当てられた要求)"
                : "すべての要求 (統合パイプラインでは静的ファイルなどの要求も含む: --all-requests)"));

            // ---- 事前確認 ----
            bool blocked = false;
            if (snapshot == null && !noIntegrated)
            {
                Report.Error("IIS の構成ファイル (applicationHost.config) を読み取れません。"
                    + (snapshotError == null ? "IIS が入っていない可能性があります。" : snapshotError));
                Report.Detail("場所: " + ToolEnvironment.ApplicationHostConfigPath());
                blocked = true;
            }
            if (snapshot != null && snapshot.IsSharedConfiguration && !noIntegrated && !allowSharedConfiguration)
            {
                Report.Error("この IIS は「共有構成」(Shared Configuration) を使っています: " + snapshot.SharedConfigurationPath);
                Report.Detail("applicationHost.config への登録は、同じ構成を共有するすべてのサーバーに同時に効きます。");
                Report.Detail("モジュールが GAC に入っていないサーバーでは、ASP.NET アプリケーションがエラーになります。");
                Report.Detail("次の順序で導入してください (README の「Web ファーム (共有構成) の場合」を参照):");
                Report.Detail("  1) 1 台でコンパイルし、patch フォルダー全体 (key と out を含む) を全サーバーへコピーする");
                Report.Detail("  2) 最後の 1 台を除く各サーバーで、--no-integrated を付けて導入する");
                Report.Detail("  3) 最後の 1 台で、--allow-shared-config を付けて導入する");
                blocked = true;
            }
            if (snapshot != null && !noIntegrated && !noLock)
            {
                List<string> conflicts = CoverageAnalyzer.FindRemovalsForRuntime(snapshot, plan.IsClr4, true, plan.ModuleName);
                if (conflicts.Count > 0)
                {
                    PrintLockConflicts(conflicts, force, "--no-lock");
                    if (!force) { blocked = true; }
                }
            }
            if (snapshot != null && !noClassic && lockClassic)
            {
                List<string> conflicts = CoverageAnalyzer.FindRemovalsForRuntime(snapshot, plan.IsClr4, false, plan.ModuleName);
                if (conflicts.Count > 0)
                {
                    PrintLockConflicts(conflicts, force, "--lock-classic を外す");
                    if (!force) { blocked = true; }
                }
            }
            if (!File.Exists(plan.RootConfigs[0].Path) && !File.Exists(plan.RootConfigs[1].Path))
            {
                Report.Warn("この CLR 用のルート web.config が 1 つも見つかりません。この CLR の ASP.NET が入っていない可能性があります。");
            }

            if (dryRun)
            {
                if (blocked) { Report.Warn("上記の [ERROR] のため、実際の導入は中止されます。"); }
                Report.Ok("--dry-run が指定されたため、何も変更していません。");
                return blocked ? 1 : 0;
            }
            if (blocked)
            {
                Report.Error("導入を中止しました。何も変更していません。");
                return 1;
            }
            if (!ToolEnvironment.IsAdministrator() && !force)
            {
                Report.Error("管理者として実行されていません。「管理者として実行」したコマンド プロンプトから実行してください。何も変更していません。");
                return 1;
            }

            // ---- (1)(2) GAC への登録と確認 ----
            Report.Section("(1) GAC への登録");
            if (!noGac)
            {
                try { AssemblyStore.InstallCore(dllPath); }
                catch (Exception error) { Report.Warn("GAC への登録中にエラーが発生しました: " + error.Message); }
            }
            string inGac = AssemblyStore.FindInGac(plan.Name);
            if (inGac == null)
            {
                if (!force)
                {
                    Report.Error("GAC にアセンブリが見つかりません。設定ファイルは変更していません。");
                    Report.Detail("管理者として実行しているか確認してください。");
                    return 1;
                }
                Report.Warn("GAC の確認を省略して続行します (--force)。");
            }
            else
            {
                Report.Ok("GAC に登録されています: " + inGac);
            }

            // ---- (3) 統合パイプライン: applicationHost.config ----
            bool manualStepRemains = false;
            if (!noIntegrated)
            {
                Report.Section("(2) 統合パイプライン用の登録 (applicationHost.config)");
                if (!IisWriter.IsAvailable)
                {
                    Report.Warn(IisWriter.UnavailableMessage);
                    Report.Detail("次のコマンドを 1 行で実行してください:");
                    Report.Detail(BuildAppcmdAddCommand(plan));
                    manualStepRemains = true;
                }
                else if (HasSameServerRegistration(snapshot, plan.ModuleName, plan.TypeName, plan.PreCondition, !noLock))
                {
                    // 同じ内容で登録済みなら、applicationHost.config は書き換えない。
                    // (書き換えると IIS が構成の変更を検知して、動いているアプリケーション プールを
                    //  作り直すことがある。導入を何度実行しても、余計な変更が起きないようにする。)
                    Report.Ok("applicationHost.config に登録済みです (変更なし): " + plan.ModuleName);
                }
                else
                {
                    BackupApplicationHostConfig(snapshot);
                    IisWriter.AddModule(plan.ModuleName, plan.TypeName, plan.PreCondition, !noLock);
                    Report.Ok("applicationHost.config の <modules> へ登録しました: " + plan.ModuleName);
                }
            }

            // ---- (4) クラシック パイプライン: ルート web.config (64 ビット用と 32 ビット用) ----
            if (!noClassic)
            {
                Report.Section("(3) クラシック パイプライン用の登録 (ルート web.config)");
                for (int i = 0; i < plan.RootConfigs.Length; i++)
                {
                    int code = RootConfigEditor.AddHttpModule(plan.RootConfigs[i].Path, plan.ModuleName, plan.TypeName, lockClassic);
                    if (code != 0) { return code; }
                }
            }

            // ---- (5) イベント ログのソース (失敗しても導入は成功とする) ----
            Report.Section("(4) イベント ログのソース登録");
            try { EventSource(true); }
            catch (Exception error) { Report.Warn("イベント ログのソースを登録できませんでした (遮断の動作には影響しません): " + error.Message); }

            // ---- 結果の確認 ----
            if (!noIntegrated && IisWriter.IsAvailable)
            {
                VerifyIntegratedRegistration(plan.ModuleName);
            }

            Console.WriteLine();
            if (manualStepRemains)
            {
                Report.Warn(plan.ModuleName + " の導入は一部が未完了です (上記の appcmd コマンドを実行してください)。");
                return 1;
            }
            Report.Ok(plan.ModuleName + " を導入しました。");
            Report.Info("稼働中のアプリケーションへ確実に反映するには、iisreset を実行してください。");
            return 0;
        }

        /// <summary>ロック付き登録と衝突する記述 (clear / remove) の一覧と、対処方法を表示する。</summary>
        /// <param name="conflicts">見つかった記述の一覧。</param>
        /// <param name="force">--force が指定されているか。</param>
        /// <param name="alternative">衝突を避けるためのオプションの説明。</param>
        private static void PrintLockConflicts(List<string> conflicts, bool force, string alternative)
        {
            if (force) { Report.Warn("モジュール一覧を取り消す記述のあるアプリケーションが見つかりました (--force のため続行します):"); }
            else { Report.Error("モジュール一覧を取り消す記述 (<clear/> または <remove>) のあるアプリケーションが見つかりました:"); }
            for (int i = 0; i < conflicts.Count; i++) { Report.Detail("- " + conflicts[i]); }
            Report.Detail("ロック (lockItem) 付きで登録すると、これらのアプリケーションは構成エラー (HTTP 500.19 など) になります。");
            Report.Detail("対処 (どちらか一方):");
            Report.Detail("  a) 上記の web.config から該当の記述を取り除いてから、もう一度導入する (推奨)");
            Report.Detail("  b) " + alternative + " を指定してロックなしで導入する");
            Report.Detail("     (この場合、上記のアプリケーションには本パッチが効きません。coverage コマンドで確認できます)");
        }

        /// <summary>IIS の管理 API を使えない場合に、手作業で実行してもらう appcmd コマンドを組み立てる。</summary>
        /// <param name="plan">登録計画。</param>
        /// <returns>コマンド ライン (1 行)。</returns>
        private static string BuildAppcmdAddCommand(ModulePlan plan)
        {
            return "%windir%\\System32\\inetsrv\\appcmd.exe set config -section:system.webServer/modules /+\"[name='"
                + plan.ModuleName + "',type='" + plan.TypeName + "',preCondition='" + plan.PreCondition + "']\" /commit:apphost";
        }

        /// <summary>applicationHost.config のバックアップを作る (失敗しても処理は続ける)。</summary>
        /// <param name="snapshot">読み取り済みの構成 (null 可)。</param>
        private static void BackupApplicationHostConfig(IisConfigSnapshot snapshot)
        {
            string path = (snapshot != null) ? snapshot.ConfigPath : ToolEnvironment.ApplicationHostConfigPath();
            try
            {
                if (File.Exists(path)) { ToolEnvironment.BackupFile(path); }
            }
            catch (Exception error)
            {
                Report.Warn("applicationHost.config のバックアップを作成できませんでした: " + error.Message);
            }
        }

        /// <summary>applicationHost.config を読み直し、モジュールが登録されたことを確かめて表示する。</summary>
        /// <param name="moduleName">モジュール名。</param>
        private static void VerifyIntegratedRegistration(string moduleName)
        {
            try
            {
                IisConfigSnapshot after = IisConfigReader.Load();
                if (after == null) { return; }
                List<ModuleEntry> modules = after.ServerLevelGuardModules();
                for (int i = 0; i < modules.Count; i++)
                {
                    if (String.Compare(modules[i].Name, moduleName, StringComparison.OrdinalIgnoreCase) == 0)
                    {
                        Report.Ok("登録を確認しました (applicationHost.config): " + modules[i].Name
                            + " preCondition=" + modules[i].PreCondition + (modules[i].IsLocked ? " lockItem=true" : ""));
                        return;
                    }
                }
                Report.Warn("applicationHost.config に登録が見当たりません。status コマンドで確認してください。");
            }
            catch (Exception error)
            {
                Report.Warn("登録の確認中にエラーが発生しました: " + error.Message);
            }
        }

        // ------------------------------------------------------------------
        // uninstall
        // ------------------------------------------------------------------

        /// <summary>
        /// 解除を 1 コマンドで行う。設定ファイルの登録を先に外し、その後で GAC から削除する。
        /// モジュール名だけを指定して実行できるので、コンパイル済みの DLL を無くした場合でも解除できる。
        /// </summary>
        /// <param name="args">args[1] = モジュール名 (例 NemesIISGuardClr4) またはモジュール DLL のパス、以降はオプション。</param>
        /// <returns>終了コード。</returns>
        public static int Uninstall(string[] args)
        {
            bool keepGac = ToolEnvironment.HasFlag(args, 2, "--keep-gac");
            bool noIntegrated = ToolEnvironment.HasFlag(args, 2, "--no-integrated");
            bool force = ToolEnvironment.HasFlag(args, 2, "--force");
            bool allowSharedConfiguration = ToolEnvironment.HasFlag(args, 2, "--allow-shared-config");

            string moduleName = ResolveModuleName(args[1]);
            if (moduleName == null) { return 1; }
            if (!moduleName.StartsWith(ProductInfo.BaseName, StringComparison.OrdinalIgnoreCase))
            {
                Report.Error("このコマンドで解除できるのは、名前が " + ProductInfo.BaseName + " で始まるモジュールだけです: " + moduleName);
                return 2;
            }
            if (!ToolEnvironment.IsAdministrator() && !force)
            {
                Report.Error("管理者として実行されていません。「管理者として実行」したコマンド プロンプトから実行してください。何も変更していません。");
                return 1;
            }

            Report.Section("解除: " + moduleName);
            int result = 0;

            // ---- 統合パイプライン: applicationHost.config ----
            if (!noIntegrated)
            {
                IisConfigSnapshot snapshot = null;
                try { snapshot = IisConfigReader.Load(); }
                catch (Exception error) { Report.Warn("applicationHost.config を読み取れません: " + error.Message); }

                bool registered = IsRegisteredAtServerLevel(snapshot, moduleName);
                if (snapshot != null && !registered)
                {
                    Report.Ok("applicationHost.config に登録はありません (変更なし)。");
                }
                else if (snapshot != null && snapshot.IsSharedConfiguration && !allowSharedConfiguration)
                {
                    Report.Error("この IIS は「共有構成」を使っています。applicationHost.config からの解除は、構成を共有するすべてのサーバーに同時に効きます。");
                    Report.Detail("よければ --allow-shared-config を付けて、もう一度実行してください。");
                    result = 1;
                }
                else if (!IisWriter.IsAvailable)
                {
                    Report.Error(IisWriter.UnavailableMessage);
                    Report.Detail("次のコマンドを 1 行で実行してから、もう一度解除を実行してください:");
                    Report.Detail("%windir%\\System32\\inetsrv\\appcmd.exe set config -section:system.webServer/modules /-\"[name='" + moduleName + "']\" /commit:apphost");
                    result = 1;
                }
                else
                {
                    try
                    {
                        BackupApplicationHostConfig(snapshot);
                        bool removed = IisWriter.RemoveModule(moduleName);
                        Report.Ok(removed ? "applicationHost.config から登録を取り除きました: " + moduleName
                            : "applicationHost.config に登録はありません (変更なし)。");
                    }
                    catch (Exception error)
                    {
                        Report.Error("applicationHost.config の変更に失敗しました: " + error.Message);
                        result = 1;
                    }
                }
            }

            // ---- クラシック パイプライン: ルート web.config (4 つすべてを確認する) ----
            RootConfigLocation[] rootConfigs = ToolEnvironment.RootWebConfigs();
            for (int i = 0; i < rootConfigs.Length; i++)
            {
                try
                {
                    if (!File.Exists(rootConfigs[i].Path)) { continue; }
                    int code = RootConfigEditor.RemoveHttpModule(rootConfigs[i].Path, moduleName);
                    if (code != 0) { result = code; }
                }
                catch (Exception error)
                {
                    Report.Error("ルート web.config の変更に失敗しました: " + rootConfigs[i].Path + " : " + error.Message);
                    result = 1;
                }
            }

            if (result != 0)
            {
                Report.Error("設定の解除に失敗した箇所があります。GAC からは削除していません (登録が残ったまま削除すると、アプリケーションがエラーになるため)。");
                return result;
            }

            // ---- --no-integrated を指定した場合の安全確認 ----
            // applicationHost.config に登録が残ったまま GAC から DLL を削除すると、統合パイプラインの
            // ASP.NET アプリケーションが「アセンブリを読み込めない」というエラーになる。
            // そのため、登録が残っている場合は GAC からの削除を見送る
            // (共有構成の Web ファームで、解除の順序を誤った場合などの保険)。
            if (!keepGac && noIntegrated && !force)
            {
                IisConfigSnapshot remainingSnapshot = null;
                try { remainingSnapshot = IisConfigReader.Load(); }
                catch (Exception) { remainingSnapshot = null; }
                if (remainingSnapshot != null && IsRegisteredAtServerLevel(remainingSnapshot, moduleName))
                {
                    Report.Warn("applicationHost.config に " + moduleName + " の登録が残っているため、GAC からは削除しませんでした。");
                    Report.Detail("(登録が残ったまま GAC から削除すると、ASP.NET アプリケーションがエラーになるためです。)");
                    Report.Detail("applicationHost.config の登録を外した後で、もう一度解除を実行してください。");
                    Report.Detail("共有構成 (Web ファーム) の場合は、README の「Web ファーム (共有構成) の場合」を参照してください。");
                    return 1;
                }
            }

            // ---- GAC からの削除 (同じ名前のアセンブリをすべて) ----
            if (!keepGac)
            {
                int gacResult = RemoveFromGacByName(moduleName);
                if (gacResult != 0) { return gacResult; }
            }

            // ---- イベント ログのソース (本パッチのモジュールが 1 つも登録されていなくなったら削除) ----
            try
            {
                if (!AnyGuardModuleRegistered())
                {
                    EventSource(false);
                }
            }
            catch (Exception error)
            {
                Report.Warn("イベント ログのソースを削除できませんでした (動作には影響しません): " + error.Message);
            }

            Console.WriteLine();
            Report.Ok(moduleName + " を解除しました。");
            Report.Info("稼働中のアプリケーションへ確実に反映するには、iisreset を実行してください。");
            return 0;
        }

        /// <summary>
        /// uninstall の引数 (モジュール名、または DLL のパス) からモジュール名を決める。
        /// </summary>
        /// <param name="argument">モジュール名、または DLL のパス。</param>
        /// <returns>モジュール名。決められなければ null (エラーは表示済み)。</returns>
        private static string ResolveModuleName(string argument)
        {
            bool looksLikeFile = argument.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
                || argument.IndexOf('\\') >= 0 || argument.IndexOf('/') >= 0;
            if (!looksLikeFile) { return argument.Trim(); }

            string fullPath = Path.GetFullPath(argument);
            if (File.Exists(fullPath))
            {
                try { return AssemblyName.GetAssemblyName(fullPath).Name; }
                catch (Exception) { }
            }
            // ファイルが無い、または読めない場合は、ファイル名 (拡張子なし) をモジュール名とみなす。
            string name = Path.GetFileNameWithoutExtension(fullPath);
            if (String.IsNullOrEmpty(name))
            {
                Report.Error("モジュール名を決められません: " + argument);
                return null;
            }
            return name;
        }

        /// <summary>サーバー全体のモジュール一覧に、指定の名前の登録があるか。</summary>
        private static bool IsRegisteredAtServerLevel(IisConfigSnapshot snapshot, string moduleName)
        {
            if (snapshot == null) { return true; }   // 読めない場合は「あるかもしれない」として扱う
            for (int i = 0; i < snapshot.Modules.Count; i++)
            {
                if (snapshot.Modules[i].LocationPath.Length == 0
                    && String.Compare(snapshot.Modules[i].Name, moduleName, StringComparison.OrdinalIgnoreCase) == 0)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>
        /// applicationHost.config のサーバー全体の &lt;modules&gt; に、これから登録しようとしている内容と
        /// まったく同じ登録が既にあるかを調べる (あれば、書き換えを省略できる)。
        /// </summary>
        /// <param name="snapshot">読み取った IIS の構成 (読めなかった場合は null)。</param>
        /// <param name="moduleName">モジュール名。</param>
        /// <param name="typeName">型の完全名 ("名前空間.クラス, アセンブリ完全名")。</param>
        /// <param name="preCondition">前提条件 (preCondition)。</param>
        /// <param name="locked">lockItem="true" を付けて登録するなら true。</param>
        /// <returns>名前・型・前提条件・ロックの有無がすべて同じ登録が、ちょうど 1 つあれば true。</returns>
        private static bool HasSameServerRegistration(IisConfigSnapshot snapshot, string moduleName, string typeName, string preCondition, bool locked)
        {
            if (snapshot == null) { return false; }   // 読めない場合は「同じとは言えない」として、登録し直す
            int found = 0;
            bool same = false;
            for (int i = 0; i < snapshot.Modules.Count; i++)
            {
                ModuleEntry entry = snapshot.Modules[i];
                if (entry.LocationPath.Length != 0) { continue; }
                if (String.Compare(entry.Name, moduleName, StringComparison.OrdinalIgnoreCase) != 0) { continue; }
                found++;
                same = String.Equals(entry.TypeName, typeName, StringComparison.Ordinal)
                    && String.Equals(entry.PreCondition, preCondition, StringComparison.Ordinal)
                    && (entry.IsLocked == locked);
            }
            return found == 1 && same;
        }

        /// <summary>本パッチのモジュールが、どこか 1 か所にでも登録されているかを調べる。</summary>
        /// <returns>登録が残っていれば true。</returns>
        private static bool AnyGuardModuleRegistered()
        {
            IisConfigSnapshot snapshot = IisConfigReader.Load();
            if (snapshot != null && snapshot.ServerLevelGuardModules().Count > 0) { return true; }
            RootConfigLocation[] rootConfigs = ToolEnvironment.RootWebConfigs();
            for (int i = 0; i < rootConfigs.Length; i++)
            {
                List<string> modules = RootConfigEditor.ListGuardHttpModules(rootConfigs[i].Path);
                if (modules != null && modules.Count > 0) { return true; }
            }
            return false;
        }

        /// <summary>
        /// GAC から、指定の名前のアセンブリをすべて (版や公開キー トークンが違うものも含めて) 削除する。
        /// GAC の中のファイルを一時フォルダーへコピーし、そのコピーを使って識別名を伝える。
        /// </summary>
        /// <param name="moduleName">アセンブリ名 (= モジュール名)。</param>
        /// <returns>終了コード (0 = 成功 / 1 = 残っているものがある)。</returns>
        private static int RemoveFromGacByName(string moduleName)
        {
            List<GacEntry> entries = AssemblyStore.FindGuardAssemblies();
            int found = 0;
            int remaining = 0;
            for (int i = 0; i < entries.Count; i++)
            {
                GacEntry entry = entries[i];
                if (String.Compare(entry.Name, moduleName, StringComparison.OrdinalIgnoreCase) != 0) { continue; }
                found++;
                if (entry.IsClr4Gac && Environment.Version.Major < 4)
                {
                    Report.Warn("CLR 4 用の GAC にあるアセンブリは、CLR 4 用のツール (" + ProductInfo.BaseName + "ToolClr4.exe) で削除してください: " + entry.FilePath);
                    remaining++;
                    continue;
                }
                string temporaryDirectory = Path.Combine(Path.GetTempPath(), ProductInfo.BaseName + "-uninstall-" + Guid.NewGuid().ToString("N"));
                try
                {
                    Directory.CreateDirectory(temporaryDirectory);
                    string copy = Path.Combine(temporaryDirectory, entry.Name + ".dll");
                    File.Copy(entry.FilePath, copy, true);
                    AssemblyStore.RemoveCore(copy);
                }
                catch (Exception error)
                {
                    Report.Warn("GAC からの削除中にエラーが発生しました: " + error.Message);
                }
                finally
                {
                    try { if (Directory.Exists(temporaryDirectory)) { Directory.Delete(temporaryDirectory, true); } }
                    catch (Exception) { }
                }
                if (File.Exists(entry.FilePath))
                {
                    Report.Warn("GAC にまだ残っています (使用中の可能性があります): " + entry.FilePath);
                    remaining++;
                }
                else
                {
                    Report.Ok("GAC から削除しました: " + entry.FullName());
                }
            }
            if (found == 0)
            {
                Report.Ok("GAC に " + moduleName + " はありません (変更なし)。");
            }
            if (remaining > 0)
            {
                Report.Warn("iisreset を実行した後で、もう一度解除を実行してください (設定の登録は既に外れているので、動作への影響はありません)。");
                return 1;
            }
            return 0;
        }

        // ------------------------------------------------------------------
        // 個別の操作 (1 手順ずつ行う場合に使う)
        // ------------------------------------------------------------------

        /// <summary>applicationHost.config へモジュールを登録する (個別操作)。</summary>
        /// <param name="name">モジュール名。</param>
        /// <param name="type">型の完全名。</param>
        /// <param name="preCondition">前提条件 ("-" なら付けない)。</param>
        /// <param name="lockItem">ロックするなら true。</param>
        /// <returns>終了コード。</returns>
        public static int IisAddModule(string name, string type, string preCondition, bool lockItem)
        {
            ToolEnvironment.WarnIfNotAdministrator();
            IisConfigSnapshot snapshot = null;
            try { snapshot = IisConfigReader.Load(); }
            catch (Exception) { }
            BackupApplicationHostConfig(snapshot);
            IisWriter.AddModule(name, type, preCondition, lockItem);
            Report.Ok("applicationHost.config の <modules> へ登録しました: " + name);
            return 0;
        }

        /// <summary>applicationHost.config からモジュールの登録を取り除く (個別操作)。</summary>
        /// <param name="name">モジュール名。</param>
        /// <returns>終了コード。</returns>
        public static int IisRemoveModule(string name)
        {
            ToolEnvironment.WarnIfNotAdministrator();
            IisConfigSnapshot snapshot = null;
            try { snapshot = IisConfigReader.Load(); }
            catch (Exception) { }
            BackupApplicationHostConfig(snapshot);
            bool removed = IisWriter.RemoveModule(name);
            Report.Ok(removed ? "applicationHost.config から登録を取り除きました: " + name
                : "applicationHost.config に登録はありません (変更なし): " + name);
            return 0;
        }

        /// <summary>
        /// イベント ログ (アプリケーション ログ) のソースを登録する、または削除する。
        /// ソースの登録には管理者権限が必要で、ワーカー プロセス (w3wp.exe) からは登録できないため、
        /// 導入時にあらかじめ登録しておく。
        /// </summary>
        /// <param name="create">true = 登録する / false = 削除する。</param>
        /// <returns>終了コード。</returns>
        public static int EventSource(bool create)
        {
            string source = ProductInfo.EventSourceName;
            if (create)
            {
                if (EventLog.SourceExists(source))
                {
                    Report.Ok("イベント ログのソースは登録済みです: " + source);
                    return 0;
                }
                EventLog.CreateEventSource(source, "Application");
                Report.Ok("イベント ログのソースを登録しました: " + source);
                return 0;
            }
            if (!EventLog.SourceExists(source))
            {
                Report.Ok("イベント ログのソースは登録されていません (変更なし): " + source);
                return 0;
            }
            EventLog.DeleteEventSource(source);
            Report.Ok("イベント ログのソースを削除しました: " + source);
            return 0;
        }

        // ------------------------------------------------------------------
        // ASP.NET の ISAPI フィルター (aspnet_filter.dll) の無効化 (任意の追加緩和策)
        // ------------------------------------------------------------------

        /// <summary>
        /// ASP.NET の ISAPI フィルター (aspnet_filter.dll) の状態を表示する。
        /// </summary>
        /// <returns>終了コード (表示のみなので 0)。</returns>
        public static int ShowCookielessFilter()
        {
            IisConfigSnapshot snapshot = IisConfigReader.Load();
            if (snapshot == null)
            {
                Report.Error("IIS の構成ファイル (applicationHost.config) が見つかりません。");
                return 1;
            }
            PrintCookielessFilterState(snapshot);
            return 0;
        }

        /// <summary>ASP.NET の ISAPI フィルターの状態を表示する (status からも使う)。</summary>
        /// <param name="snapshot">読み取り済みの構成。</param>
        public static void PrintCookielessFilterState(IisConfigSnapshot snapshot)
        {
            int count = 0;
            for (int i = 0; i < snapshot.IsapiFilters.Count; i++)
            {
                IsapiFilterEntry filter = snapshot.IsapiFilters[i];
                if (!IisWriter.IsAspNetFilterPath(filter.FilePath)) { continue; }
                count++;
                Console.WriteLine("  " + (filter.IsEnabled ? "[有効]  " : "[無効]  ") + filter.Name
                    + (filter.PreCondition.Length > 0 ? "  (" + filter.PreCondition + ")" : "")
                    + (filter.LocationPath.Length > 0 ? "  [場所: " + filter.LocationPath + "]" : ""));
                Console.WriteLine("           " + filter.FilePath);
            }
            if (count == 0)
            {
                Console.WriteLine("  (ASP.NET の ISAPI フィルターは登録されていません)");
            }
        }

        /// <summary>
        /// ASP.NET の ISAPI フィルター (aspnet_filter.dll) を無効にする、または元に戻す。
        ///
        /// このフィルターは、URL の中の cookieless トークン (/(S(...))/ など) を取り除く役目を持つ。
        /// CVE-2026-142748 の攻撃手順のうち「クエリ文字列の一部がパスへ混入する」不具合は、
        /// このフィルターが URL を書き換えたときに発生する。フィルターを無効にすると、その引き金が無くなる。
        /// (本パッチのモジュールよりも手前の、ネイティブ コードの段階で起きる現象なので、
        ///  モジュールでは防げないワーカー プロセスの異常終了などにも効く。)
        ///
        /// 副作用: cookieless セッション / cookieless フォーム認証 (URL にセッション ID 等を埋め込む方式) を
        ///         使っているアプリケーションは動かなくなる可能性がある。使っていないことを確認してから実行すること。
        /// </summary>
        /// <param name="disable">true = 無効にする / false = 元に戻す。</param>
        /// <param name="force">事前確認の警告があっても続行するなら true。</param>
        /// <returns>終了コード。</returns>
        public static int ChangeCookielessFilter(bool disable, bool force)
        {
            IisConfigSnapshot snapshot = IisConfigReader.Load();
            if (snapshot == null)
            {
                Report.Error("IIS の構成ファイル (applicationHost.config) が見つかりません。");
                return 1;
            }
            if (!ToolEnvironment.IsAdministrator() && !force)
            {
                Report.Error("管理者として実行されていません。「管理者として実行」したコマンド プロンプトから実行してください。何も変更していません。");
                return 1;
            }
            if (disable && !force)
            {
                // このフィルターを無効にすると、bin や App_Data などへの直接アクセスを防ぐ役目は
                // IIS の「要求フィルター」(hiddenSegments) だけが担うことになる。入っていることを確かめる。
                bool requestFilteringPresent = false;
                for (int i = 0; i < snapshot.Modules.Count; i++)
                {
                    if (snapshot.Modules[i].LocationPath.Length == 0
                        && String.Compare(snapshot.Modules[i].Name, "RequestFilteringModule", StringComparison.OrdinalIgnoreCase) == 0)
                    {
                        requestFilteringPresent = true;
                    }
                }
                if (!requestFilteringPresent)
                {
                    Report.Error("IIS の「要求フィルター」(Request Filtering) が見つかりません。");
                    Report.Detail("この状態で ASP.NET の ISAPI フィルターを無効にすると、bin フォルダーなどが保護されなくなるおそれがあります。");
                    Report.Detail("先に「要求フィルター」の役割サービスを追加してください。何も変更していません。");
                    return 1;
                }
            }

            // 変更が必要かどうかを、書き換える前に調べる。
            // (既に目的の状態になっている場合は、applicationHost.config を書き換えず、バックアップも作らない。)
            int registeredCount = 0;    // サーバー全体の設定にある、ASP.NET の ISAPI フィルターの数
            int pendingCount = 0;       // そのうち、状態を変える必要があるものの数
            for (int i = 0; i < snapshot.IsapiFilters.Count; i++)
            {
                IsapiFilterEntry filter = snapshot.IsapiFilters[i];
                if (filter.LocationPath.Length != 0) { continue; }
                if (!IisWriter.IsAspNetFilterPath(filter.FilePath)) { continue; }
                registeredCount++;
                if (filter.IsEnabled == disable) { pendingCount++; }
            }
            if (registeredCount == 0)
            {
                Report.Ok("ASP.NET の ISAPI フィルターは登録されていません (変更なし)。");
                return 0;
            }
            if (pendingCount == 0)
            {
                Report.Ok(disable ? "ASP.NET の ISAPI フィルターは既に無効です (変更なし)。"
                    : "ASP.NET の ISAPI フィルターは既に有効です (変更なし)。");
                return 0;
            }

            if (snapshot.IsSharedConfiguration)
            {
                Report.Warn("この IIS は「共有構成」を使っています。変更は、構成を共有するすべてのサーバーに同時に効きます。");
            }
            if (!IisWriter.IsAvailable)
            {
                Report.Error(IisWriter.UnavailableMessage);
                Report.Detail("IIS マネージャーの「ISAPI フィルター」、または applicationHost.config の <isapiFilters> で、");
                Report.Detail("aspnet_filter.dll の行に enabled=\"false\" を付けて (元に戻すときは外して) ください。");
                return 1;
            }

            BackupApplicationHostConfig(snapshot);
            List<string> changed = new List<string>();
            int found = IisWriter.SetAspNetFilterEnabled(!disable, changed);
            if (found == 0)
            {
                Report.Ok("ASP.NET の ISAPI フィルターは登録されていません (変更なし)。");
                return 0;
            }
            if (changed.Count == 0)
            {
                Report.Ok(disable ? "ASP.NET の ISAPI フィルターは既に無効です (変更なし)。"
                    : "ASP.NET の ISAPI フィルターは既に有効です (変更なし)。");
                return 0;
            }
            for (int i = 0; i < changed.Count; i++)
            {
                Report.Ok((disable ? "無効にしました: " : "有効に戻しました: ") + changed[i]);
            }
            Report.Info("反映には iisreset を実行してください。");
            if (disable)
            {
                Report.Info("URL にセッション ID などを埋め込む方式 (cookieless) を使うアプリケーションは動かなくなる可能性があります。");
                Report.Info("問題が出た場合は cookieless-filter-restore で元に戻せます。");
            }
            return 0;
        }
    }
}
