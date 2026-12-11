// ============================================================================
//  NemesIIS Guard 管理ツール - Program.cs
//  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
//
//  NemesIIS Guard (CVE-2026-142748 "NemesIIS" 用 仮想パッチ) の導入・解除・確認を助ける管理ツール。
//
//  .NET Framework SDK (sn.exe / gacutil.exe) が無いサーバーでも導入できるように、
//  必要な作業をこのツールだけで行えるようにしてある。
//
//    ふだん使うコマンド (付属の .cmd / .ps1 から呼ばれる):
//      install / uninstall      ... 導入 / 解除を 1 コマンドで行う
//      status / coverage        ... 導入状態 / 適用範囲の表示
//      probe                    ... 無害な確認用の要求を送り、遮断を確かめる
//      selftest                 ... 判定ロジックの自己診断
//      scan-logs / scan-compiled ... 既に攻撃を受けていないかの手がかりを探す
//      setting-* / legacypath-* / versionheader-* / cookieless-filter-* ... 設定と追加の緩和策
//
//    1 手順ずつ行うためのコマンド:
//      keygen / fullname / gac-install / gac-remove / iis-add-module / iis-remove-module /
//      rootconfig-add / rootconfig-remove / appsetting-* / httpruntime-* / eventsource-*
//
//  ソース ファイルの構成:
//      Program.cs          ... この入口 (コマンドの振り分け)
//      ToolEnvironment.cs  ... 表示・フォルダーの場所・バックアップなどの共通処理
//      AssemblyStore.cs    ... 厳密名の鍵と GAC
//      RootConfigEditor.cs ... ルート web.config の編集
//      IisConfigReader.cs  ... applicationHost.config の読み取り
//      IisWriter.cs        ... applicationHost.config の書き換え (IIS の管理 API)
//      InstallCommands.cs  ... 導入 / 解除
//      StatusCommands.cs   ... 状態表示 / 適用範囲
//      ProbeCommand.cs     ... 動作確認
//      ScanCommands.cs     ... 痕跡の調査
//      ..\Shared\*.cs, ..\NemesIISGuard\PathInspector.cs ... モジュール本体と共通の判定ロジック
//
//  設定ファイルを書き換える前には、必ず日時付きのバックアップを同じフォルダーに作る。
//  構文は C# 2.0 の範囲のみ (.NET Framework 2.0 付属の csc.exe でコンパイル可能)。
//
//  終了コード: 0 = 成功 / 1 = 失敗 / 2 = 使い方の誤り / 3 = 確認・調査で「要対応」の結果が出た
// ============================================================================
using System;
using System.Globalization;
using System.IO;

namespace NemesIISGuard
{
    /// <summary>管理ツールのエントリ ポイント。</summary>
    public static class Program
    {
        /// <summary>
        /// エントリ ポイント。
        /// </summary>
        /// <param name="args">コマンド名と引数。</param>
        /// <returns>終了コード (0 = 成功 / 1 = 失敗 / 2 = 使い方の誤り / 3 = 要対応の結果)。</returns>
        public static int Main(string[] args)
        {
            if (args == null || args.Length == 0)
            {
                PrintUsage();
                return 2;
            }
            string command = args[0].ToLowerInvariant();
            try
            {
                switch (command)
                {
                    case "help":
                    case "--help":
                    case "-h":
                    case "/?":
                        PrintUsage();
                        return 0;

                    // ---- 確認 ----
                    case "selftest": return CommandSelfTest();
                    case "info": return CommandInfo();
                    case "timestamp":
                        Console.WriteLine(ToolEnvironment.Timestamp());
                        return 0;
                    case "status": return StatusCommands.Status();
                    case "coverage": return StatusCommands.Coverage();
                    case "probe": return Require(args, 2) ? ProbeCommand.Run(args) : 2;
                    case "scan-logs": return ScanCommands.ScanLogs(args);
                    case "scan-compiled": return ScanCommands.ScanCompiled(args);

                    // ---- 導入 / 解除 ----
                    case "install": return Require(args, 2) ? InstallCommands.Install(args) : 2;
                    case "uninstall": return Require(args, 2) ? InstallCommands.Uninstall(args) : 2;

                    // ---- 設定と追加の緩和策 ----
                    case "setting-set": return Require(args, 3) ? RootConfigEditor.SetGuardSettingEverywhere(args[1], args[2]) : 2;
                    case "setting-remove": return Require(args, 2) ? RootConfigEditor.RemoveGuardSettingEverywhere(args[1]) : 2;
                    case "setting-list": return RootConfigEditor.ListGuardSettings();
                    case "legacypath-status": return RootConfigEditor.ShowLegacyPathHandling();
                    case "legacypath-disable": return RootConfigEditor.ChangeLegacyPathHandling(true);
                    case "legacypath-restore": return RootConfigEditor.ChangeLegacyPathHandling(false);
                    case "versionheader-status": return RootConfigEditor.ShowVersionHeader();
                    case "versionheader-disable": return RootConfigEditor.ChangeVersionHeader(true);
                    case "versionheader-restore": return RootConfigEditor.ChangeVersionHeader(false);
                    case "cookieless-filter-status": return InstallCommands.ShowCookielessFilter();
                    case "cookieless-filter-disable":
                        return InstallCommands.ChangeCookielessFilter(true, ToolEnvironment.HasFlag(args, 1, "--force"));
                    case "cookieless-filter-restore":
                        return InstallCommands.ChangeCookielessFilter(false, ToolEnvironment.HasFlag(args, 1, "--force"));

                    // ---- 1 手順ずつ行うためのコマンド ----
                    case "keygen": return Require(args, 2) ? AssemblyStore.GenerateKeyFile(args[1]) : 2;
                    case "fullname": return Require(args, 2) ? AssemblyStore.PrintFullName(args[1]) : 2;
                    case "gac-install": return Require(args, 2) ? AssemblyStore.Install(args[1]) : 2;
                    case "gac-remove": return Require(args, 2) ? AssemblyStore.Remove(args[1]) : 2;
                    case "iis-add-module":
                        return Require(args, 4)
                            ? InstallCommands.IisAddModule(args[1], args[2], args[3], ToolEnvironment.HasFlag(args, 4, "lock")) : 2;
                    case "iis-remove-module": return Require(args, 2) ? InstallCommands.IisRemoveModule(args[1]) : 2;
                    case "rootconfig-add":
                        return Require(args, 4) ? RootConfigCommand(args, true) : 2;
                    case "rootconfig-remove": return Require(args, 3) ? RootConfigCommand(args, false) : 2;
                    case "appsetting-set":
                        if (!Require(args, 4)) { return 2; }
                        ToolEnvironment.WarnIfNotAdministrator();
                        return RootConfigEditor.SetAppSetting(args[1], args[2], args[3]);
                    case "appsetting-remove":
                        if (!Require(args, 3)) { return 2; }
                        ToolEnvironment.WarnIfNotAdministrator();
                        return RootConfigEditor.RemoveAppSetting(args[1], args[2]);
                    case "httpruntime-set":
                        if (!Require(args, 4)) { return 2; }
                        ToolEnvironment.WarnIfNotAdministrator();
                        return RootConfigEditor.SetHttpRuntimeAttribute(args[1], args[2], args[3]);
                    case "httpruntime-remove":
                        if (!Require(args, 3)) { return 2; }
                        ToolEnvironment.WarnIfNotAdministrator();
                        return RootConfigEditor.RemoveHttpRuntimeAttribute(args[1], args[2]);
                    case "eventsource-create":
                        ToolEnvironment.WarnIfNotAdministrator();
                        return InstallCommands.EventSource(true);
                    case "eventsource-delete":
                        ToolEnvironment.WarnIfNotAdministrator();
                        return InstallCommands.EventSource(false);

                    default:
                        Report.Error("不明なコマンドです: " + args[0]);
                        PrintUsage();
                        return 2;
                }
            }
            catch (UnauthorizedAccessException error)
            {
                Report.Error("アクセスが拒否されました: " + error.Message);
                Report.Detail("「管理者として実行」したコマンド プロンプトから実行してください。");
                return 1;
            }
            catch (Exception error)
            {
                Report.Error(error.GetType().Name + ": " + error.Message);
                return 1;
            }
        }

        /// <summary>rootconfig-add / rootconfig-remove を実行する。</summary>
        /// <param name="args">コマンド ライン引数。</param>
        /// <param name="add">登録なら true、解除なら false。</param>
        /// <returns>終了コード。</returns>
        private static int RootConfigCommand(string[] args, bool add)
        {
            ToolEnvironment.WarnIfNotAdministrator();
            if (add)
            {
                return RootConfigEditor.AddHttpModule(args[1], args[2], args[3], ToolEnvironment.HasFlag(args, 4, "lock"));
            }
            return RootConfigEditor.RemoveHttpModule(args[1], args[2]);
        }

        /// <summary>引数の数が足りているかを確かめる。足りなければ使い方を表示する。</summary>
        /// <param name="args">コマンド ライン引数。</param>
        /// <param name="count">必要な数 (コマンド名を含む)。</param>
        /// <returns>足りていれば true。</returns>
        private static bool Require(string[] args, int count)
        {
            if (args.Length >= count) { return true; }
            Report.Error("引数が足りません。");
            PrintUsage();
            return false;
        }

        /// <summary>使い方を表示する。</summary>
        private static void PrintUsage()
        {
            string tool = ProductInfo.BaseName + "Tool";
            Console.WriteLine(ProductInfo.DisplayName + " 管理ツール  (" + ProductInfo.CveId + " 用 仮想パッチ)");
            Console.WriteLine("パッチ ID: " + ProductInfo.PatchId);
            Console.WriteLine();
            Console.WriteLine("使い方: " + tool + "Clr4.exe <コマンド> [引数]     (CLR 2.0 のみの環境では " + tool + "Clr2.exe)");
            Console.WriteLine();
            Console.WriteLine("[導入 / 解除]");
            Console.WriteLine("  install <module.dll> [オプション]     導入 (GAC 登録 + IIS 登録 + ルート web.config 登録)");
            Console.WriteLine("      --dry-run             変更せず、行う内容だけを表示");
            Console.WriteLine("      --handler-only        ASP.NET が処理する要求だけを検査 (既定)");
            Console.WriteLine("      --all-requests        統合パイプラインで、静的ファイルなども含むすべての要求を検査");
            Console.WriteLine("      --no-lock             applicationHost.config の登録をロックしない");
            Console.WriteLine("      --lock-classic        ルート web.config の登録もロックする");
            Console.WriteLine("      --no-integrated       applicationHost.config へ登録しない");
            Console.WriteLine("      --no-classic          ルート web.config へ登録しない");
            Console.WriteLine("      --no-gac              GAC への登録を行わない (登録済みの場合)");
            Console.WriteLine("      --allow-shared-config 共有構成の IIS でも applicationHost.config を変更する");
            Console.WriteLine("      --force               事前確認で問題が見つかっても続行する");
            Console.WriteLine("  uninstall <モジュール名 または module.dll> [--keep-gac] [--no-integrated] [--allow-shared-config]");
            Console.WriteLine("                                        解除 (例: uninstall " + ProductInfo.ModuleNameClr4 + ")");
            Console.WriteLine();
            Console.WriteLine("[確認]");
            Console.WriteLine("  status                                導入状態の表示");
            Console.WriteLine("  coverage                              アプリケーション プールごとの適用状況の確認");
            Console.WriteLine("  probe <ホスト> [ポート] [--ssl] [--host-header <名前>]");
            Console.WriteLine("                                        無害な確認用の要求を送り、遮断を確かめる");
            Console.WriteLine("  selftest                              判定ロジックの自己診断");
            Console.WriteLine("  info                                  実行環境の表示");
            Console.WriteLine();
            Console.WriteLine("[痕跡の調査]");
            Console.WriteLine("  scan-logs [ログの場所...] [--since yyyy-MM-dd | --all] [--max-report 件数]");
            Console.WriteLine("                                        IIS ログから攻撃の形の要求を探す (既定: " + ScanCommands.DefaultSince + " 以降)");
            Console.WriteLine("  scan-compiled [フォルダー...] [--max-report 件数]");
            Console.WriteLine("                                        ASP.NET のコンパイル記録から不自然なパスを探す");
            Console.WriteLine();
            Console.WriteLine("[設定と追加の緩和策]");
            Console.WriteLine("  setting-list                          動作設定 (" + ProductInfo.SettingsPrefix + "*) の表示");
            Console.WriteLine("  setting-set <キー> <値>               動作設定を、すべてのルート web.config へ設定");
            Console.WriteLine("  setting-remove <キー>                 動作設定を取り除く (既定値に戻す)");
            Console.WriteLine("  legacypath-status / legacypath-disable / legacypath-restore");
            Console.WriteLine("                                        .NET Framework 4.6.2 以降のレガシー パス処理の無効化");
            Console.WriteLine("  versionheader-status / versionheader-disable / versionheader-restore");
            Console.WriteLine("                                        X-AspNet-Version ヘッダーを出さない / 元に戻す");
            Console.WriteLine("  cookieless-filter-status / cookieless-filter-disable / cookieless-filter-restore");
            Console.WriteLine("                                        ASP.NET の ISAPI フィルター (cookieless 書き換え) の無効化");
            Console.WriteLine();
            Console.WriteLine("[1 手順ずつ行うためのコマンド]");
            Console.WriteLine("  keygen <key.snk>                      厳密名の鍵ファイルを生成 (既にあれば何もしない)");
            Console.WriteLine("  fullname <assembly.dll>               アセンブリの完全名を表示");
            Console.WriteLine("  gac-install <assembly.dll>            GAC へ登録");
            Console.WriteLine("  gac-remove <assembly.dll>             GAC から削除");
            Console.WriteLine("  iis-add-module <名前> <型> <preCondition> [lock]");
            Console.WriteLine("                                        applicationHost.config の <modules> へ登録");
            Console.WriteLine("  iis-remove-module <名前>              applicationHost.config の <modules> から削除");
            Console.WriteLine("  rootconfig-add <web.config> <名前> <型> [lock]");
            Console.WriteLine("                                        ルート web.config の <httpModules> へ登録");
            Console.WriteLine("  rootconfig-remove <web.config> <名前> ルート web.config の <httpModules> から削除");
            Console.WriteLine("  appsetting-set <web.config> <キー> <値> / appsetting-remove <web.config> <キー>");
            Console.WriteLine("  httpruntime-set <web.config> <属性> <値> / httpruntime-remove <web.config> <属性>");
            Console.WriteLine("  eventsource-create / eventsource-delete   イベント ログのソースの登録 / 削除");
            Console.WriteLine("  timestamp                             現在日時 (yyyyMMdd-HHmmss) を表示");
            Console.WriteLine();
            Console.WriteLine("終了コード: 0 = 成功 / 1 = 失敗 / 2 = 使い方の誤り / 3 = 確認・調査で要対応の結果");
        }

        /// <summary>
        /// 判定ロジックの自己診断を行う (モジュール本体と同じ判定ロジックを、このツールの中で実行する)。
        /// </summary>
        /// <returns>終了コード (0 = 全件合格 / 1 = 不合格あり)。</returns>
        private static int CommandSelfTest()
        {
            Report.Section("自己診断 (判定ロジック " + PathInspector.LogicVersion + ")");
            int failures = SelfTest.Run(Console.Out);
            failures += LogLineAnalyzer.SelfTest(Console.Out);
            if (failures == 0)
            {
                Report.Ok("自己診断に合格しました (判定ロジック: " + SelfTest.PassedCount + " 項目、ログ解析を含むすべての検査に合格)。");
                return 0;
            }
            Report.Error("自己診断に失敗しました (不合格 " + failures + " 項目)。このまま導入しないでください。");
            return 1;
        }

        /// <summary>実行環境を表示する。</summary>
        /// <returns>終了コード (表示のみなので 0)。</returns>
        private static int CommandInfo()
        {
            Report.Section("実行環境");
            Console.WriteLine("  ツールの CLR         : " + Environment.Version);
            Console.WriteLine("  ツールのビット数     : " + (IntPtr.Size * 8).ToString(CultureInfo.InvariantCulture) + " ビット");
            Console.WriteLine("  OS                   : " + Environment.OSVersion);
            Console.WriteLine("  管理者として実行     : " + (ToolEnvironment.IsAdministrator() ? "はい" : "いいえ"));
            Console.WriteLine("  IIS の管理 API       : " + (IisWriter.IsAvailable ? "利用する (Microsoft.Web.Administration)" : "利用しない (NO_IIS でコンパイル)"));
            Console.WriteLine("  Windows フォルダー   : " + ToolEnvironment.WindowsDirectory());
            string applicationHost = ToolEnvironment.ApplicationHostConfigPath();
            Console.WriteLine("  applicationHost.config: " + applicationHost + (File.Exists(applicationHost) ? "  [あり]" : "  [なし]"));
            string shared = IisConfigReader.ReadSharedConfigurationPath();
            if (shared != null) { Console.WriteLine("  共有構成             : 有効 (" + shared + ")"); }
            RootConfigLocation[] rootConfigs = ToolEnvironment.RootWebConfigs();
            for (int i = 0; i < rootConfigs.Length; i++)
            {
                Console.WriteLine("  ルート web.config    : " + ProbeCommand.PadDisplay(rootConfigs[i].Label, 20) + " "
                    + rootConfigs[i].Path + (File.Exists(rootConfigs[i].Path) ? "  [あり]" : "  [なし]"));
            }
            return 0;
        }
    }
}
