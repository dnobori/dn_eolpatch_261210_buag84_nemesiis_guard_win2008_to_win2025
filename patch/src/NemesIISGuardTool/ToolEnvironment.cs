// ============================================================================
//  NemesIIS Guard 管理ツール - ToolEnvironment.cs
//  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
//
//  管理ツールの各コマンドが共通で使う補助:
//    - 画面への表示 (結果の種類を [OK] [WARN] [ERROR] などの目印で示す)
//    - Windows / .NET Framework / IIS の各種フォルダーやファイルの場所
//    - 管理者権限の確認
//    - 設定ファイルのバックアップ
//
//  構文は C# 2.0 の範囲のみ (.NET Framework 2.0 付属の csc.exe でコンパイル可能)。
// ============================================================================
using System;
using System.Globalization;
using System.IO;
using System.Security.Principal;

namespace NemesIISGuard
{
    /// <summary>
    /// 画面への表示をまとめたクラス。
    /// 行頭の目印 ([OK] など) は英字にしてあり、日本語を表示できないコンソールでも
    /// 成否だけは読み取れるようにしている。
    /// </summary>
    internal static class Report
    {
        /// <summary>成功した処理を表示する。</summary>
        /// <param name="message">表示する文。</param>
        public static void Ok(string message) { Console.WriteLine("[OK]    " + message); }

        /// <summary>注意が必要な事柄を表示する (処理は続く)。</summary>
        /// <param name="message">表示する文。</param>
        public static void Warn(string message) { Console.WriteLine("[WARN]  " + message); }

        /// <summary>失敗を表示する。</summary>
        /// <param name="message">表示する文。</param>
        public static void Error(string message) { Console.WriteLine("[ERROR] " + message); }

        /// <summary>参考情報を表示する。</summary>
        /// <param name="message">表示する文。</param>
        public static void Info(string message) { Console.WriteLine("[INFO]  " + message); }

        /// <summary>対象が無いため何もしなかったことを表示する。</summary>
        /// <param name="message">表示する文。</param>
        public static void Skip(string message) { Console.WriteLine("[SKIP]  " + message); }

        /// <summary>目印なしで、字下げした補足行を表示する。</summary>
        /// <param name="message">表示する文。</param>
        public static void Detail(string message) { Console.WriteLine("        " + message); }

        /// <summary>見出しを表示する。</summary>
        /// <param name="title">見出しの文。</param>
        public static void Section(string title)
        {
            Console.WriteLine();
            Console.WriteLine("== " + title + " ==");
        }
    }

    /// <summary>
    /// ルート web.config (マシン全体の ASP.NET 設定ファイル) 1 つ分の情報。
    /// データ構造: ファイルのパス、CLR 4 用かどうか、64 ビット用かどうか、表示用の名前。
    /// </summary>
    internal sealed class RootConfigLocation
    {
        /// <summary>ファイルのフル パス。</summary>
        public string Path;
        /// <summary>CLR 4 (.NET Framework 4.x) 用なら true、CLR 2.0 用なら false。</summary>
        public bool IsClr4;
        /// <summary>64 ビットのワーカー プロセス用なら true、32 ビット用なら false。</summary>
        public bool Is64Bit;
        /// <summary>表示用の名前 (例 "CLR 4 / 64 ビット")。</summary>
        public string Label;
    }

    /// <summary>フォルダーやファイルの場所、権限の確認、バックアップなどの補助。</summary>
    internal static class ToolEnvironment
    {
        /// <summary>CLR 4 の .NET Framework フォルダー名。</summary>
        public const string Clr4FolderName = "v4.0.30319";
        /// <summary>CLR 2.0 の .NET Framework フォルダー名。</summary>
        public const string Clr2FolderName = "v2.0.50727";

        /// <summary>Windows フォルダー (例 C:\Windows) を返す。</summary>
        /// <returns>Windows フォルダーのパス。</returns>
        public static string WindowsDirectory()
        {
            string directory = Environment.GetEnvironmentVariable("windir");
            if (String.IsNullOrEmpty(directory)) { directory = Environment.GetEnvironmentVariable("SystemRoot"); }
            if (String.IsNullOrEmpty(directory)) { directory = "C:\\Windows"; }
            return directory;
        }

        /// <summary>複数のパス要素を連結する (.NET Framework 2.0 の Path.Combine は 2 引数のみのため)。</summary>
        /// <param name="parts">連結する要素 (1 つ以上)。</param>
        /// <returns>連結したパス。</returns>
        public static string Combine(params string[] parts)
        {
            string result = parts[0];
            for (int i = 1; i < parts.Length; i++) { result = Path.Combine(result, parts[i]); }
            return result;
        }

        /// <summary>IIS の applicationHost.config のパスを返す。</summary>
        /// <returns>パス (存在するとは限らない)。</returns>
        public static string ApplicationHostConfigPath()
        {
            return Combine(WindowsDirectory(), "System32", "inetsrv", "config", "applicationHost.config");
        }

        /// <summary>
        /// .NET Framework のフォルダーを返す。
        /// </summary>
        /// <param name="is64Bit">64 ビット用 (Framework64) なら true、32 ビット用 (Framework) なら false。</param>
        /// <param name="isClr4">CLR 4 用なら true、CLR 2.0 用なら false。</param>
        /// <returns>例 C:\Windows\Microsoft.NET\Framework64\v4.0.30319</returns>
        public static string FrameworkDirectory(bool is64Bit, bool isClr4)
        {
            return Combine(WindowsDirectory(), "Microsoft.NET", is64Bit ? "Framework64" : "Framework",
                isClr4 ? Clr4FolderName : Clr2FolderName);
        }

        /// <summary>
        /// ルート web.config の一覧 (CLR 4 / CLR 2.0 × 64 ビット / 32 ビット の 4 つ) を返す。
        /// 並び順は固定: [0] CLR 4・64 ビット、[1] CLR 4・32 ビット、[2] CLR 2.0・64 ビット、[3] CLR 2.0・32 ビット。
        /// </summary>
        /// <returns>4 つの情報 (ファイルが存在しないものも含む)。</returns>
        public static RootConfigLocation[] RootWebConfigs()
        {
            RootConfigLocation[] result = new RootConfigLocation[4];
            result[0] = CreateRootConfig(true, true);
            result[1] = CreateRootConfig(true, false);
            result[2] = CreateRootConfig(false, true);
            result[3] = CreateRootConfig(false, false);
            return result;
        }

        private static RootConfigLocation CreateRootConfig(bool isClr4, bool is64Bit)
        {
            RootConfigLocation location = new RootConfigLocation();
            location.IsClr4 = isClr4;
            location.Is64Bit = is64Bit;
            // フォルダー名は CLR 4 が "Config"、CLR 2.0 が "CONFIG" (Windows は大文字小文字を区別しない)。
            location.Path = Combine(FrameworkDirectory(is64Bit, isClr4), isClr4 ? "Config" : "CONFIG", "web.config");
            location.Label = (isClr4 ? "CLR 4" : "CLR 2.0") + " / " + (is64Bit ? "64 ビット" : "32 ビット");
            return location;
        }

        /// <summary>
        /// ASP.NET がコンパイル結果を置く既定のフォルダー (Temporary ASP.NET Files) の一覧を返す。
        /// </summary>
        /// <returns>4 つのパス (存在しないものも含む)。</returns>
        public static string[] TemporaryAspNetDirectories()
        {
            return new string[] {
                Path.Combine(FrameworkDirectory(true, true), "Temporary ASP.NET Files"),
                Path.Combine(FrameworkDirectory(false, true), "Temporary ASP.NET Files"),
                Path.Combine(FrameworkDirectory(true, false), "Temporary ASP.NET Files"),
                Path.Combine(FrameworkDirectory(false, false), "Temporary ASP.NET Files")
            };
        }

        /// <summary>環境変数 (%SystemDrive% など) を展開する。</summary>
        /// <param name="value">展開前の文字列 (null 可)。</param>
        /// <returns>展開後の文字列 (null 入力なら空文字列)。</returns>
        public static string ExpandPath(string value)
        {
            if (String.IsNullOrEmpty(value)) { return ""; }
            try
            {
                return Environment.ExpandEnvironmentVariables(value);
            }
            catch (Exception)
            {
                return value;
            }
        }

        /// <summary>管理者として実行されているかを調べる。</summary>
        /// <returns>管理者なら true。判定できない環境では true (警告を出さない)。</returns>
        public static bool IsAdministrator()
        {
            try
            {
                WindowsPrincipal principal = new WindowsPrincipal(WindowsIdentity.GetCurrent());
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch (Exception)
            {
                return true;
            }
        }

        /// <summary>管理者として実行されていなければ警告を表示する (処理は続ける)。</summary>
        public static void WarnIfNotAdministrator()
        {
            if (!IsAdministrator())
            {
                Report.Warn("管理者として実行されていません。「管理者として実行」したコマンド プロンプトから実行してください。");
            }
        }

        /// <summary>現在日時を yyyyMMdd-HHmmss 形式で返す (バックアップ名などに使う)。</summary>
        /// <returns>例 20261210-093000</returns>
        public static string Timestamp()
        {
            return DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        }

        /// <summary>
        /// 設定ファイルのバックアップを同じフォルダーに作る。
        /// 名前は「元のファイル名 + .NemesIISGuard-backup-日時」。既にあれば連番を付ける。
        /// </summary>
        /// <param name="path">元のファイル。</param>
        /// <returns>バックアップ ファイルのパス。</returns>
        public static string BackupFile(string path)
        {
            string stamp = Timestamp();
            string backup = path + ProductInfo.BackupSuffix + stamp;
            int suffix = 1;
            while (File.Exists(backup))
            {
                backup = path + ProductInfo.BackupSuffix + stamp + "-" + suffix.ToString(CultureInfo.InvariantCulture);
                suffix++;
            }
            File.Copy(path, backup, false);
            Report.Info("バックアップを作成しました: " + backup);
            return backup;
        }

        /// <summary>引数の並びに、指定したオプション (例 "--dry-run") があるかを調べる。</summary>
        /// <param name="args">コマンド ライン引数。</param>
        /// <param name="startIndex">調べ始める位置。</param>
        /// <param name="flag">オプション名 (大文字小文字は区別しない)。</param>
        /// <returns>あれば true。</returns>
        public static bool HasFlag(string[] args, int startIndex, string flag)
        {
            for (int i = startIndex; i < args.Length; i++)
            {
                if (String.Compare(args[i], flag, StringComparison.OrdinalIgnoreCase) == 0) { return true; }
            }
            return false;
        }

        /// <summary>引数の並びから、「オプション名 値」の形で指定された値を取り出す。</summary>
        /// <param name="args">コマンド ライン引数。</param>
        /// <param name="startIndex">調べ始める位置。</param>
        /// <param name="name">オプション名 (例 "--since")。</param>
        /// <returns>値。指定が無ければ null。</returns>
        public static string OptionValue(string[] args, int startIndex, string name)
        {
            for (int i = startIndex; i + 1 < args.Length; i++)
            {
                if (String.Compare(args[i], name, StringComparison.OrdinalIgnoreCase) == 0) { return args[i + 1]; }
            }
            return null;
        }
    }
}
