// ============================================================================
//  NemesIIS Guard 管理ツール - AssemblyStore.cs
//  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
//
//  アセンブリ (DLL) の厳密名と、グローバル アセンブリ キャッシュ (GAC) を扱う部分。
//    - keygen      : 厳密名の鍵ファイル (.snk) の生成 (sn.exe が無いサーバーのため)
//    - fullname    : アセンブリの完全名の表示
//    - gac-install : GAC への登録 (gacutil.exe が無いサーバーのため)
//    - gac-remove  : GAC からの削除
//
//  GAC について:
//    CLR 2.0 用の GAC は %windir%\assembly、CLR 4 用の GAC は %windir%\Microsoft.NET\assembly
//    と場所が分かれている。本パッチのモジュールは「AnyCPU (MSIL)」の DLL なので、
//    どちらの GAC でも GAC_MSIL という 1 か所に入り、32 ビット / 64 ビットの両方の
//    ワーカー プロセス (w3wp.exe) から同じファイルが読み込まれる。
//
//  構文は C# 2.0 の範囲のみ。
// ============================================================================
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

namespace NemesIISGuard
{
    /// <summary>
    /// GAC の中で見つかった、本パッチのアセンブリ 1 つ分の情報 (状態表示用)。
    /// データ構造: アセンブリ名、版、公開キー トークン、ファイルのパス、CLR 4 用の GAC かどうか。
    /// </summary>
    internal sealed class GacEntry
    {
        /// <summary>アセンブリ名 (例 NemesIISGuardClr4)。</summary>
        public string Name;
        /// <summary>版 (例 1.0.0.0)。</summary>
        public string Version;
        /// <summary>公開キー トークン (16 進 16 桁)。</summary>
        public string PublicKeyToken;
        /// <summary>DLL ファイルのフル パス。</summary>
        public string FilePath;
        /// <summary>CLR 4 用の GAC (%windir%\Microsoft.NET\assembly) にあるなら true。</summary>
        public bool IsClr4Gac;

        /// <summary>アセンブリの完全名を組み立てる (web.config などに書く形)。</summary>
        /// <returns>例 "NemesIISGuardClr4, Version=1.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef"</returns>
        public string FullName()
        {
            return this.Name + ", Version=" + this.Version + ", Culture=neutral, PublicKeyToken=" + this.PublicKeyToken;
        }
    }

    /// <summary>厳密名と GAC を扱うコマンド群。</summary>
    internal static class AssemblyStore
    {
        /// <summary>
        /// 厳密名用の RSA 鍵ペアを生成し、.snk ファイルとして保存する (sn.exe -k と同じ形式)。
        /// 既にファイルがあれば上書きしない (アセンブリの識別名を変えないため)。
        ///
        /// 注意: この鍵は「アセンブリを GAC に入れるための識別用」であり、配布元の証明ではない。
        ///       鍵はサーバーごとに生成されるので、公開キー トークンはサーバーごとに異なる。
        /// </summary>
        /// <param name="path">出力先 (.snk)。</param>
        /// <returns>終了コード。</returns>
        public static int GenerateKeyFile(string path)
        {
            string fullPath = Path.GetFullPath(path);
            if (File.Exists(fullPath))
            {
                Report.Ok("鍵ファイルは既にあります (そのまま使います): " + fullPath);
                return 0;
            }
            string directory = Path.GetDirectoryName(fullPath);
            if (!String.IsNullOrEmpty(directory) && !Directory.Exists(directory))
            {
                Directory.CreateDirectory(directory);
            }
            CspParameters parameters = new CspParameters();
            parameters.KeyNumber = 2;   // AT_SIGNATURE (署名用の鍵。sn.exe が作る鍵と同じ種類)
            RSACryptoServiceProvider provider = new RSACryptoServiceProvider(1024, parameters);
            try
            {
                provider.PersistKeyInCsp = false;   // 鍵コンテナーをマシンに残さない
                byte[] blob = provider.ExportCspBlob(true);
                File.WriteAllBytes(fullPath, blob);
            }
            finally
            {
                provider.Clear();
            }
            Report.Ok("鍵ファイルを作成しました: " + fullPath);
            return 0;
        }

        /// <summary>アセンブリの完全名を 1 行で表示する。</summary>
        /// <param name="path">DLL のパス。</param>
        /// <returns>終了コード。</returns>
        public static int PrintFullName(string path)
        {
            string fullPath = Path.GetFullPath(path);
            if (!File.Exists(fullPath))
            {
                Report.Error("ファイルが見つかりません: " + fullPath);
                return 1;
            }
            AssemblyName name = AssemblyName.GetAssemblyName(fullPath);
            Console.WriteLine(name.FullName);
            return 0;
        }

        /// <summary>
        /// アセンブリを GAC へ登録し、登録できたことをファイルの存在で確認する。
        /// </summary>
        /// <param name="path">登録する DLL。</param>
        /// <returns>終了コード。</returns>
        public static int Install(string path)
        {
            ToolEnvironment.WarnIfNotAdministrator();
            string fullPath = Path.GetFullPath(path);
            if (!File.Exists(fullPath))
            {
                Report.Error("ファイルが見つかりません: " + fullPath);
                return 1;
            }
            AssemblyName name = AssemblyName.GetAssemblyName(fullPath);
            if (!HasStrongName(name))
            {
                Report.Error("アセンブリに厳密名がありません (/keyfile を付けてコンパイルしてください)。");
                return 1;
            }
            if (IsClr4Image(fullPath) && Environment.Version.Major < 4)
            {
                Report.Error("CLR 4 用のアセンブリは、CLR 4 用のツール (" + ProductInfo.BaseName + "ToolClr4.exe) で登録してください。");
                return 1;
            }

            InstallCore(fullPath);

            string found = FindInGac(name);
            if (found == null)
            {
                Report.Error("GAC への登録を確認できませんでした。管理者として実行しているか確認してください。");
                Report.Detail("代わりの方法 (SDK がある場合): gacutil.exe /i \"" + fullPath + "\"");
                return 1;
            }
            Report.Ok("GAC へ登録しました: " + found);
            Report.Detail("完全名: " + name.FullName);
            return 0;
        }

        /// <summary>
        /// アセンブリを GAC から削除する。
        /// </summary>
        /// <param name="path">登録時と同じ DLL ファイル (識別名を読み取るために必要)。</param>
        /// <returns>終了コード。</returns>
        public static int Remove(string path)
        {
            ToolEnvironment.WarnIfNotAdministrator();
            string fullPath = Path.GetFullPath(path);
            if (!File.Exists(fullPath))
            {
                Report.Error("ファイルが見つかりません (削除には、登録時と同じ DLL ファイルが必要です): " + fullPath);
                return 1;
            }
            AssemblyName name = AssemblyName.GetAssemblyName(fullPath);
            if (FindInGac(name) == null)
            {
                Report.Ok("GAC には登録されていません (変更なし): " + name.Name);
                return 0;
            }
            RemoveCore(fullPath);
            string found = FindInGac(name);
            if (found != null)
            {
                Report.Warn("まだ GAC に残っています (使用中の可能性があります。iisreset の後で、もう一度実行してください): " + found);
                return 1;
            }
            Report.Ok("GAC から削除しました: " + name.Name);
            return 0;
        }

        // System.EnterpriseServices を使う処理は別メソッドに分ける
        // (このメソッドが実行されるまで System.EnterpriseServices.dll が読み込まれないようにするため)。

        /// <summary>GAC への登録の実処理 (.NET Framework 標準の Publish クラスを使う)。</summary>
        /// <param name="fullPath">DLL のフル パス。</param>
        [MethodImpl(MethodImplOptions.NoInlining)]
        public static void InstallCore(string fullPath)
        {
            System.EnterpriseServices.Internal.Publish publish = new System.EnterpriseServices.Internal.Publish();
            publish.GacInstall(fullPath);
        }

        /// <summary>GAC からの削除の実処理。</summary>
        /// <param name="fullPath">DLL のフル パス。</param>
        [MethodImpl(MethodImplOptions.NoInlining)]
        public static void RemoveCore(string fullPath)
        {
            System.EnterpriseServices.Internal.Publish publish = new System.EnterpriseServices.Internal.Publish();
            publish.GacRemove(fullPath);
        }

        /// <summary>アセンブリに厳密名 (公開キー トークン) があるか。</summary>
        /// <param name="name">アセンブリの識別名。</param>
        /// <returns>あれば true。</returns>
        public static bool HasStrongName(AssemblyName name)
        {
            byte[] token = name.GetPublicKeyToken();
            return token != null && token.Length > 0;
        }

        /// <summary>
        /// DLL が「CLR 4 用にコンパイルされたもの」かを調べる。
        /// DLL の中に記録されている「対象ランタイムの版」(v4.0.30319 / v2.0.50727) で判定する。
        /// </summary>
        /// <param name="fullPath">DLL のフル パス。</param>
        /// <returns>CLR 4 用なら true。</returns>
        public static bool IsClr4Image(string fullPath)
        {
            return ImageRuntimeVersionOf(fullPath).StartsWith("v4", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>DLL に記録されている「対象ランタイムの版」を返す。</summary>
        /// <param name="fullPath">DLL のフル パス。</param>
        /// <returns>例 "v4.0.30319"。読み取れなければ空文字列。</returns>
        public static string ImageRuntimeVersionOf(string fullPath)
        {
            try
            {
                return Assembly.ReflectionOnlyLoadFrom(fullPath).ImageRuntimeVersion;
            }
            catch (Exception)
            {
                return "";
            }
        }

        /// <summary>
        /// GAC の中から、指定した識別名のアセンブリのファイルを探す。
        /// CLR 2.0 用の GAC (%windir%\assembly) と CLR 4 用の GAC (%windir%\Microsoft.NET\assembly) の両方を見る。
        /// </summary>
        /// <param name="name">アセンブリの識別名。</param>
        /// <returns>見つかったファイルのパス。無ければ null。</returns>
        public static string FindInGac(AssemblyName name)
        {
            string token = TokenToString(name.GetPublicKeyToken());
            string version = name.Version.ToString();
            string fileName = name.Name + ".dll";
            string windows = ToolEnvironment.WindowsDirectory();
            string[] architectures = new string[] { "GAC_MSIL", "GAC_64", "GAC_32" };
            for (int i = 0; i < architectures.Length; i++)
            {
                string modern = ToolEnvironment.Combine(windows, "Microsoft.NET", "assembly", architectures[i], name.Name,
                    "v4.0_" + version + "__" + token, fileName);
                if (File.Exists(modern)) { return modern; }
                string legacy = ToolEnvironment.Combine(windows, "assembly", architectures[i], name.Name,
                    version + "__" + token, fileName);
                if (File.Exists(legacy)) { return legacy; }
            }
            return null;
        }

        /// <summary>
        /// GAC の中にある本パッチのアセンブリ (名前が NemesIISGuard で始まるもの) を列挙する (状態表示用)。
        /// DLL ファイルが手元に無くても、GAC のフォルダー構造から調べられる。
        /// </summary>
        /// <returns>見つかったアセンブリの一覧 (0 件のこともある)。</returns>
        public static List<GacEntry> FindGuardAssemblies()
        {
            List<GacEntry> result = new List<GacEntry>();
            string windows = ToolEnvironment.WindowsDirectory();
            // [GAC のルート, CLR 4 用か] の組。
            string[] roots = new string[] {
                ToolEnvironment.Combine(windows, "Microsoft.NET", "assembly", "GAC_MSIL"),
                ToolEnvironment.Combine(windows, "assembly", "GAC_MSIL")
            };
            for (int i = 0; i < roots.Length; i++)
            {
                bool isClr4Gac = (i == 0);
                try
                {
                    if (!Directory.Exists(roots[i])) { continue; }
                    string[] nameDirectories = Directory.GetDirectories(roots[i], ProductInfo.BaseName + "*");
                    for (int n = 0; n < nameDirectories.Length; n++)
                    {
                        string assemblyName = Path.GetFileName(nameDirectories[n]);
                        string[] versionDirectories = Directory.GetDirectories(nameDirectories[n]);
                        for (int v = 0; v < versionDirectories.Length; v++)
                        {
                            GacEntry entry = ParseGacVersionDirectory(assemblyName, versionDirectories[v], isClr4Gac);
                            if (entry != null) { result.Add(entry); }
                        }
                    }
                }
                catch (Exception)
                {
                    // 読めないフォルダーは無視する (表示用の調査なので、失敗しても処理は続ける)。
                }
            }
            return result;
        }

        /// <summary>
        /// GAC の「版のフォルダー」(例 v4.0_1.0.0.0__0123456789abcdef) を解析する。
        /// </summary>
        /// <param name="assemblyName">アセンブリ名。</param>
        /// <param name="versionDirectory">版のフォルダーのフル パス。</param>
        /// <param name="isClr4Gac">CLR 4 用の GAC なら true。</param>
        /// <returns>解析結果。形式が違う、または DLL が無い場合は null。</returns>
        private static GacEntry ParseGacVersionDirectory(string assemblyName, string versionDirectory, bool isClr4Gac)
        {
            string folder = Path.GetFileName(versionDirectory);
            if (isClr4Gac)
            {
                // CLR 4 用の GAC では、先頭に "v4.0_" が付く。
                int underscore = folder.IndexOf('_');
                if (underscore < 0) { return null; }
                folder = folder.Substring(underscore + 1);
            }
            // 残りは "版_カルチャ_公開キー トークン" (カルチャが無い場合は "版__トークン")。
            string[] parts = folder.Split('_');
            if (parts.Length < 3) { return null; }
            string file = Path.Combine(versionDirectory, assemblyName + ".dll");
            if (!File.Exists(file)) { return null; }

            GacEntry entry = new GacEntry();
            entry.Name = assemblyName;
            entry.Version = parts[0];
            entry.PublicKeyToken = parts[parts.Length - 1];
            entry.FilePath = file;
            entry.IsClr4Gac = isClr4Gac;
            return entry;
        }

        /// <summary>公開キー トークン (バイト列) を 16 進の小文字にする。</summary>
        /// <param name="token">トークン (null 可)。</param>
        /// <returns>例 "0123456789abcdef"。</returns>
        public static string TokenToString(byte[] token)
        {
            if (token == null) { return ""; }
            StringBuilder builder = new StringBuilder(token.Length * 2);
            for (int i = 0; i < token.Length; i++)
            {
                builder.Append(token[i].ToString("x2", CultureInfo.InvariantCulture));
            }
            return builder.ToString();
        }
    }
}
