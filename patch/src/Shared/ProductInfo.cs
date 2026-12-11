// ============================================================================
//  NemesIIS Guard - ProductInfo.cs
//  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
//
//  このパッチの名称・版・識別子などの「共通の定数」をまとめたファイル。
//  HttpModule 本体 (NemesIISGuardClr4.dll / NemesIISGuardClr2.dll) と
//  管理ツール (NemesIISGuardToolClr4.exe / NemesIISGuardToolClr2.exe) の両方に
//  同じファイルをコンパイルして組み込む。
//
//  重要: C# 2.0 の構文だけで書いてある (.NET Framework 2.0 付属の csc.exe で
//        コンパイルできるようにするため)。
// ============================================================================
using System;

namespace NemesIISGuard
{
    /// <summary>
    /// 製品 (パッチ) の識別情報。すべて定数。
    /// データ構造: 表示名、パッチ ID、版、リリース日、作者、対象 CVE、
    ///             および IIS / イベント ログ / 設定キーで使う名前の接頭辞。
    /// </summary>
    internal static class ProductInfo
    {
        /// <summary>パッチの表記名 (人が読む名前)。</summary>
        public const string DisplayName = "NemesIIS Guard";

        /// <summary>パッチの正式名 (パッチ ID)。</summary>
        public const string PatchId = "dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025";

        /// <summary>パッチのタグ (短い識別子)。</summary>
        public const string PatchTag = "dn_eolpatch_20261210_buag84";

        /// <summary>版 (アセンブリ バージョンと同じ)。</summary>
        public const string Version = "1.0.0.0";

        /// <summary>リリース日 (西暦年-月-日)。</summary>
        public const string ReleaseDate = "2026-12-10";

        /// <summary>作者。</summary>
        public const string Author = "Daiyuu Nobori";

        /// <summary>対象の脆弱性番号。</summary>
        public const string CveId = "CVE-2026-142748";

        /// <summary>
        /// 各種の名前の基になる文字列。
        /// アセンブリ名 (NemesIISGuardClr4 など)、IIS のモジュール名、イベント ログのソース名、
        /// appSettings のキーの接頭辞 ("NemesIISGuard.")、IIS ログの目印 ("NemesIISGuard=") に使う。
        /// </summary>
        public const string BaseName = "NemesIISGuard";

        /// <summary>HttpModule の型名 (名前空間付き)。IIS / web.config への登録に使う。</summary>
        public const string ModuleTypeName = "NemesIISGuard.GuardModule";

        /// <summary>CLR 4 (.NET Framework 4.x) 用モジュールのアセンブリ名 = IIS のモジュール名。</summary>
        public const string ModuleNameClr4 = "NemesIISGuardClr4";

        /// <summary>CLR 2.0 (.NET Framework 2.0 / 3.0 / 3.5) 用モジュールのアセンブリ名 = IIS のモジュール名。</summary>
        public const string ModuleNameClr2 = "NemesIISGuardClr2";

        /// <summary>イベント ログ (アプリケーション ログ) のソース名。</summary>
        public const string EventSourceName = "NemesIISGuard";

        /// <summary>appSettings のキーの接頭辞。</summary>
        public const string SettingsPrefix = "NemesIISGuard.";

        /// <summary>IIS ログ (cs-uri-query 欄) の末尾に付ける目印。この後ろに規則番号が続く。</summary>
        public const string IisLogMarker = "NemesIISGuard=";

        /// <summary>設定ファイルのバックアップに付ける名前の一部。</summary>
        public const string BackupSuffix = ".NemesIISGuard-backup-";
    }
}
