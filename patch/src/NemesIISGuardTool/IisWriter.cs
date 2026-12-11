// ============================================================================
//  NemesIIS Guard 管理ツール - IisWriter.cs
//  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
//
//  IIS の構成 (applicationHost.config) を「書き換える」部分。
//  書き換えは、IIS 付属の管理 API (Microsoft.Web.Administration.dll。IIS 7.0 以降に付属) を使う。
//  この API は、共有構成・構成の暗号化・ファイルの排他制御などを IIS 自身の流儀で処理してくれるため、
//  XML を直接書き換えるより安全である。
//
//  Microsoft.Web.Administration.dll が無い環境でもコンパイルできるように、
//  コンパイル時に NO_IIS を定義すると、この API を使う部分を取り除ける
//  (Build.cmd が DLL の有無を調べて自動で切り替える)。
//  その場合、IIS への登録は appcmd.exe か IIS マネージャーで行う (README 参照)。
//
//  Microsoft.Web.Administration を使う処理は、必ず独立したメソッドに分けてある。
//  (そのメソッドが実際に呼ばれるまで DLL が読み込まれないので、selftest など
//   IIS に関係しないコマンドは IIS が無い環境でも動く。)
//
//  構文は C# 2.0 の範囲のみ。
// ============================================================================
using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;

namespace NemesIISGuard
{
    /// <summary>IIS の構成を書き換える処理。</summary>
    internal static class IisWriter
    {
        /// <summary>統合パイプライン用のモジュール一覧の構成セクション。</summary>
        public const string ModuleSectionPath = "system.webServer/modules";

        /// <summary>ISAPI フィルターの構成セクション。</summary>
        public const string IsapiFilterSectionPath = "system.webServer/isapiFilters";

        /// <summary>ASP.NET の ISAPI フィルターの DLL 名 (cookieless トークンの書き換えを行う)。</summary>
        public const string AspNetFilterFileName = "aspnet_filter.dll";

        /// <summary>IIS の管理 API を使えない (NO_IIS でコンパイルした) 場合に表示する説明。</summary>
        public const string UnavailableMessage =
            "この実行ファイルは IIS の管理 API (Microsoft.Web.Administration.dll) なしでコンパイルされています。"
            + "IIS への登録・解除は、appcmd.exe または IIS マネージャーで行ってください (README の「1 手順ずつ手作業で導入する」と「手作業で解除する」を参照)。";

        /// <summary>フィルターの DLL のパスが aspnet_filter.dll を指しているか。</summary>
        /// <param name="filterPath">フィルターの DLL のパス (null 可)。</param>
        /// <returns>aspnet_filter.dll なら true。</returns>
        public static bool IsAspNetFilterPath(string filterPath)
        {
            if (String.IsNullOrEmpty(filterPath)) { return false; }
            string trimmed = filterPath.Trim().Trim('"');
            return trimmed.EndsWith("\\" + AspNetFilterFileName, StringComparison.OrdinalIgnoreCase)
                || trimmed.EndsWith("/" + AspNetFilterFileName, StringComparison.OrdinalIgnoreCase)
                || String.Compare(trimmed, AspNetFilterFileName, StringComparison.OrdinalIgnoreCase) == 0;
        }

#if !NO_IIS
        /// <summary>IIS の管理 API を使えるようにコンパイルされているか。</summary>
        public static bool IsAvailable { get { return true; } }

        /// <summary>
        /// サーバー全体 (applicationHost.config) の管理モジュール一覧へ、モジュールを登録する。
        /// 同名の登録が既にあれば置き換える。
        /// </summary>
        /// <param name="name">モジュール名。</param>
        /// <param name="type">型の完全名 ("名前空間.クラス, アセンブリ完全名")。</param>
        /// <param name="preCondition">前提条件 (例 "runtimeVersionv4.0")。空または "-" なら付けない。</param>
        /// <param name="lockItem">下位の web.config から削除できないようにするなら true。</param>
        [MethodImpl(MethodImplOptions.NoInlining)]
        public static void AddModule(string name, string type, string preCondition, bool lockItem)
        {
            Microsoft.Web.Administration.ServerManager manager = new Microsoft.Web.Administration.ServerManager();
            try
            {
                Microsoft.Web.Administration.Configuration configuration = manager.GetApplicationHostConfiguration();
                Microsoft.Web.Administration.ConfigurationSection section = configuration.GetSection(ModuleSectionPath);
                Microsoft.Web.Administration.ConfigurationElementCollection collection = section.GetCollection();

                Microsoft.Web.Administration.ConfigurationElement existing = FindElement(collection, "name", name);
                if (existing != null) { collection.Remove(existing); }

                Microsoft.Web.Administration.ConfigurationElement element = collection.CreateElement("add");
                element["name"] = name;
                element["type"] = type;
                if (!String.IsNullOrEmpty(preCondition) && preCondition != "-")
                {
                    element["preCondition"] = preCondition;
                }
                if (lockItem)
                {
                    element.SetMetadata("lockItem", true);
                }
                // 一覧の末尾に追加する (他のモジュールが URL を書き換えた後の値も検査できる位置)。
                collection.Add(element);
                manager.CommitChanges();
            }
            finally
            {
                manager.Dispose();
            }
        }

        /// <summary>
        /// サーバー全体 (applicationHost.config) の管理モジュール一覧から、モジュールの登録を取り除く。
        /// </summary>
        /// <param name="name">モジュール名。</param>
        /// <returns>取り除いたら true。登録が無かったら false。</returns>
        [MethodImpl(MethodImplOptions.NoInlining)]
        public static bool RemoveModule(string name)
        {
            Microsoft.Web.Administration.ServerManager manager = new Microsoft.Web.Administration.ServerManager();
            try
            {
                Microsoft.Web.Administration.Configuration configuration = manager.GetApplicationHostConfiguration();
                Microsoft.Web.Administration.ConfigurationSection section = configuration.GetSection(ModuleSectionPath);
                Microsoft.Web.Administration.ConfigurationElementCollection collection = section.GetCollection();
                Microsoft.Web.Administration.ConfigurationElement existing = FindElement(collection, "name", name);
                if (existing == null) { return false; }
                collection.Remove(existing);
                manager.CommitChanges();
                return true;
            }
            finally
            {
                manager.Dispose();
            }
        }

        /// <summary>
        /// サーバー全体の ISAPI フィルターのうち、ASP.NET のフィルター (aspnet_filter.dll) を
        /// 無効にする、または元 (有効) に戻す。
        /// </summary>
        /// <param name="enable">true = 元に戻す (enabled 属性を既定値へ戻す) / false = 無効にする (enabled="false")。</param>
        /// <param name="changedNames">出力: 変更したフィルターの名前が追加される。</param>
        /// <returns>見つかった ASP.NET のフィルターの数 (変更の有無にかかわらず)。</returns>
        [MethodImpl(MethodImplOptions.NoInlining)]
        public static int SetAspNetFilterEnabled(bool enable, List<string> changedNames)
        {
            Microsoft.Web.Administration.ServerManager manager = new Microsoft.Web.Administration.ServerManager();
            try
            {
                Microsoft.Web.Administration.Configuration configuration = manager.GetApplicationHostConfiguration();
                Microsoft.Web.Administration.ConfigurationSection section = configuration.GetSection(IsapiFilterSectionPath);
                Microsoft.Web.Administration.ConfigurationElementCollection collection = section.GetCollection();
                int found = 0;
                bool changed = false;
                foreach (Microsoft.Web.Administration.ConfigurationElement element in collection)
                {
                    object pathValue = element["path"];
                    if (pathValue == null || !IsAspNetFilterPath(pathValue.ToString())) { continue; }
                    found++;
                    object enabledValue = element["enabled"];
                    bool currentlyEnabled = !(enabledValue is bool) || (bool)enabledValue;
                    if (currentlyEnabled == enable) { continue; }

                    if (enable)
                    {
                        // 既定値 (有効) へ戻す。属性そのものを消せればそうし、できなければ true を書く。
                        try { ResetAttributeToDefault(element, "enabled"); }
                        catch (Exception) { element["enabled"] = true; }
                    }
                    else
                    {
                        element["enabled"] = false;
                    }
                    changed = true;
                    object nameValue = element["name"];
                    changedNames.Add(nameValue == null ? "(名前なし)" : nameValue.ToString());
                }
                if (changed) { manager.CommitChanges(); }
                return found;
            }
            finally
            {
                manager.Dispose();
            }
        }

        /// <summary>
        /// 属性を既定値へ戻す (設定ファイルから属性の記述を消す)。
        /// 独立したメソッドにしてあるのは、この API を持たない版の管理 API であっても、
        /// 呼び出し側の try / catch で受け止めて別の方法へ切り替えられるようにするため。
        /// </summary>
        /// <param name="element">対象の要素。</param>
        /// <param name="attributeName">属性名。</param>
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static void ResetAttributeToDefault(Microsoft.Web.Administration.ConfigurationElement element, string attributeName)
        {
            element.GetAttribute(attributeName).Delete();
        }

        /// <summary>コレクションの中から、指定した属性の値が一致する要素を探す (大文字小文字は区別しない)。</summary>
        /// <param name="collection">探す対象のコレクション。</param>
        /// <param name="attributeName">属性名 (例 "name")。</param>
        /// <param name="attributeValue">属性の値。</param>
        /// <returns>見つかった要素。無ければ null。</returns>
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static Microsoft.Web.Administration.ConfigurationElement FindElement(
            Microsoft.Web.Administration.ConfigurationElementCollection collection, string attributeName, string attributeValue)
        {
            foreach (Microsoft.Web.Administration.ConfigurationElement element in collection)
            {
                object value = element[attributeName];
                if (value != null && String.Compare(value.ToString(), attributeValue, StringComparison.OrdinalIgnoreCase) == 0)
                {
                    return element;
                }
            }
            return null;
        }
#else
        // NO_IIS を定義してコンパイルした場合 (Microsoft.Web.Administration.dll が無い環境):
        // IIS への登録は appcmd.exe か IIS マネージャーで行う (README 参照)。

        /// <summary>IIS の管理 API を使えるようにコンパイルされているか。</summary>
        public static bool IsAvailable { get { return false; } }

        /// <summary>IIS の管理 API なしのため、常に例外を投げる。</summary>
        public static void AddModule(string name, string type, string preCondition, bool lockItem)
        {
            throw new NotSupportedException(UnavailableMessage);
        }

        /// <summary>IIS の管理 API なしのため、常に例外を投げる。</summary>
        public static bool RemoveModule(string name)
        {
            throw new NotSupportedException(UnavailableMessage);
        }

        /// <summary>IIS の管理 API なしのため、常に例外を投げる。</summary>
        public static int SetAspNetFilterEnabled(bool enable, List<string> changedNames)
        {
            throw new NotSupportedException(UnavailableMessage);
        }
#endif
    }
}
