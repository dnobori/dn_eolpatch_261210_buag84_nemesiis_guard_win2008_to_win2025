// ============================================================================
//  NemesIIS Guard 管理ツール - IisConfigReader.cs
//  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
//
//  IIS の構成ファイル (applicationHost.config) を「読むだけ」の部分。
//  状態表示 (status)、適用範囲の確認 (coverage)、ログの場所の特定 (scan-logs) に使う。
//
//  読み取りは XML として直接行う (IIS の管理 API が無い環境でも状態を確認できるようにするため)。
//  書き込みは IisWriter.cs が IIS の管理 API (Microsoft.Web.Administration) を使って行う。
//
//  読み取る内容:
//    - アプリケーション プール (CLR の版 / パイプライン モード / 32 ビットかどうか)
//    - サイトとアプリケーション (どのプールで動くか / 物理フォルダー)
//    - system.webServer/modules (統合パイプライン用のモジュール一覧) と、その上書き
//    - system.webServer/isapiFilters (ISAPI フィルター)
//    - ログ ファイルのフォルダー
//    - 共有構成 (Shared Configuration) が有効かどうか
//
//  構文は C# 2.0 の範囲のみ。
// ============================================================================
using System;
using System.Collections.Generic;
using System.IO;
using System.Xml;

namespace NemesIISGuard
{
    /// <summary>
    /// アプリケーション プール 1 つ分の情報。
    /// データ構造: 名前、CLR の版、パイプライン モード、32 ビットかどうか。
    /// </summary>
    internal sealed class AppPoolInfo
    {
        /// <summary>プール名。</summary>
        public string Name;
        /// <summary>CLR の版。"v4.0" / "v2.0" / "" (マネージド コードなし)。</summary>
        public string RuntimeVersion;
        /// <summary>統合パイプラインなら true、クラシックなら false。</summary>
        public bool IsIntegrated;
        /// <summary>32 ビットのワーカー プロセスで動くなら true (enable32BitAppOnWin64)。</summary>
        public bool Is32Bit;

        /// <summary>CLR 4 (.NET Framework 4.x) のプールか。</summary>
        public bool IsClr4 { get { return this.RuntimeVersion.StartsWith("v4", StringComparison.OrdinalIgnoreCase); } }

        /// <summary>マネージド コードなし (ASP.NET が動かない) のプールか。</summary>
        public bool IsNoManagedCode { get { return this.RuntimeVersion.Length == 0; } }

        /// <summary>表示用の説明を返す。</summary>
        /// <returns>例 "CLR 4 / 統合 / 64 ビット"</returns>
        public string Describe()
        {
            if (this.IsNoManagedCode) { return "マネージド コードなし"; }
            return (this.IsClr4 ? "CLR 4" : "CLR 2.0") + " / " + (this.IsIntegrated ? "統合" : "クラシック")
                + " / " + (this.Is32Bit ? "32 ビット" : "64 ビット");
        }
    }

    /// <summary>
    /// アプリケーション 1 つ分の情報。
    /// データ構造: サイト名、アプリケーションのパス、プール名、物理フォルダー。
    /// </summary>
    internal sealed class ApplicationInfo
    {
        /// <summary>サイト名。</summary>
        public string SiteName;
        /// <summary>アプリケーションの仮想パス ("/" や "/app")。</summary>
        public string AppPath;
        /// <summary>アプリケーション プール名。</summary>
        public string PoolName;
        /// <summary>アプリケーションのルートの物理フォルダー (環境変数は展開済み。不明なら空文字列)。</summary>
        public string PhysicalPath;
        /// <summary>同じサイトのルート アプリケーション ("/") の物理フォルダー (不明なら空文字列)。</summary>
        public string SiteRootPhysicalPath;

        /// <summary>表示用の名前 ("サイト名/パス") を返す。</summary>
        /// <returns>例 "Default Web Site/" や "Default Web Site/app"</returns>
        public string DisplayName()
        {
            return this.SiteName + this.AppPath;
        }
    }

    /// <summary>
    /// system.webServer/modules の &lt;add&gt; 1 つ分。
    /// データ構造: モジュール名、型名、前提条件、ロックの有無、書かれている場所 (location のパス)。
    /// </summary>
    internal sealed class ModuleEntry
    {
        /// <summary>モジュール名。</summary>
        public string Name;
        /// <summary>型名 ("名前空間.クラス, アセンブリ完全名")。ネイティブ モジュールでは空文字列。</summary>
        public string TypeName;
        /// <summary>前提条件 (preCondition)。無ければ空文字列。</summary>
        public string PreCondition;
        /// <summary>lockItem="true" が付いているか。</summary>
        public bool IsLocked;
        /// <summary>書かれている location のパス (サーバー全体なら空文字列)。</summary>
        public string LocationPath;
    }

    /// <summary>
    /// modules / httpModules に対する「取り消し」(&lt;clear/&gt; や &lt;remove&gt;) 1 つ分。
    /// データ構造: 書かれている場所、種類、対象のモジュール名。
    /// </summary>
    internal sealed class ModuleOverride
    {
        /// <summary>書かれている location のパス。</summary>
        public string LocationPath;
        /// <summary>true = &lt;clear/&gt; (すべて取り消し) / false = &lt;remove&gt; (名前を指定して取り消し)。</summary>
        public bool IsClear;
        /// <summary>&lt;remove&gt; の対象のモジュール名 (&lt;clear/&gt; では空文字列)。</summary>
        public string Name;
    }

    /// <summary>
    /// ISAPI フィルター 1 つ分。
    /// データ構造: 名前、DLL のパス、前提条件、有効かどうか、書かれている場所。
    /// </summary>
    internal sealed class IsapiFilterEntry
    {
        /// <summary>フィルター名。</summary>
        public string Name;
        /// <summary>DLL のパス (環境変数を含むことがある)。</summary>
        public string FilePath;
        /// <summary>前提条件 (preCondition)。</summary>
        public string PreCondition;
        /// <summary>有効か (enabled 属性。省略時は有効)。</summary>
        public bool IsEnabled;
        /// <summary>書かれている location のパス (サーバー全体なら空文字列)。</summary>
        public string LocationPath;
    }

    /// <summary>
    /// applicationHost.config から読み取った内容のまとめ。
    /// </summary>
    internal sealed class IisConfigSnapshot
    {
        /// <summary>読み取ったファイルのパス。</summary>
        public string ConfigPath;
        /// <summary>共有構成 (Shared Configuration) が有効か。</summary>
        public bool IsSharedConfiguration;
        /// <summary>共有構成の場所 (有効な場合のみ)。</summary>
        public string SharedConfigurationPath = "";
        /// <summary>アプリケーション プールの一覧。</summary>
        public List<AppPoolInfo> Pools = new List<AppPoolInfo>();
        /// <summary>アプリケーションの一覧。</summary>
        public List<ApplicationInfo> Applications = new List<ApplicationInfo>();
        /// <summary>モジュールの一覧 (サーバー全体と、location 内のものの両方。LocationPath で区別)。</summary>
        public List<ModuleEntry> Modules = new List<ModuleEntry>();
        /// <summary>location 内に書かれた &lt;clear/&gt; / &lt;remove&gt; の一覧。</summary>
        public List<ModuleOverride> ModuleOverrides = new List<ModuleOverride>();
        /// <summary>ISAPI フィルターの一覧。</summary>
        public List<IsapiFilterEntry> IsapiFilters = new List<IsapiFilterEntry>();
        /// <summary>IIS のログ フォルダーの一覧 (環境変数は展開済み・重複なし)。</summary>
        public List<string> LogDirectories = new List<string>();

        /// <summary>名前でアプリケーション プールを探す。</summary>
        /// <param name="name">プール名。</param>
        /// <returns>見つかった情報。無ければ null。</returns>
        public AppPoolInfo FindPool(string name)
        {
            for (int i = 0; i < this.Pools.Count; i++)
            {
                if (String.Compare(this.Pools[i].Name, name, StringComparison.OrdinalIgnoreCase) == 0) { return this.Pools[i]; }
            }
            return null;
        }

        /// <summary>サーバー全体に登録されている本パッチのモジュールを返す。</summary>
        /// <returns>一覧 (0 件のこともある)。</returns>
        public List<ModuleEntry> ServerLevelGuardModules()
        {
            List<ModuleEntry> result = new List<ModuleEntry>();
            for (int i = 0; i < this.Modules.Count; i++)
            {
                ModuleEntry entry = this.Modules[i];
                if (entry.LocationPath.Length == 0
                    && entry.Name.StartsWith(ProductInfo.BaseName, StringComparison.OrdinalIgnoreCase))
                {
                    result.Add(entry);
                }
            }
            return result;
        }
    }

    /// <summary>applicationHost.config の読み取り。</summary>
    internal static class IisConfigReader
    {
        /// <summary>IIS のログ フォルダーの既定値。</summary>
        private const string DefaultLogDirectory = "%SystemDrive%\\inetpub\\logs\\LogFiles";

        /// <summary>
        /// applicationHost.config を読み取る。
        /// 共有構成が有効な場合は、共有先のファイルを読む。
        /// </summary>
        /// <returns>読み取った内容。ファイルが無い (IIS が入っていない) 場合は null。</returns>
        public static IisConfigSnapshot Load()
        {
            IisConfigSnapshot snapshot = new IisConfigSnapshot();
            string localPath = ToolEnvironment.ApplicationHostConfigPath();
            snapshot.ConfigPath = localPath;

            // 共有構成 (redirection.config) の確認。
            string redirected = ReadSharedConfigurationPath();
            if (redirected != null)
            {
                snapshot.IsSharedConfiguration = true;
                snapshot.SharedConfigurationPath = redirected;
                string sharedFile = Path.Combine(ToolEnvironment.ExpandPath(redirected), "applicationHost.config");
                if (File.Exists(sharedFile)) { snapshot.ConfigPath = sharedFile; }
            }
            if (!File.Exists(snapshot.ConfigPath)) { return null; }

            XmlDocument document = LoadXmlShared(snapshot.ConfigPath);
            XmlElement root = document.DocumentElement;
            if (root == null) { return snapshot; }

            ReadApplicationPools(root, snapshot);
            ReadSites(root, snapshot);
            ReadWebServerSections(root, snapshot);
            ReadLogDirectories(root, snapshot);
            return snapshot;
        }

        /// <summary>
        /// XML ファイルを、他のプロセスが開いていても読めるように読み込む。
        /// </summary>
        /// <param name="path">ファイルのパス。</param>
        /// <returns>読み込んだ XML 文書。</returns>
        public static XmlDocument LoadXmlShared(string path)
        {
            XmlDocument document = new XmlDocument();
            FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            try
            {
                document.Load(stream);
            }
            finally
            {
                stream.Close();
            }
            return document;
        }

        /// <summary>
        /// 共有構成 (Shared Configuration) が有効なら、その場所を返す。
        /// %windir%\System32\inetsrv\config\redirection.config の
        /// &lt;configurationRedirection enabled="true" path="..." /&gt; を読む。
        /// </summary>
        /// <returns>共有構成の場所。無効、または読み取れない場合は null。</returns>
        public static string ReadSharedConfigurationPath()
        {
            try
            {
                string path = ToolEnvironment.Combine(ToolEnvironment.WindowsDirectory(), "System32", "inetsrv", "config", "redirection.config");
                if (!File.Exists(path)) { return null; }
                XmlDocument document = LoadXmlShared(path);
                if (document.DocumentElement == null) { return null; }
                XmlElement redirection = FindChild(document.DocumentElement, "configurationRedirection");
                if (redirection == null) { return null; }
                if (String.Compare(redirection.GetAttribute("enabled"), "true", StringComparison.OrdinalIgnoreCase) != 0) { return null; }
                string target = redirection.GetAttribute("path");
                return (target.Length == 0) ? null : target;
            }
            catch (Exception)
            {
                return null;
            }
        }

        // ------------------------------------------------------------------
        // XML の補助
        // ------------------------------------------------------------------

        /// <summary>親要素の直下にある、指定名の最初の子要素を返す (無ければ null)。</summary>
        private static XmlElement FindChild(XmlNode parent, string name)
        {
            if (parent == null) { return null; }
            for (XmlNode node = parent.FirstChild; node != null; node = node.NextSibling)
            {
                if (node.NodeType == XmlNodeType.Element && node.Name == name) { return (XmlElement)node; }
            }
            return null;
        }

        /// <summary>属性の値を返す。属性が無ければ既定値を返す (「属性なし」と「空の値」を区別する)。</summary>
        private static string AttributeOrDefault(XmlElement element, string name, string defaultValue)
        {
            if (element == null || !element.HasAttribute(name)) { return defaultValue; }
            return element.GetAttribute(name);
        }

        /// <summary>真偽値の属性を読む。</summary>
        private static bool BooleanAttribute(XmlElement element, string name, bool defaultValue)
        {
            string value = AttributeOrDefault(element, name, null);
            if (value == null) { return defaultValue; }
            return String.Compare(value.Trim(), "true", StringComparison.OrdinalIgnoreCase) == 0;
        }

        // ------------------------------------------------------------------
        // アプリケーション プール
        // ------------------------------------------------------------------

        private static void ReadApplicationPools(XmlElement root, IisConfigSnapshot snapshot)
        {
            XmlElement pools = FindChild(FindChild(root, "system.applicationHost"), "applicationPools");
            if (pools == null) { return; }

            // 既定値: <applicationPoolDefaults> に書かれていればその値、無ければ IIS のスキーマ既定値
            // (CLR の版 = v2.0、パイプライン = 統合、32 ビット = いいえ)。
            XmlElement defaults = FindChild(pools, "applicationPoolDefaults");
            string defaultRuntime = AttributeOrDefault(defaults, "managedRuntimeVersion", "v2.0");
            string defaultPipeline = AttributeOrDefault(defaults, "managedPipelineMode", "Integrated");
            bool default32Bit = BooleanAttribute(defaults, "enable32BitAppOnWin64", false);

            for (XmlNode node = pools.FirstChild; node != null; node = node.NextSibling)
            {
                if (node.NodeType != XmlNodeType.Element || node.Name != "add") { continue; }
                XmlElement element = (XmlElement)node;
                AppPoolInfo pool = new AppPoolInfo();
                pool.Name = element.GetAttribute("name");
                pool.RuntimeVersion = AttributeOrDefault(element, "managedRuntimeVersion", defaultRuntime).Trim();
                pool.IsIntegrated = String.Compare(
                    AttributeOrDefault(element, "managedPipelineMode", defaultPipeline).Trim(), "Classic", StringComparison.OrdinalIgnoreCase) != 0;
                pool.Is32Bit = BooleanAttribute(element, "enable32BitAppOnWin64", default32Bit);
                snapshot.Pools.Add(pool);
            }
        }

        // ------------------------------------------------------------------
        // サイトとアプリケーション
        // ------------------------------------------------------------------

        private static void ReadSites(XmlElement root, IisConfigSnapshot snapshot)
        {
            XmlElement sites = FindChild(FindChild(root, "system.applicationHost"), "sites");
            if (sites == null) { return; }
            string globalDefaultPool = AttributeOrDefault(FindChild(sites, "applicationDefaults"), "applicationPool", "DefaultAppPool");

            for (XmlNode siteNode = sites.FirstChild; siteNode != null; siteNode = siteNode.NextSibling)
            {
                if (siteNode.NodeType != XmlNodeType.Element || siteNode.Name != "site") { continue; }
                XmlElement site = (XmlElement)siteNode;
                string siteName = site.GetAttribute("name");
                string siteDefaultPool = AttributeOrDefault(FindChild(site, "applicationDefaults"), "applicationPool", globalDefaultPool);

                List<ApplicationInfo> siteApplications = new List<ApplicationInfo>();
                string siteRootPhysicalPath = "";
                for (XmlNode appNode = site.FirstChild; appNode != null; appNode = appNode.NextSibling)
                {
                    if (appNode.NodeType != XmlNodeType.Element || appNode.Name != "application") { continue; }
                    XmlElement application = (XmlElement)appNode;
                    ApplicationInfo info = new ApplicationInfo();
                    info.SiteName = siteName;
                    info.AppPath = AttributeOrDefault(application, "path", "/");
                    if (info.AppPath.Length == 0) { info.AppPath = "/"; }
                    info.PoolName = AttributeOrDefault(application, "applicationPool", siteDefaultPool);
                    if (info.PoolName.Length == 0) { info.PoolName = siteDefaultPool; }
                    info.PhysicalPath = "";
                    info.SiteRootPhysicalPath = "";

                    // アプリケーションのルート ("/") に当たる仮想ディレクトリの物理フォルダーを得る。
                    for (XmlNode vdirNode = application.FirstChild; vdirNode != null; vdirNode = vdirNode.NextSibling)
                    {
                        if (vdirNode.NodeType != XmlNodeType.Element || vdirNode.Name != "virtualDirectory") { continue; }
                        XmlElement virtualDirectory = (XmlElement)vdirNode;
                        if (AttributeOrDefault(virtualDirectory, "path", "/") == "/")
                        {
                            info.PhysicalPath = ToolEnvironment.ExpandPath(virtualDirectory.GetAttribute("physicalPath"));
                        }
                    }
                    if (info.AppPath == "/") { siteRootPhysicalPath = info.PhysicalPath; }
                    siteApplications.Add(info);
                }
                for (int i = 0; i < siteApplications.Count; i++)
                {
                    siteApplications[i].SiteRootPhysicalPath = siteRootPhysicalPath;
                    snapshot.Applications.Add(siteApplications[i]);
                }
            }
        }

        // ------------------------------------------------------------------
        // system.webServer (modules / isapiFilters)
        // ------------------------------------------------------------------

        private static void ReadWebServerSections(XmlElement root, IisConfigSnapshot snapshot)
        {
            for (XmlNode node = root.FirstChild; node != null; node = node.NextSibling)
            {
                if (node.NodeType != XmlNodeType.Element) { continue; }
                if (node.Name == "system.webServer")
                {
                    ReadWebServer((XmlElement)node, "", snapshot);
                }
                else if (node.Name == "location")
                {
                    XmlElement location = (XmlElement)node;
                    string locationPath = location.GetAttribute("path").Trim();
                    XmlElement webServer = FindChild(location, "system.webServer");
                    if (webServer != null) { ReadWebServer(webServer, locationPath, snapshot); }
                }
            }
        }

        private static void ReadWebServer(XmlElement webServer, string locationPath, IisConfigSnapshot snapshot)
        {
            XmlElement modules = FindChild(webServer, "modules");
            if (modules != null)
            {
                for (XmlNode node = modules.FirstChild; node != null; node = node.NextSibling)
                {
                    if (node.NodeType != XmlNodeType.Element) { continue; }
                    XmlElement element = (XmlElement)node;
                    if (element.Name == "add")
                    {
                        ModuleEntry entry = new ModuleEntry();
                        entry.Name = element.GetAttribute("name");
                        entry.TypeName = element.GetAttribute("type");
                        entry.PreCondition = element.GetAttribute("preCondition");
                        entry.IsLocked = BooleanAttribute(element, "lockItem", false);
                        entry.LocationPath = locationPath;
                        snapshot.Modules.Add(entry);
                    }
                    else if (element.Name == "clear" || element.Name == "remove")
                    {
                        ModuleOverride item = new ModuleOverride();
                        item.LocationPath = locationPath;
                        item.IsClear = (element.Name == "clear");
                        item.Name = item.IsClear ? "" : element.GetAttribute("name");
                        snapshot.ModuleOverrides.Add(item);
                    }
                }
            }

            XmlElement filters = FindChild(webServer, "isapiFilters");
            if (filters != null)
            {
                for (XmlNode node = filters.FirstChild; node != null; node = node.NextSibling)
                {
                    if (node.NodeType != XmlNodeType.Element || node.Name != "filter") { continue; }
                    XmlElement element = (XmlElement)node;
                    IsapiFilterEntry entry = new IsapiFilterEntry();
                    entry.Name = element.GetAttribute("name");
                    entry.FilePath = element.GetAttribute("path");
                    entry.PreCondition = element.GetAttribute("preCondition");
                    entry.IsEnabled = BooleanAttribute(element, "enabled", true);
                    entry.LocationPath = locationPath;
                    snapshot.IsapiFilters.Add(entry);
                }
            }
        }

        // ------------------------------------------------------------------
        // ログ フォルダー
        // ------------------------------------------------------------------

        private static void ReadLogDirectories(XmlElement root, IisConfigSnapshot snapshot)
        {
            XmlElement applicationHost = FindChild(root, "system.applicationHost");
            XmlElement sites = FindChild(applicationHost, "sites");

            // サイトの既定値 (siteDefaults/logFile@directory)。無ければ IIS の既定の場所。
            string defaultDirectory = AttributeOrDefault(
                FindChild(FindChild(sites, "siteDefaults"), "logFile"), "directory", DefaultLogDirectory);
            AddDirectory(snapshot.LogDirectories, defaultDirectory);

            // サイトごとの指定 (site/logFile@directory)。
            if (sites != null)
            {
                for (XmlNode node = sites.FirstChild; node != null; node = node.NextSibling)
                {
                    if (node.NodeType != XmlNodeType.Element || node.Name != "site") { continue; }
                    string directory = AttributeOrDefault(FindChild((XmlElement)node, "logFile"), "directory", null);
                    if (directory != null) { AddDirectory(snapshot.LogDirectories, directory); }
                }
            }

            // サーバー単位のログ (集中ログ) を使っている場合の場所。
            XmlElement log = FindChild(applicationHost, "log");
            if (log != null)
            {
                string w3c = AttributeOrDefault(FindChild(log, "centralW3CLogFile"), "directory", null);
                if (w3c != null) { AddDirectory(snapshot.LogDirectories, w3c); }
            }
        }

        /// <summary>フォルダーを一覧へ追加する (環境変数を展開し、重複は追加しない)。</summary>
        /// <param name="list">追加先の一覧。</param>
        /// <param name="directory">フォルダー (環境変数を含んでよい)。</param>
        public static void AddDirectory(List<string> list, string directory)
        {
            string expanded = ToolEnvironment.ExpandPath(directory).Trim();
            if (expanded.Length == 0) { return; }
            for (int i = 0; i < list.Count; i++)
            {
                if (String.Compare(list[i], expanded, StringComparison.OrdinalIgnoreCase) == 0) { return; }
            }
            list.Add(expanded);
        }

        // ------------------------------------------------------------------
        // 前提条件 (preCondition) の評価
        // ------------------------------------------------------------------

        /// <summary>
        /// モジュールの前提条件 (preCondition) が、指定のアプリケーション プールで成り立つかを調べる。
        /// </summary>
        /// <param name="preCondition">前提条件 (例 "managedHandler,runtimeVersionv2.0")。空なら常に成り立つ。</param>
        /// <param name="pool">アプリケーション プール。</param>
        /// <param name="handlerOnly">出力: "managedHandler" が含まれる (= ASP.NET のハンドラー宛ての要求だけが対象) なら true。</param>
        /// <returns>成り立つなら true。</returns>
        public static bool PreConditionMatches(string preCondition, AppPoolInfo pool, out bool handlerOnly)
        {
            handlerOnly = false;
            if (String.IsNullOrEmpty(preCondition)) { return true; }
            string[] tokens = preCondition.Split(',');
            for (int i = 0; i < tokens.Length; i++)
            {
                string token = tokens[i].Trim().ToLowerInvariant();
                if (token.Length == 0) { continue; }
                if (token == "managedhandler") { handlerOnly = true; continue; }
                if (token == "integratedmode") { if (!pool.IsIntegrated) { return false; } continue; }
                if (token == "classicmode") { if (pool.IsIntegrated) { return false; } continue; }
                if (token == "bitness32") { if (!pool.Is32Bit) { return false; } continue; }
                if (token == "bitness64") { if (pool.Is32Bit) { return false; } continue; }
                if (token.StartsWith("runtimeversion", StringComparison.Ordinal))
                {
                    string version = token.Substring("runtimeversion".Length);
                    if (String.Compare(version, pool.RuntimeVersion, StringComparison.OrdinalIgnoreCase) != 0) { return false; }
                    continue;
                }
                // 上記以外の条件 (ISAPI モードなど) は、本パッチの判定には関係しないので無視する。
            }
            return true;
        }
    }
}
