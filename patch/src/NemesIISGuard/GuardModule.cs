// ============================================================================
//  NemesIIS Guard - GuardModule.cs
//  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
//
//  CVE-2026-142748 ("NemesIIS") 用 仮想パッチ (ASP.NET HttpModule)。
//
//  役割:
//   (1) ASP.NET がページをコンパイルする「前」に、要求のパスを検査し、
//       危険な要求を HTTP 400 で終了させる。検査は次の 3 段階で行う。
//         - BeginRequest            : パイプラインの最初。
//                                     IIS から渡された値と、生の要求行を検査する。
//         - PostResolveRequestCache : クラシック パイプラインでのハンドラー割り当て
//                                     (= ページのコンパイル) の直前。
//         - MapRequestHandler       : 統合パイプラインでのハンドラー割り当ての直前
//                                     (統合パイプライン専用。クラシックでは使われない)。
//       2 段階目・3 段階目では、他のモジュール (URL 書き換え等) がパスを書き換えた
//       後の値を検査し直す。
//   (2) 統合パイプラインでは、サーバーの素性を示す応答ヘッダー
//       (Server / X-Powered-By / X-AspNet-Version / X-AspNetMvc-Version) を取り除く。
//
//  対応: CLR 2.0 (.NET Framework 2.0 / 3.0 / 3.5) と CLR 4 (.NET Framework 4.0 - 4.8.1)、
//        32 ビット / 64 ビットのワーカー プロセス、統合パイプライン / クラシック パイプライン。
//  構文: C# 2.0 の範囲のみ (.NET Framework 2.0 付属の csc.exe でコンパイル可能)。
//
//  設定 (任意。web.config の <appSettings> に書く。書かなければ既定値):
//    NemesIISGuard.Mode                    Block(既定) / Audit(記録のみ) / Off
//    NemesIISGuard.BlockUnicodeQuotes      true(既定) / false
//    NemesIISGuard.BlockAsciiQuote         true(既定) / false
//    NemesIISGuard.BlockQuestionMarkInPath true(既定) / false
//    NemesIISGuard.BlockBackslashInPath    true(既定) / false
//    NemesIISGuard.BlockDotSegments        true(既定) / false
//    NemesIISGuard.BlockColonInVirtualPath false(既定) / true
//    NemesIISGuard.StrictPhysicalPath      true(既定) / false
//    NemesIISGuard.DenyCookielessUrls      false(既定) / true
//    NemesIISGuard.InspectRequestLine      true(既定) / false  (生の要求行 UNENCODED_URL 等の検査)
//    NemesIISGuard.RemoveHeaders           true(既定) / false
//    NemesIISGuard.RemoveHeaderNames       既定 "Server,X-Powered-By,X-AspNet-Version,X-AspNetMvc-Version"
//    NemesIISGuard.LogToEventLog           true(既定) / false
//    NemesIISGuard.AppendToIisLog          true(既定) / false
//    NemesIISGuard.MaxEventsPerHour        既定 60
//    NemesIISGuard.FailClosed              true(既定) / false  (内部エラー時に拒否するか)
// ============================================================================
using System;
using System.Collections.Specialized;
using System.Configuration;
using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security;
using System.Security.Permissions;
using System.Text;
using System.Threading;
using System.Web;

namespace NemesIISGuard
{
    /// <summary>動作モード。</summary>
    public enum GuardMode
    {
        /// <summary>危険な要求を HTTP 400 で拒否する (既定)。</summary>
        Block = 0,
        /// <summary>拒否せず、記録だけ行う (導入前の影響確認用)。</summary>
        Audit = 1,
        /// <summary>検査を行わない。</summary>
        Off = 2
    }

    /// <summary>検査を行う段階 (パイプラインのどのイベントから呼ばれたか)。</summary>
    internal enum InspectionStage
    {
        /// <summary>パイプラインの最初。</summary>
        BeginRequest = 1,
        /// <summary>キャッシュ解決の後 (クラシック パイプラインではハンドラー割り当ての直前)。</summary>
        PostResolveRequestCache = 2,
        /// <summary>ハンドラー割り当ての段階 (統合パイプライン専用)。</summary>
        MapRequestHandler = 3
    }

    /// <summary>
    /// アプリケーション (AppDomain) ごとに 1 回読み込む設定値の入れ物。
    /// データ構造: 動作モード、判定方針、生の要求行を検査するか、ヘッダー除去の対象、ログの設定。
    /// </summary>
    internal sealed class GuardSettings
    {
        /// <summary>動作モード。</summary>
        public GuardMode Mode = GuardMode.Block;
        /// <summary>判定方針 (PathInspector に渡す)。</summary>
        public GuardOptions Options = new GuardOptions();
        /// <summary>生の要求行 (サーバー変数 UNENCODED_URL / HTTP_URL) も検査するか。</summary>
        public bool InspectRequestLine = true;
        /// <summary>素性を示す応答ヘッダーを取り除くか (統合パイプラインのみ)。</summary>
        public bool RemoveHeaders = true;
        /// <summary>取り除く応答ヘッダーの名前。</summary>
        public string[] HeaderNames = new string[] { "Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version" };
        /// <summary>検出をイベント ログへ書くか。</summary>
        public bool LogToEventLog = true;
        /// <summary>検出の目印を IIS ログへ付けるか。</summary>
        public bool AppendToIisLog = true;
        /// <summary>イベント ログへ書く件数の上限 (1 時間あたり)。</summary>
        public int MaxEventsPerHour = 60;
        /// <summary>想定外の内部エラーが起きたとき、要求を拒否するか。</summary>
        public bool FailClosed = true;

        /// <summary>
        /// appSettings から設定を読み込む。読めない項目は既定値のままにする (例外は外へ出さない)。
        /// </summary>
        /// <returns>読み込んだ設定。</returns>
        public static GuardSettings Load()
        {
            GuardSettings settings = new GuardSettings();
            NameValueCollection values = null;
            try
            {
                values = ConfigurationManager.AppSettings;
            }
            catch (Exception)
            {
                values = null;   // 構成エラー時は既定値 (= 最も安全側) で動く
            }

            if (values != null)
            {
                string prefix = ProductInfo.SettingsPrefix;
                string mode = ReadString(values, prefix + "Mode");
                if (mode != null)
                {
                    if (String.Compare(mode, "Audit", StringComparison.OrdinalIgnoreCase) == 0) { settings.Mode = GuardMode.Audit; }
                    else if (String.Compare(mode, "Off", StringComparison.OrdinalIgnoreCase) == 0) { settings.Mode = GuardMode.Off; }
                    else { settings.Mode = GuardMode.Block; }   // 書き間違いは安全側 (拒否) に倒す
                }
                settings.Options.BlockUnicodeQuotes = ReadBoolean(values, prefix + "BlockUnicodeQuotes", true);
                settings.Options.BlockAsciiQuote = ReadBoolean(values, prefix + "BlockAsciiQuote", true);
                settings.Options.BlockQuestionMarkInPath = ReadBoolean(values, prefix + "BlockQuestionMarkInPath", true);
                settings.Options.BlockBackslashInPath = ReadBoolean(values, prefix + "BlockBackslashInPath", true);
                settings.Options.BlockDotSegments = ReadBoolean(values, prefix + "BlockDotSegments", true);
                settings.Options.BlockColonInVirtualPath = ReadBoolean(values, prefix + "BlockColonInVirtualPath", false);
                settings.Options.StrictPhysicalPath = ReadBoolean(values, prefix + "StrictPhysicalPath", true);
                settings.Options.DenyCookielessUrls = ReadBoolean(values, prefix + "DenyCookielessUrls", false);
                settings.InspectRequestLine = ReadBoolean(values, prefix + "InspectRequestLine", true);
                settings.RemoveHeaders = ReadBoolean(values, prefix + "RemoveHeaders", true);
                settings.LogToEventLog = ReadBoolean(values, prefix + "LogToEventLog", true);
                settings.AppendToIisLog = ReadBoolean(values, prefix + "AppendToIisLog", true);
                settings.FailClosed = ReadBoolean(values, prefix + "FailClosed", true);

                string maxEvents = ReadString(values, prefix + "MaxEventsPerHour");
                if (maxEvents != null)
                {
                    int parsed;
                    if (Int32.TryParse(maxEvents, NumberStyles.Integer, CultureInfo.InvariantCulture, out parsed) && parsed >= 0)
                    {
                        settings.MaxEventsPerHour = parsed;
                    }
                }

                string names = ReadString(values, prefix + "RemoveHeaderNames");
                if (names != null)
                {
                    string[] parts = names.Split(new char[] { ',', ';' });
                    int count = 0;
                    for (int i = 0; i < parts.Length; i++)
                    {
                        if (parts[i].Trim().Length > 0) { count++; }
                    }
                    string[] cleaned = new string[count];
                    int position = 0;
                    for (int i = 0; i < parts.Length; i++)
                    {
                        string name = parts[i].Trim();
                        if (name.Length > 0) { cleaned[position] = name; position++; }
                    }
                    settings.HeaderNames = cleaned;
                }
            }

            settings.Options.RelaxedMapping = DetectRelaxedMapping();
            return settings;
        }

        /// <summary>
        /// アプリケーションが &lt;httpRuntime relaxedUrlToFileSystemMapping="true"&gt; かどうかを調べる。
        /// このプロパティは .NET Framework 4.0 以降にしか無いので、リフレクションで取得する
        /// (.NET Framework 2.0 でも同じソースをコンパイルできるようにするため)。
        /// </summary>
        /// <returns>有効なら true。.NET Framework 2.0 や取得失敗時は false。</returns>
        private static bool DetectRelaxedMapping()
        {
            try
            {
                // 部分信頼 (Medium trust 等) のアプリケーションでは、構成セクションの読み取りに権限が要る。
                // このアセンブリは GAC に登録される (= 完全信頼) ので、自分の権限で読み取る。
                // (Assert はこのメソッドを抜けると自動的に解除される。)
                new PermissionSet(PermissionState.Unrestricted).Assert();
                object section = System.Web.Configuration.WebConfigurationManager.GetSection("system.web/httpRuntime");
                if (section == null) { return false; }
                PropertyInfo property = section.GetType().GetProperty("RelaxedUrlToFileSystemMapping");
                if (property == null) { return false; }
                object value = property.GetValue(section, null);
                return (value is bool) && (bool)value;
            }
            catch (Exception)
            {
                return false;
            }
        }

        /// <summary>設定値を文字列として読む (前後の空白は除く)。</summary>
        /// <param name="values">appSettings。</param>
        /// <param name="key">キー。</param>
        /// <returns>値。無い・空なら null。</returns>
        private static string ReadString(NameValueCollection values, string key)
        {
            string value = values[key];
            if (value == null) { return null; }
            value = value.Trim();
            return (value.Length == 0) ? null : value;
        }

        /// <summary>設定値を真偽値として読む (true/false, 1/0, yes/no, on/off を受け付ける)。</summary>
        /// <param name="values">appSettings。</param>
        /// <param name="key">キー。</param>
        /// <param name="defaultValue">無い・解釈できない場合の値。</param>
        /// <returns>読み取った値。</returns>
        private static bool ReadBoolean(NameValueCollection values, string key, bool defaultValue)
        {
            string value = ReadString(values, key);
            if (value == null) { return defaultValue; }
            if (String.Compare(value, "true", StringComparison.OrdinalIgnoreCase) == 0) { return true; }
            if (String.Compare(value, "1", StringComparison.Ordinal) == 0) { return true; }
            if (String.Compare(value, "yes", StringComparison.OrdinalIgnoreCase) == 0) { return true; }
            if (String.Compare(value, "on", StringComparison.OrdinalIgnoreCase) == 0) { return true; }
            if (String.Compare(value, "false", StringComparison.OrdinalIgnoreCase) == 0) { return false; }
            if (String.Compare(value, "0", StringComparison.Ordinal) == 0) { return false; }
            if (String.Compare(value, "no", StringComparison.OrdinalIgnoreCase) == 0) { return false; }
            if (String.Compare(value, "off", StringComparison.OrdinalIgnoreCase) == 0) { return false; }
            return defaultValue;
        }
    }

    /// <summary>
    /// NemesIIS 対策の HttpModule 本体。
    /// IIS / ASP.NET がアプリケーションごとに複数のインスタンスを作るため、
    /// インスタンスには状態を持たせず、設定や統計は static に置く。
    /// </summary>
    public sealed class GuardModule : IHttpModule
    {
        /// <summary>イベント ログのソース名 (インストーラーが登録する)。</summary>
        public const string EventSourceName = ProductInfo.EventSourceName;

        /// <summary>cookieless トークンを取り除いた ISAPI フィルターが付ける要求ヘッダーの名前。</summary>
        private const string CookielessHeaderName = "AspFilterSessionId";

        /// <summary>同じ要求を重ねて記録しないための目印 (HttpContext.Items のキー)。</summary>
        private const string ReportedItemKey = "NemesIISGuard.Reported";

        // --- AppDomain 単位の共有状態 ---
        private static readonly object settingsLock = new object();
        private static volatile GuardSettings cachedSettings;

        private static readonly object eventLock = new object();
        private static DateTime eventWindowStart = DateTime.MinValue;
        private static int eventWindowCount;
        private static bool eventLogUnavailable;

        private static long blockedCount;

        // 統合パイプラインかどうか (1 回だけ調べる)
        private static volatile bool integratedResolved;
        private static bool integratedValue;

        // 応答ヘッダー除去用 (.NET Framework 4.5.2 以降の HttpResponse.AddOnSendingHeaders があればそれを使う)
        private static readonly object headerHookLock = new object();
        private static volatile bool headerHookResolved;
        private static MethodInfo addOnSendingHeadersMethod;
        private static Action<HttpContext> headerCallback;

        /// <summary>これまでに拒否 (または Audit で検出) した要求の数 (AppDomain 単位)。</summary>
        public static long BlockedCount
        {
            get { return Interlocked.Read(ref blockedCount); }
        }

        /// <summary>
        /// モジュールの初期化。ASP.NET から呼ばれる。イベントを購読するだけで、例外は外へ出さない。
        /// </summary>
        /// <param name="context">このモジュールを使う HttpApplication。</param>
        public void Init(HttpApplication context)
        {
            if (context == null) { return; }
            try
            {
                context.BeginRequest += new EventHandler(this.OnBeginRequest);
                context.PostResolveRequestCache += new EventHandler(this.OnPostResolveRequestCache);
            }
            catch (Exception)
            {
                // 購読に失敗してもアプリケーションの起動は妨げない。
            }

            // 統合パイプラインでは、ハンドラー割り当て (= ページのコンパイル) の直前にもう一度検査する。
            this.SubscribeMapRequestHandler(context);

            // 応答ヘッダーの除去は統合パイプラインでのみ可能。
            // .NET Framework 4.5.2 以降では HttpResponse.AddOnSendingHeaders を使う (BeginRequest で要求ごとに登録)。
            // Microsoft は統合パイプラインでの PreSendRequestHeaders の使用を推奨していないため、
            // AddOnSendingHeaders が無い古いランタイムでだけ PreSendRequestHeaders を購読する。
            try
            {
                if (IsIntegratedPipeline() && GetSettings().RemoveHeaders && !ResolveHeaderHook())
                {
                    context.PreSendRequestHeaders += new EventHandler(this.OnPreSendRequestHeaders);
                }
            }
            catch (Exception)
            {
                // ヘッダー除去を諦めるだけで、検査には影響しない。
            }
        }

        /// <summary>モジュールの破棄。保持している資源は無い。</summary>
        public void Dispose()
        {
        }

        /// <summary>
        /// 統合パイプライン専用の MapRequestHandler イベントを購読する。
        /// このイベントは古い System.Web には存在せず、クラシック パイプラインでは購読時に
        /// 例外になるため、リフレクションで探し、失敗しても無視する。
        /// </summary>
        /// <param name="application">購読先の HttpApplication。</param>
        private void SubscribeMapRequestHandler(HttpApplication application)
        {
            try
            {
                if (!IsIntegratedPipeline()) { return; }
                EventInfo mapEvent = typeof(HttpApplication).GetEvent("MapRequestHandler");
                if (mapEvent == null) { return; }
                mapEvent.AddEventHandler(application, new EventHandler(this.OnMapRequestHandler));
            }
            catch (Exception)
            {
                // 購読できなくても、他の 2 段階の検査は動く。
            }
        }

        /// <summary>統合パイプラインで動いているか (結果は保存して使い回す)。</summary>
        /// <returns>統合パイプラインなら true。判定できなければ false。</returns>
        private static bool IsIntegratedPipeline()
        {
            if (!integratedResolved)
            {
                bool value;
                try { value = ReadUsingIntegratedPipeline(); }
                catch (Exception) { value = false; }
                integratedValue = value;
                integratedResolved = true;
            }
            return integratedValue;
        }

        // 古い System.Web にこのプロパティが無い場合でも、モジュール全体が読み込み不能に
        // ならないよう、別メソッドに分けてある (呼び出し側で例外を受け止める)。
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static bool ReadUsingIntegratedPipeline()
        {
            return HttpRuntime.UsingIntegratedPipeline;
        }

        // ------------------------------------------------------------------
        // イベント ハンドラー
        // ------------------------------------------------------------------

        private void OnBeginRequest(object sender, EventArgs e)
        {
            HttpApplication application = sender as HttpApplication;
            if (application == null) { return; }
            HttpContext context = application.Context;
            if (context == null) { return; }

            GuardSettings settings = GetSettings();
            RegisterHeaderRemoval(context, settings);
            RunInspection(application, context, settings, InspectionStage.BeginRequest);
        }

        private void OnPostResolveRequestCache(object sender, EventArgs e)
        {
            HttpApplication application = sender as HttpApplication;
            if (application == null) { return; }
            HttpContext context = application.Context;
            if (context == null) { return; }

            RunInspection(application, context, GetSettings(), InspectionStage.PostResolveRequestCache);
        }

        private void OnMapRequestHandler(object sender, EventArgs e)
        {
            HttpApplication application = sender as HttpApplication;
            if (application == null) { return; }
            HttpContext context = application.Context;
            if (context == null) { return; }

            RunInspection(application, context, GetSettings(), InspectionStage.MapRequestHandler);
        }

        private void OnPreSendRequestHeaders(object sender, EventArgs e)
        {
            // このハンドラーは AddOnSendingHeaders が無い環境でだけ購読される (Init 参照)。
            HttpApplication application = sender as HttpApplication;
            if (application == null) { return; }
            RemoveIdentifyingHeaders(application.Context);
        }

        // ------------------------------------------------------------------
        // 検査
        // ------------------------------------------------------------------

        /// <summary>
        /// 1 つの要求を検査し、必要なら記録・拒否する。
        /// </summary>
        /// <param name="application">現在の HttpApplication。</param>
        /// <param name="context">現在の HttpContext。</param>
        /// <param name="settings">設定。</param>
        /// <param name="stage">検査の段階。</param>
        private static void RunInspection(HttpApplication application, HttpContext context, GuardSettings settings, InspectionStage stage)
        {
            if (settings.Mode == GuardMode.Off) { return; }

            InspectionResult result;
            try
            {
                result = Evaluate(context, settings, stage);
            }
            catch (Exception error)
            {
                // ここへ来るのは想定外の内部エラーのみ。既定では安全側 (拒否) に倒す。
                if (!settings.FailClosed) { return; }
                result = InspectionResult.Block("NG-X0", "internal", error.GetType().Name);
            }

            if (result == null || !result.IsBlocked) { return; }

            // 同じ要求を複数の段階で重ねて数えない・記録しない (Audit モードでは要求が先へ進むため)。
            bool alreadyReported = false;
            try
            {
                alreadyReported = context.Items.Contains(ReportedItemKey);
                if (!alreadyReported) { context.Items[ReportedItemKey] = true; }
            }
            catch (Exception)
            {
                alreadyReported = false;
            }
            if (!alreadyReported)
            {
                Interlocked.Increment(ref blockedCount);
                Report(context, settings, result, stage);
            }

            if (settings.Mode == GuardMode.Block)
            {
                Deny(application, context);
            }
        }

        /// <summary>
        /// 要求から「ASP.NET がこれから使うパス」をすべて取り出して検査する。
        /// </summary>
        /// <param name="context">現在の HttpContext。</param>
        /// <param name="settings">設定。</param>
        /// <param name="stage">検査の段階。</param>
        /// <returns>検査結果。</returns>
        private static InspectionResult Evaluate(HttpContext context, GuardSettings settings, InspectionStage stage)
        {
            GuardOptions options = settings.Options;
            HttpRequest request = context.Request;
            InspectionResult result;

            // --- (1) IIS から渡された値 (HTTP.SYS と IIS がデコード・正規化した後の文字列)。
            //     ASP.NET による正規化の「前」の値であり、ASP.NET はこの値からコンパイル対象を決める。
            //     Request.Path は正規化後の値 (例 "/") になってしまい、検査をすり抜けるため、
            //     必ずこちらを見る。URL が途中で書き換えられると値が変わるので、どの段階でも読み直す。
            bool workerInspected = false;
            HttpWorkerRequest worker = GetWorkerRequest(context);
            if (worker != null)
            {
                bool allValuesRead = true;

                string uriPath = null;
                try { uriPath = worker.GetUriPath(); }
                catch (Exception) { uriPath = null; allValuesRead = false; }
                result = PathInspector.InspectVirtualPath(uriPath, "UriPath", options);
                if (result.IsBlocked) { return result; }

                string workerFilePath = null;
                try { workerFilePath = worker.GetFilePath(); }
                catch (Exception) { workerFilePath = null; allValuesRead = false; }
                result = PathInspector.InspectVirtualPath(workerFilePath, "WorkerFilePath", options);
                if (result.IsBlocked) { return result; }

                string workerPathInfo = null;
                try { workerPathInfo = worker.GetPathInfo(); }
                catch (Exception) { workerPathInfo = null; allValuesRead = false; }
                result = PathInspector.InspectVirtualPath(workerPathInfo, "WorkerPathInfo", options);
                if (result.IsBlocked) { return result; }

                string translated = null;
                try { translated = worker.GetFilePathTranslated(); }
                catch (Exception) { translated = null; allValuesRead = false; }
                result = PathInspector.InspectPhysicalPath(translated, "FilePathTranslated", options);
                if (result.IsBlocked) { return result; }

                workerInspected = allValuesRead;

                // --- (2) 生の URL。要求の途中で変わらないので、最初の段階だけ検査する。
                if (stage == InspectionStage.BeginRequest)
                {
                    bool cookielessHeader = HasCookielessHeader(worker, request);

                    // (2-a) ASP.NET が RawUrl として使う値 (HTTP.SYS がデコード・正規化した元の URL)。
                    string rawUrl = null;
                    try { rawUrl = worker.GetRawUrl(); }
                    catch (Exception) { rawUrl = null; }
                    result = PathInspector.InspectRawUrl(rawUrl, "RawUrl", cookielessHeader, options);
                    if (result.IsBlocked) { return result; }

                    // (2-b) クライアントが送ってきたままの要求行 (パーセント エンコードされたまま)。
                    //       (2-a) の値は HTTP.SYS が "." や ".." を解決した後なので、
                    //       「cookieless トークン + ドット セグメント」(規則 NG-B3) はこちらでしか見えない。
                    if (settings.InspectRequestLine)
                    {
                        string unencodedUrl = ReadServerVariable(worker, "UNENCODED_URL");
                        result = PathInspector.InspectRawUrl(unencodedUrl, "UNENCODED_URL", cookielessHeader, options);
                        if (result.IsBlocked) { return result; }

                        string httpUrl = ReadServerVariable(worker, "HTTP_URL");
                        if (httpUrl != null && String.CompareOrdinal(httpUrl, unencodedUrl) != 0)
                        {
                            result = PathInspector.InspectRawUrl(httpUrl, "HTTP_URL", cookielessHeader, options);
                            if (result.IsBlocked) { return result; }
                        }
                    }
                }
            }

            // --- (3) ASP.NET が保持している値 (他のモジュールが RewritePath した後の値を含む)。
            //     (1) の検査が完了している場合、ここでの例外 (ASP.NET 自身の正規化の失敗) は
            //     「この値は使えない」というだけなので検査を飛ばす。(1) が行えなかった場合は、
            //     ほかに判断材料が無いため、例外が出た要求は拒否する (規則 NG-X1)。
            string path = null;
            bool pathRead = true;
            try { path = request.Path; }
            catch (Exception) { pathRead = false; }
            if (!pathRead && !workerInspected) { return InspectionResult.Block("NG-X1", "Path", "exception while reading"); }
            result = PathInspector.InspectVirtualPath(path, "Path", options);
            if (result.IsBlocked) { return result; }

            string filePath = null;
            bool filePathRead = true;
            try { filePath = request.FilePath; }
            catch (Exception) { filePathRead = false; }
            if (!filePathRead && !workerInspected) { return InspectionResult.Block("NG-X1", "FilePath", "exception while reading"); }
            result = PathInspector.InspectVirtualPath(filePath, "FilePath", options);
            if (result.IsBlocked) { return result; }

            string pathInfo = null;
            bool pathInfoRead = true;
            try { pathInfo = request.PathInfo; }
            catch (Exception) { pathInfoRead = false; }
            if (!pathInfoRead && !workerInspected) { return InspectionResult.Block("NG-X1", "PathInfo", "exception while reading"); }
            result = PathInspector.InspectVirtualPath(pathInfo, "PathInfo", options);
            if (result.IsBlocked) { return result; }

            // PhysicalPath は、正当だが変則的な URL でも例外になり得るため、例外は無視する
            // (対応付けに失敗する URL はそもそもコンパイルに到達できない)。
            string physicalPath = ReadRequestPhysicalPath(request);
            result = PathInspector.InspectPhysicalPath(physicalPath, "PhysicalPath", options);
            if (result.IsBlocked) { return result; }

            return InspectionResult.Allowed;
        }

        /// <summary>
        /// HttpContext から HttpWorkerRequest (IIS との境界オブジェクト) を取り出す。
        /// </summary>
        /// <param name="context">現在の HttpContext。</param>
        /// <returns>取得できなければ null。</returns>
        private static HttpWorkerRequest GetWorkerRequest(HttpContext context)
        {
            try
            {
                IServiceProvider provider = context as IServiceProvider;
                if (provider == null) { return null; }
                // HttpContext は HttpWorkerRequest を渡す前に「アンマネージ コードの実行」権限を要求する。
                // 部分信頼 (Medium trust 等) のアプリケーションでも取得できるよう、GAC に登録された
                // (= 完全信頼の) このアセンブリ自身の権限で要求を満たす。
                // (Assert はこのメソッドを抜けると自動的に解除される。)
                new SecurityPermission(SecurityPermissionFlag.UnmanagedCode).Assert();
                return provider.GetService(typeof(HttpWorkerRequest)) as HttpWorkerRequest;
            }
            catch (Exception)
            {
                return null;
            }
        }

        /// <summary>
        /// cookieless トークンを取り除いた痕跡 (要求ヘッダー AspFilterSessionId) があるか。
        /// </summary>
        /// <param name="worker">ワーカー要求。</param>
        /// <param name="request">現在の HttpRequest (ワーカー要求から読めない場合の代替)。</param>
        /// <returns>ヘッダーがあれば true。</returns>
        private static bool HasCookielessHeader(HttpWorkerRequest worker, HttpRequest request)
        {
            try
            {
                string value = worker.GetUnknownRequestHeader(CookielessHeaderName);
                return !String.IsNullOrEmpty(value);
            }
            catch (Exception)
            {
                // 下の代替手段へ進む。
            }
            try
            {
                string value = request.Headers[CookielessHeaderName];
                return !String.IsNullOrEmpty(value);
            }
            catch (Exception)
            {
                return false;
            }
        }

        /// <summary>サーバー変数を読む (読めなければ null)。</summary>
        /// <param name="worker">ワーカー要求。</param>
        /// <param name="name">サーバー変数の名前。</param>
        /// <returns>値。無い・読めない場合は null。</returns>
        private static string ReadServerVariable(HttpWorkerRequest worker, string name)
        {
            try
            {
                return worker.GetServerVariable(name);
            }
            catch (Exception)
            {
                return null;
            }
        }

        /// <summary>HttpRequest.PhysicalPath を読む (読めなければ null)。</summary>
        /// <param name="request">現在の HttpRequest。</param>
        /// <returns>物理パス。対応付けできない URL などでは null。</returns>
        private static string ReadRequestPhysicalPath(HttpRequest request)
        {
            try
            {
                // 部分信頼のアプリケーションでは、物理パスの取得にファイル権限の確認が入る。
                // このアセンブリ (完全信頼) の権限で読み取る。値は検査に使うだけで、外へは渡さない。
                new PermissionSet(PermissionState.Unrestricted).Assert();
                return request.PhysicalPath;
            }
            catch (Exception)
            {
                return null;
            }
        }

        // ------------------------------------------------------------------
        // 拒否・記録
        // ------------------------------------------------------------------

        /// <summary>
        /// 要求を HTTP 400 で終了させる。CompleteRequest により、以降の段階
        /// (ハンドラー割り当て = ページのコンパイルを含む) は実行されない。
        /// </summary>
        /// <param name="application">現在の HttpApplication。</param>
        /// <param name="context">現在の HttpContext。</param>
        private static void Deny(HttpApplication application, HttpContext context)
        {
            HttpResponse response = context.Response;
            try { response.ClearContent(); }
            catch (Exception) { }
            try
            {
                response.StatusCode = 400;
                response.StatusDescription = "Bad Request";
            }
            catch (Exception) { }
            try { response.TrySkipIisCustomErrors = true; }   // IIS のエラー ページへ差し替えさせない
            catch (Exception) { }
            try { response.ContentType = "text/plain"; }
            catch (Exception) { }
            try { response.Cache.SetCacheability(HttpCacheability.NoCache); }
            catch (Exception) { }
            try { response.Write("Bad Request"); }
            catch (Exception) { }

            application.CompleteRequest();
        }

        /// <summary>
        /// 検出内容を IIS ログとイベント ログへ記録する (記録の失敗は無視する)。
        /// </summary>
        /// <param name="context">現在の HttpContext。</param>
        /// <param name="settings">設定。</param>
        /// <param name="result">検査結果。</param>
        /// <param name="stage">検出した段階。</param>
        private static void Report(HttpContext context, GuardSettings settings, InspectionResult result, InspectionStage stage)
        {
            if (settings.AppendToIisLog)
            {
                AppendMarkerToIisLog(context, result.RuleId);
            }

            if (!settings.LogToEventLog || eventLogUnavailable) { return; }

            bool writeSummary = false;
            lock (eventLock)
            {
                DateTime now = DateTime.UtcNow;
                if (now - eventWindowStart > TimeSpan.FromHours(1))
                {
                    eventWindowStart = now;
                    eventWindowCount = 0;
                }
                eventWindowCount++;
                if (eventWindowCount > settings.MaxEventsPerHour)
                {
                    // 上限超過の最初の 1 回だけ、要約を書く。
                    if (eventWindowCount != settings.MaxEventsPerHour + 1) { return; }
                    writeSummary = true;
                }
            }

            try
            {
                StringBuilder message = new StringBuilder();
                if (writeSummary)
                {
                    message.Append(ProductInfo.DisplayName).Append(": 1 時間あたりの記録上限 (").Append(settings.MaxEventsPerHour);
                    message.Append(" 件) に達したため、この時間帯の以降の検出はイベント ログへの記録を省略します。");
                    message.Append("IIS ログの '").Append(ProductInfo.IisLogMarker).Append("' を参照してください。");
                }
                else
                {
                    HttpRequest request = context.Request;
                    string rawUrl = "";
                    string clientAddress = "";
                    string method = "";
                    try { rawUrl = request.RawUrl; } catch (Exception) { }
                    try { clientAddress = request.UserHostAddress; } catch (Exception) { }
                    try { method = request.HttpMethod; } catch (Exception) { }

                    message.Append(ProductInfo.DisplayName).Append(" が危険な要求を検出しました (").Append(ProductInfo.CveId).Append(" 対策)。\r\n");
                    message.Append("動作: ").Append(settings.Mode == GuardMode.Block ? "拒否 (HTTP 400)" : "記録のみ (Audit)").Append("\r\n");
                    message.Append("規則: ").Append(result.RuleId).Append("\r\n");
                    message.Append("検出箇所: ").Append(result.Field).Append("\r\n");
                    message.Append("内容: ").Append(result.Detail).Append("\r\n");
                    message.Append("段階: ").Append(stage.ToString()).Append("\r\n");
                    message.Append("クライアント: ").Append(PathInspector.ToLogSafeString(clientAddress, 64)).Append("\r\n");
                    message.Append("メソッド: ").Append(PathInspector.ToLogSafeString(method, 16)).Append("\r\n");
                    message.Append("URL: ").Append(PathInspector.ToLogSafeString(rawUrl, 400)).Append("\r\n");
                    message.Append("アプリケーション: ").Append(PathInspector.ToLogSafeString(ReadApplicationVirtualPath(), 128)).Append("\r\n");
                    message.Append("累計検出数 (このアプリケーション): ").Append(BlockedCount.ToString(CultureInfo.InvariantCulture)).Append("\r\n");
                    message.Append("パッチ ID: ").Append(ProductInfo.PatchId);
                }
                WriteEventLogEntry(message.ToString());
            }
            catch (Exception)
            {
                // ソース未登録や権限不足など。以降は試みない (IIS ログへの記録は続く)。
                eventLogUnavailable = true;
            }
        }

        /// <summary>IIS の W3C ログの cs-uri-query 欄の末尾に、検出の目印を付ける。</summary>
        /// <param name="context">現在の HttpContext。</param>
        /// <param name="ruleId">規則番号。</param>
        private static void AppendMarkerToIisLog(HttpContext context, string ruleId)
        {
            try
            {
                // 部分信頼のアプリケーションでも記録できるよう、このアセンブリの権限で行う。
                new PermissionSet(PermissionState.Unrestricted).Assert();
                context.Response.AppendToLog("+" + ProductInfo.IisLogMarker + ruleId);
            }
            catch (Exception)
            {
                // 記録できなくても、検査・拒否には影響しない。
            }
        }

        /// <summary>イベント ログ (アプリケーション ログ) へ警告を 1 件書く。失敗時は例外を投げる。</summary>
        /// <param name="message">本文。</param>
        private static void WriteEventLogEntry(string message)
        {
            // 部分信頼のアプリケーションでも記録できるよう、このアセンブリの権限で行う。
            new PermissionSet(PermissionState.Unrestricted).Assert();
            EventLog.WriteEntry(EventSourceName, message, EventLogEntryType.Warning, 1000);
        }

        /// <summary>このアプリケーションの仮想パス (例 "/app") を返す。取得できなければ空文字列。</summary>
        private static string ReadApplicationVirtualPath()
        {
            try
            {
                string value = HttpRuntime.AppDomainAppVirtualPath;
                return (value == null) ? "" : value;
            }
            catch (Exception)
            {
                return "";
            }
        }

        // ------------------------------------------------------------------
        // 応答ヘッダーの除去
        // ------------------------------------------------------------------

        /// <summary>
        /// 統合パイプラインで、応答ヘッダー送信直前に呼ばれるコールバックを登録する
        /// (.NET Framework 4.5.2 以降の HttpResponse.AddOnSendingHeaders がある場合)。
        /// 無い場合は PreSendRequestHeaders イベント側で除去する。
        /// </summary>
        /// <param name="context">現在の HttpContext。</param>
        /// <param name="settings">設定。</param>
        private static void RegisterHeaderRemoval(HttpContext context, GuardSettings settings)
        {
            if (!settings.RemoveHeaders) { return; }
            if (!IsIntegratedPipeline()) { return; }     // クラシックでは応答ヘッダーを操作できない
            if (!ResolveHeaderHook()) { return; }        // 古いランタイムは PreSendRequestHeaders 側で除去

            try
            {
                addOnSendingHeadersMethod.Invoke(context.Response, new object[] { headerCallback });
            }
            catch (Exception)
            {
                // ヘッダー送信済みなどで登録できない場合は何もしない。
            }
        }

        /// <summary>
        /// HttpResponse.AddOnSendingHeaders (.NET Framework 4.5.2 以降) が使えるかを 1 回だけ調べる。
        /// 同じソースを .NET Framework 2.0 でもコンパイルできるよう、リフレクションで探す。
        /// </summary>
        /// <returns>使えるなら true。</returns>
        private static bool ResolveHeaderHook()
        {
            if (!headerHookResolved)
            {
                lock (headerHookLock)
                {
                    if (!headerHookResolved)
                    {
                        try
                        {
                            headerCallback = new Action<HttpContext>(RemoveIdentifyingHeaders);
                            addOnSendingHeadersMethod = typeof(HttpResponse).GetMethod(
                                "AddOnSendingHeaders", new Type[] { typeof(Action<HttpContext>) });
                        }
                        catch (Exception)
                        {
                            addOnSendingHeadersMethod = null;
                        }
                        headerHookResolved = true;
                    }
                }
            }
            return addOnSendingHeadersMethod != null;
        }

        /// <summary>
        /// サーバーの素性を示す応答ヘッダーを取り除く。例外は絶対に外へ出さない。
        /// </summary>
        /// <param name="context">対象の HttpContext (null 可)。</param>
        private static void RemoveIdentifyingHeaders(HttpContext context)
        {
            try
            {
                if (context == null) { return; }
                GuardSettings settings = GetSettings();
                if (!settings.RemoveHeaders) { return; }
                if (!IsIntegratedPipeline()) { return; }

                NameValueCollection headers = context.Response.Headers;
                string[] names = settings.HeaderNames;
                for (int i = 0; i < names.Length; i++)
                {
                    headers.Remove(names[i]);
                }
            }
            catch (Exception)
            {
                // クラシック パイプライン (PlatformNotSupportedException) や送信済みの場合など。
            }
        }

        // ------------------------------------------------------------------
        // 設定の取得
        // ------------------------------------------------------------------

        /// <summary>設定を返す (AppDomain ごとに最初の 1 回だけ読み込む)。</summary>
        /// <returns>設定。</returns>
        private static GuardSettings GetSettings()
        {
            GuardSettings settings = cachedSettings;
            if (settings == null)
            {
                lock (settingsLock)
                {
                    settings = cachedSettings;
                    if (settings == null)
                    {
                        try
                        {
                            settings = GuardSettings.Load();
                        }
                        catch (Exception)
                        {
                            settings = new GuardSettings();   // 既定値 (最も安全側)
                        }
                        cachedSettings = settings;
                    }
                }
            }
            return settings;
        }
    }
}
