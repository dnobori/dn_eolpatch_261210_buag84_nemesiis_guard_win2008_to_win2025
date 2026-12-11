// ============================================================================
//  NemesIIS Guard 管理ツール - ScanCommands.cs
//  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
//
//  痕跡の調査 (既に攻撃を受けていないかの確認を助ける)。どちらも「読むだけ」で、何も変更しない。
//
//    scan-logs     ... IIS のログ (W3C 形式) と HTTP.SYS のエラー ログ (HTTPERR) を読み、
//                      CVE-2026-142748 の攻撃で使われる「URL の形」を探す。
//                      判定には、HttpModule 本体と同じ判定ロジック (PathInspector) を使う。
//    scan-compiled ... ASP.NET がページをコンパイルした記録 (Temporary ASP.NET Files の *.compiled) を読み、
//                      不自然なパスのページがコンパイルされた形跡を探す。
//
//  注意: これらは調査の「手がかり」を示すもので、侵害が無いことの証明にはならない
//        (ログは攻撃者が消せるし、ログに残らない経路もありうる)。
//
//  構文は C# 2.0 の範囲のみ。
// ============================================================================
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Xml;

namespace NemesIISGuard
{
    /// <summary>
    /// ログ 1 行 (または *.compiled 1 ファイル) から見つかった痕跡。
    /// データ構造: 場所 (ファイルと行番号)、日時、送信元、状態コード、該当した規則、目印、URL。
    /// </summary>
    internal sealed class ScanFinding
    {
        /// <summary>ファイルのパス。</summary>
        public string FilePath = "";
        /// <summary>行番号 (1 始まり。ファイル単位の痕跡では 0)。</summary>
        public int LineNumber;
        /// <summary>日付と時刻 (ログに書かれていたまま。UTC のことが多い)。</summary>
        public string When = "";
        /// <summary>送信元の IP アドレス。</summary>
        public string ClientAddress = "";
        /// <summary>HTTP 状態コード。</summary>
        public string Status = "";
        /// <summary>該当した規則番号 (例 "NG-C1")。規則に該当しない場合は空文字列。</summary>
        public string RuleId = "";
        /// <summary>補足の目印 (例 "WinSxS", "VB")。カンマ区切り。</summary>
        public string Tags = "";
        /// <summary>URL (画面に安全に表示できる形に変換済み)。</summary>
        public string Url = "";
        /// <summary>本パッチのモジュールが遮断した記録なら true。</summary>
        public bool IsBlockedByGuard;
    }

    /// <summary>
    /// ログの 1 行を解析する処理 (ファイルの読み書きを含まない純粋な関数。自己診断の対象)。
    /// </summary>
    internal static class LogLineAnalyzer
    {
        /// <summary>
        /// "#Fields: date time ..." の行から、欄の名前の並びを取り出す。
        /// </summary>
        /// <param name="line">ログの 1 行。</param>
        /// <returns>欄の名前の配列。#Fields の行でなければ null。</returns>
        public static string[] ParseFieldsDirective(string line)
        {
            const string prefix = "#Fields:";
            if (line == null || !line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) { return null; }
            return line.Substring(prefix.Length).Trim().Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
        }

        /// <summary>欄の名前の並びから、指定の名前の位置を探す。</summary>
        /// <param name="names">欄の名前の配列 (null 可)。</param>
        /// <param name="name">探す名前。</param>
        /// <returns>位置 (0 始まり)。無ければ -1。</returns>
        public static int IndexOfField(string[] names, string name)
        {
            if (names == null) { return -1; }
            for (int i = 0; i < names.Length; i++)
            {
                if (String.Compare(names[i], name, StringComparison.OrdinalIgnoreCase) == 0) { return i; }
            }
            return -1;
        }

        /// <summary>
        /// 空白区切りの行から、指定の位置の欄を取り出す。
        /// </summary>
        /// <param name="line">ログの 1 行。</param>
        /// <param name="index">欄の位置 (0 始まり)。</param>
        /// <returns>欄の値。位置が負、または欄が足りなければ null。</returns>
        public static string FieldAt(string line, int index)
        {
            if (line == null || index < 0) { return null; }
            int position = 0;
            int current = 0;
            while (position < line.Length)
            {
                int end = line.IndexOf(' ', position);
                if (end < 0) { end = line.Length; }
                if (current == index) { return line.Substring(position, end - position); }
                current++;
                position = end + 1;
            }
            return null;
        }

        /// <summary>
        /// 1 バイト = 1 文字として読み込んだ行を、本来の文字列に直す。
        /// まず UTF-8 として解釈し (IIS の既定)、UTF-8 として不正なら、OS の既定のコード ページ
        /// (日本語 Windows では Shift_JIS) として解釈する。
        /// </summary>
        /// <param name="rawLine">ISO-8859-1 として読み込んだ行。</param>
        /// <returns>本来の文字列。</returns>
        public static string DecodeLogLine(string rawLine)
        {
            bool allAscii = true;
            for (int i = 0; i < rawLine.Length; i++)
            {
                if (rawLine[i] > '\u007F') { allAscii = false; break; }
            }
            if (allAscii) { return rawLine; }

            byte[] bytes = new byte[rawLine.Length];
            for (int i = 0; i < rawLine.Length; i++) { bytes[i] = (byte)rawLine[i]; }
            try
            {
                return new UTF8Encoding(false, true).GetString(bytes);
            }
            catch (Exception)
            {
                try { return Encoding.Default.GetString(bytes); }
                catch (Exception) { return rawLine; }
            }
        }

        /// <summary>
        /// 攻撃でよく使われる文字列が含まれていれば、その目印を返す。
        /// </summary>
        /// <param name="decodedPath">デコード済みのパス。</param>
        /// <param name="rawText">デコード前の文字列 (パーセント エンコードの形を見るため。null 可)。</param>
        /// <returns>目印のカンマ区切り (無ければ空文字列)。</returns>
        public static string KeywordTags(string decodedPath, string rawText)
        {
            string lower = (decodedPath == null) ? "" : decodedPath.ToLowerInvariant();
            StringBuilder tags = new StringBuilder();
            // Windows フォルダー内の既定のページ (WinSxS にある ASP.NET 付属の管理ページ) を指す形。
            if (lower.IndexOf("/windows/winsxs/", StringComparison.Ordinal) >= 0
                || lower.IndexOf("\\windows\\winsxs\\", StringComparison.Ordinal) >= 0
                || lower.IndexOf("aspnet_webadmin", StringComparison.Ordinal) >= 0)
            {
                AppendTag(tags, "WinSxS");
            }
            // Visual Basic のコードに見える語句 (URL に含まれるのは不自然)。
            if (lower.IndexOf("shared sub new", StringComparison.Ordinal) >= 0
                || lower.IndexOf("externalsource", StringComparison.Ordinal) >= 0
                || lower.IndexOf("end sub", StringComparison.Ordinal) >= 0)
            {
                AppendTag(tags, "VB");
            }
            // Shift_JIS のバイト列として送られた「引用符」(日本語 Windows では HTTP.SYS が引用符に変換する)。
            if (rawText != null)
            {
                string rawLower = rawText.ToLowerInvariant();
                if (rawLower.IndexOf("%81%67", StringComparison.Ordinal) >= 0 || rawLower.IndexOf("%81%68", StringComparison.Ordinal) >= 0
                    || rawLower.IndexOf("%fa%57", StringComparison.Ordinal) >= 0 || rawLower.IndexOf("%ee%fc", StringComparison.Ordinal) >= 0)
                {
                    AppendTag(tags, "SJIS-quote");
                }
            }
            return tags.ToString();
        }

        private static void AppendTag(StringBuilder tags, string tag)
        {
            if (tags.Length > 0) { tags.Append(','); }
            tags.Append(tag);
        }

        /// <summary>
        /// cs-uri-query 欄から、本パッチのモジュールが付けた目印 ("NemesIISGuard=NG-xx") の規則番号を取り出す。
        /// </summary>
        /// <param name="query">cs-uri-query 欄の値 (null 可)。</param>
        /// <returns>規則番号 (例 "NG-C1")。目印が無ければ null。</returns>
        public static string GuardMarkerRule(string query)
        {
            if (String.IsNullOrEmpty(query)) { return null; }
            int position = query.LastIndexOf(ProductInfo.IisLogMarker, StringComparison.OrdinalIgnoreCase);
            if (position < 0) { return null; }
            int start = position + ProductInfo.IisLogMarker.Length;
            int end = start;
            while (end < query.Length)
            {
                char current = query[end];
                bool allowed = (current >= 'A' && current <= 'Z') || (current >= '0' && current <= '9') || current == '-';
                if (!allowed) { break; }
                end++;
            }
            if (end == start) { return null; }
            return query.Substring(start, end - start);
        }

        /// <summary>
        /// IIS の W3C 形式のログ 1 行分 (cs-uri-stem と cs-uri-query) を調べる。
        /// </summary>
        /// <param name="stem">cs-uri-stem 欄 (IIS がデコードした後のパス。空白は '+' で記録されている)。</param>
        /// <param name="query">cs-uri-query 欄 (無ければ null または "-")。</param>
        /// <param name="status">sc-status 欄 (無ければ null)。</param>
        /// <param name="options">判定方針。</param>
        /// <returns>痕跡があればその内容。無ければ null。</returns>
        public static ScanFinding AnalyzeW3C(string stem, string query, string status, GuardOptions options)
        {
            if (String.IsNullOrEmpty(stem) || stem == "-") { return null; }
            string markerRule = GuardMarkerRule(query);

            // ログでは空白が '+' と記録されるので戻す。念のためパーセント エンコードも 1 回だけ解除する。
            string decoded = PathInspector.DecodeUrlPath(stem.Replace('+', ' '));
            InspectionResult result = PathInspector.InspectVirtualPath(decoded, "cs-uri-stem", options);
            string tags = KeywordTags(decoded, stem);

            if (!result.IsBlocked && tags.Length == 0 && markerRule == null) { return null; }

            ScanFinding finding = new ScanFinding();
            finding.RuleId = result.IsBlocked ? result.RuleId : (markerRule != null ? markerRule : "");
            finding.Tags = tags;
            finding.Url = PathInspector.ToLogSafeString(decoded, 240);
            finding.Status = (status == null) ? "" : status;
            // 「目印があり、かつ状態コードが 400」のものだけを、モジュールが遮断した記録として扱う。
            // (記録のみのモード (Audit) では目印は付くが遮断されないので、要確認として扱う。)
            finding.IsBlockedByGuard = (markerRule != null && status == "400");
            return finding;
        }

        /// <summary>
        /// HTTP.SYS のエラー ログ (HTTPERR) 1 行分の cs-uri 欄 (クライアントが送ってきたままの URL) を調べる。
        /// </summary>
        /// <param name="uri">cs-uri 欄。</param>
        /// <param name="status">sc-status 欄 (無ければ null)。</param>
        /// <param name="options">判定方針。</param>
        /// <returns>痕跡があればその内容。無ければ null。</returns>
        public static ScanFinding AnalyzeRawUri(string uri, string status, GuardOptions options)
        {
            if (String.IsNullOrEmpty(uri) || uri == "-") { return null; }
            InspectionResult result = PathInspector.InspectRawUrl(uri, "cs-uri", false, options);
            string decoded = PathInspector.DecodeUrlPath(PathInspector.ExtractRawPath(uri));
            string tags = KeywordTags(decoded, uri);
            if (!result.IsBlocked && tags.Length == 0) { return null; }

            ScanFinding finding = new ScanFinding();
            finding.RuleId = result.IsBlocked ? result.RuleId : "";
            finding.Tags = tags;
            finding.Url = PathInspector.ToLogSafeString(decoded, 240);
            finding.Status = (status == null) ? "" : status;
            finding.IsBlockedByGuard = false;
            return finding;
        }

        /// <summary>
        /// 解析処理の自己診断 (selftest コマンドから呼ばれる)。
        /// </summary>
        /// <param name="output">結果の出力先。</param>
        /// <returns>失敗した項目の数 (0 なら合格)。</returns>
        public static int SelfTest(TextWriter output)
        {
            int failures = 0;
            GuardOptions options = new GuardOptions();

            string[] fields = ParseFieldsDirective("#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip sc-status");
            failures += Check(output, "fields directive", fields != null && fields.Length == 10);
            failures += Check(output, "field index", IndexOfField(fields, "cs-uri-stem") == 4 && IndexOfField(fields, "x-none") == -1);
            string line = "2026-12-09 01:02:03 10.0.0.1 GET /app/default.aspx id=1 80 - 192.0.2.10 200";
            failures += Check(output, "field at", FieldAt(line, 4) == "/app/default.aspx" && FieldAt(line, 9) == "200" && FieldAt(line, 10) == null);
            failures += Check(output, "not a directive", ParseFieldsDirective(line) == null);

            // 通常の要求は痕跡にならない。
            failures += Check(output, "normal request", AnalyzeW3C("/app/default.aspx", "id=1", "200", options) == null);
            failures += Check(output, "japanese path", AnalyzeW3C("/資料/一覧.aspx", "-", "200", options) == null);
            failures += Check(output, "space as plus", AnalyzeW3C("/docs/my+file.aspx", "-", "200", options) == null);

            // 攻撃の形: ドット 3 つのセグメントで Windows フォルダーへ。
            ScanFinding traversal = AnalyzeW3C("/a/.../.../Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f/default.aspx", "-", "500", options);
            failures += Check(output, "multi-dot traversal", traversal != null && traversal.RuleId == "NG-A1"
                && traversal.Tags.IndexOf("WinSxS", StringComparison.Ordinal) >= 0 && !traversal.IsBlockedByGuard);

            // 攻撃の形: 引用符と行区切り文字。
            // (検査は左から 1 文字ずつ行うので、先に現れる文字の規則番号になる。
            //  引用符が先にあれば NG-C2、行区切り文字が先にあれば NG-C1。)
            ScanFinding injection = AnalyzeW3C("/:\u201D,1)\u2028Shared+Sub+New/x.aspx", "-", "500", options);
            failures += Check(output, "quote before line terminator", injection != null && injection.RuleId == "NG-C2"
                && injection.Tags.IndexOf("VB", StringComparison.Ordinal) >= 0);
            ScanFinding terminator = AnalyzeW3C("/a\u2028Shared+Sub+New/x.aspx", "-", "500", options);
            failures += Check(output, "line terminator", terminator != null && terminator.RuleId == "NG-C1"
                && terminator.Tags.IndexOf("VB", StringComparison.Ordinal) >= 0);
            // 引用符の検査を無効にしても、行区切り文字は必ず検出される (NG-C1 は無効にできない)。
            GuardOptions relaxed = new GuardOptions();
            relaxed.BlockUnicodeQuotes = false;
            relaxed.BlockAsciiQuote = false;
            ScanFinding always = AnalyzeW3C("/:\u201D,1)\u2028Shared+Sub+New/x.aspx", "-", "500", relaxed);
            failures += Check(output, "line terminator is always detected", always != null && always.RuleId == "NG-C1");
            ScanFinding quote = AnalyzeW3C("/a\u201Db/x.aspx", "-", "404", options);
            failures += Check(output, "unicode quote", quote != null && quote.RuleId == "NG-C2");

            // モジュールが遮断した記録 (目印 + 400)。
            ScanFinding blocked = AnalyzeW3C("/a/.../x.aspx", "+NemesIISGuard=NG-A1", "400", options);
            failures += Check(output, "blocked by guard", blocked != null && blocked.IsBlockedByGuard && blocked.RuleId == "NG-A1");
            // 記録のみのモード (目印はあるが 400 ではない) は要確認。
            ScanFinding audited = AnalyzeW3C("/a/.../x.aspx", "q=1+NemesIISGuard=NG-A1", "200", options);
            failures += Check(output, "audit mode record", audited != null && !audited.IsBlockedByGuard);
            failures += Check(output, "marker rule", GuardMarkerRule("x=1+NemesIISGuard=NG-B3") == "NG-B3" && GuardMarkerRule("x=1") == null);

            // HTTPERR (生の URL)。
            failures += Check(output, "raw uri normal", AnalyzeRawUri("/app/default.aspx?x=%E2%80%A8", "400", options) == null);
            ScanFinding raw = AnalyzeRawUri("/x%E2%80%A8y/default.aspx?q=1", "400", options);
            failures += Check(output, "raw uri line terminator", raw != null && raw.RuleId == "NG-C1");
            ScanFinding sjis = AnalyzeRawUri("/x%81%68y/default.aspx", "400", options);
            failures += Check(output, "raw uri sjis quote", sjis != null && sjis.Tags.IndexOf("SJIS-quote", StringComparison.Ordinal) >= 0);

            // 行の文字コードの判定。
            failures += Check(output, "decode ascii", DecodeLogLine("abc /x 200") == "abc /x 200");
            failures += Check(output, "decode utf8", DecodeLogLine("/\u00E2\u0080\u00A8x") == "/\u2028x");
            return failures;
        }

        private static int Check(TextWriter output, string name, bool condition)
        {
            if (condition) { return 0; }
            output.WriteLine("  FAILED: log analyzer: " + name);
            return 1;
        }
    }

    /// <summary>scan-logs / scan-compiled コマンド。</summary>
    internal static class ScanCommands
    {
        /// <summary>ログ調査の既定の開始日 (これより古いログは既定では調べない)。</summary>
        public const string DefaultSince = "2026-11-01";

        /// <summary>1 回の調査の集計。</summary>
        private sealed class ScanTotals
        {
            public int FilesScanned;
            public int FilesSkippedOld;
            public int FilesUnreadable;
            public long LinesScanned;
            public int BlockedByGuard;
            public int Suspicious;
            public Dictionary<string, int> BlockedByRule = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            public List<ScanFinding> SuspiciousSamples = new List<ScanFinding>();
            public List<ScanFinding> BlockedSamples = new List<ScanFinding>();
        }

        // ------------------------------------------------------------------
        // scan-logs
        // ------------------------------------------------------------------

        /// <summary>
        /// IIS のログと HTTPERR ログから、攻撃の痕跡を探す。
        /// </summary>
        /// <param name="args">args[1] 以降: ログのファイルまたはフォルダー (省略時は IIS の設定から自動で決める)、
        /// --since yyyy-MM-dd (この日以降を調べる)、--all (すべて調べる)、--max-report 件数。</param>
        /// <returns>終了コード (0 = 未遮断の痕跡なし / 3 = 未遮断の痕跡あり / 1 = エラー / 2 = 使い方の誤り)。</returns>
        public static int ScanLogs(string[] args)
        {
            bool scanAll = ToolEnvironment.HasFlag(args, 1, "--all");
            string sinceText = ToolEnvironment.OptionValue(args, 1, "--since");
            if (sinceText == null) { sinceText = DefaultSince; }
            DateTime since = DateTime.MinValue;
            if (!scanAll && !DateTime.TryParseExact(sinceText, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out since))
            {
                Report.Error("--since の日付は yyyy-MM-dd の形で指定してください (例 --since 2026-11-01)。");
                return 2;
            }
            int maxReport = 30;
            string maxText = ToolEnvironment.OptionValue(args, 1, "--max-report");
            if (maxText != null && (!Int32.TryParse(maxText, NumberStyles.Integer, CultureInfo.InvariantCulture, out maxReport) || maxReport < 0))
            {
                Report.Error("--max-report には 0 以上の数を指定してください。");
                return 2;
            }

            List<string> targets = CollectPathArguments(args, 1, new string[] { "--since", "--max-report" });
            bool automatic = (targets.Count == 0);
            if (automatic) { targets = DefaultLogDirectories(); }

            Report.Section("IIS ログの調査 (CVE-2026-142748 の攻撃で使われる URL の形を探します)");
            Console.WriteLine("  対象期間: " + (scanAll ? "すべて" : sinceText + " 以降 (変更するには --since yyyy-MM-dd、すべて調べるには --all)"));
            Console.WriteLine("  対象の場所" + (automatic ? " (IIS の設定から自動で決定)" : "") + ":");
            for (int i = 0; i < targets.Count; i++) { Console.WriteLine("    " + targets[i]); }

            List<string> files = new List<string>();
            for (int i = 0; i < targets.Count; i++)
            {
                if (File.Exists(targets[i])) { files.Add(targets[i]); }
                else if (Directory.Exists(targets[i])) { CollectFiles(targets[i], "*.log", files, 0); }
                else if (!automatic) { Report.Warn("見つかりません: " + targets[i]); }
            }
            if (files.Count == 0)
            {
                Report.Warn("調べるログ ファイルが見つかりませんでした。ログの場所を引数で指定してください。");
                Report.Detail("例: scan-logs D:\\IISLogs");
                return 1;
            }

            ScanTotals totals = new ScanTotals();
            GuardOptions options = new GuardOptions();
            string sinceDate = scanAll ? "" : sinceText;
            for (int i = 0; i < files.Count; i++)
            {
                try
                {
                    if (!scanAll && File.GetLastWriteTime(files[i]) < since)
                    {
                        totals.FilesSkippedOld++;
                        continue;
                    }
                    ScanLogFile(files[i], sinceDate, options, totals, maxReport);
                    totals.FilesScanned++;
                }
                catch (Exception error)
                {
                    totals.FilesUnreadable++;
                    Report.Warn("読み取れません: " + files[i] + " : " + error.Message);
                }
            }

            // ---- 結果 ----
            Report.Section("調査結果");
            Console.WriteLine("  調べたファイル: " + totals.FilesScanned + " / 期間外で省いたファイル: " + totals.FilesSkippedOld
                + " / 読めなかったファイル: " + totals.FilesUnreadable + " / 調べた行: " + totals.LinesScanned);
            Console.WriteLine("  NemesIIS Guard が遮断した記録: " + totals.BlockedByGuard + " 件");
            foreach (KeyValuePair<string, int> pair in totals.BlockedByRule)
            {
                Console.WriteLine("    " + pair.Key + " : " + pair.Value + " 件");
            }
            PrintSamples("遮断した記録の例", totals.BlockedSamples, Math.Min(maxReport, 5));
            Console.WriteLine("  要確認 (遮断の記録が無い、攻撃の形の要求): " + totals.Suspicious + " 件");
            PrintSamples("要確認の記録", totals.SuspiciousSamples, maxReport);

            Console.WriteLine();
            if (totals.Suspicious == 0)
            {
                Report.Ok("要確認の記録は見つかりませんでした。");
                if (totals.BlockedByGuard > 0)
                {
                    Report.Info("攻撃とみられる要求が届いていますが、NemesIIS Guard が遮断しています。");
                }
                Report.Info("これは侵害が無いことの証明ではありません (ログは消されることがあり、ログに残らない経路もありえます)。");
                return 0;
            }
            Report.Warn("要確認の記録が " + totals.Suspicious + " 件あります。");
            Report.Detail("本パッチの導入前の日時の記録であれば、攻撃が成立していた可能性があります。");
            Report.Detail("状態コードは当てになりません (攻撃が成立した場合でも 500 や 404 が記録されることがあります)。");
            Report.Detail("README の「既に攻撃を受けていないかを確認する」に沿って、サーバーの調査を行ってください。");
            return 3;
        }

        /// <summary>
        /// 引数の並びから、オプション以外のもの (ファイルやフォルダーのパス) を取り出す。
        /// </summary>
        /// <param name="args">コマンド ライン引数。</param>
        /// <param name="startIndex">調べ始める位置。</param>
        /// <param name="optionsWithValue">値を伴うオプションの名前 (その次の引数は読み飛ばす)。</param>
        /// <returns>パスの一覧 (環境変数は展開済み)。</returns>
        private static List<string> CollectPathArguments(string[] args, int startIndex, string[] optionsWithValue)
        {
            List<string> result = new List<string>();
            for (int i = startIndex; i < args.Length; i++)
            {
                bool takesValue = false;
                for (int k = 0; k < optionsWithValue.Length; k++)
                {
                    if (String.Compare(args[i], optionsWithValue[k], StringComparison.OrdinalIgnoreCase) == 0) { takesValue = true; }
                }
                if (takesValue) { i++; continue; }
                if (args[i].StartsWith("--", StringComparison.Ordinal)) { continue; }
                result.Add(ToolEnvironment.ExpandPath(args[i]));
            }
            return result;
        }

        /// <summary>
        /// 既定で調べるログ フォルダーの一覧を作る。
        /// IIS の設定に書かれたログ フォルダー、IIS の既定のログ フォルダー、HTTP.SYS のエラー ログのフォルダー。
        /// </summary>
        /// <returns>フォルダーの一覧 (重複なし)。</returns>
        private static List<string> DefaultLogDirectories()
        {
            List<string> result = new List<string>();
            try
            {
                IisConfigSnapshot snapshot = IisConfigReader.Load();
                if (snapshot != null)
                {
                    for (int i = 0; i < snapshot.LogDirectories.Count; i++) { IisConfigReader.AddDirectory(result, snapshot.LogDirectories[i]); }
                }
            }
            catch (Exception)
            {
                // IIS の設定を読めない場合は、既定の場所だけを調べる。
            }
            IisConfigReader.AddDirectory(result, "%SystemDrive%\\inetpub\\logs\\LogFiles");

            // HTTP.SYS のエラー ログ。場所はレジストリで変更されていることがある。
            string errorLogRoot = null;
            try
            {
                errorLogRoot = Microsoft.Win32.Registry.GetValue(
                    "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters", "ErrorLoggingDir", null) as string;
            }
            catch (Exception)
            {
                errorLogRoot = null;
            }
            if (!String.IsNullOrEmpty(errorLogRoot))
            {
                IisConfigReader.AddDirectory(result, Path.Combine(ToolEnvironment.ExpandPath(errorLogRoot), "HTTPERR"));
            }
            IisConfigReader.AddDirectory(result, ToolEnvironment.Combine(ToolEnvironment.WindowsDirectory(), "System32", "LogFiles", "HTTPERR"));
            return result;
        }

        /// <summary>
        /// フォルダーの中から、パターンに合うファイルを再帰的に集める (読めないフォルダーは飛ばす)。
        /// </summary>
        /// <param name="directory">フォルダー。</param>
        /// <param name="pattern">ファイル名のパターン (例 "*.log")。</param>
        /// <param name="files">見つかったファイルを追加する一覧。</param>
        /// <param name="depth">現在の深さ (深すぎる階層へは進まない)。</param>
        private static void CollectFiles(string directory, string pattern, List<string> files, int depth)
        {
            if (depth > 12) { return; }
            try
            {
                files.AddRange(Directory.GetFiles(directory, pattern));
            }
            catch (Exception)
            {
                return;
            }
            string[] children;
            try { children = Directory.GetDirectories(directory); }
            catch (Exception) { return; }
            for (int i = 0; i < children.Length; i++)
            {
                CollectFiles(children[i], pattern, files, depth + 1);
            }
        }

        /// <summary>
        /// ログ ファイル 1 つを調べる。
        /// </summary>
        /// <param name="path">ファイルのパス。</param>
        /// <param name="sinceDate">この日付 (yyyy-MM-dd) より前の行は調べない。空文字列ならすべて調べる。</param>
        /// <param name="options">判定方針。</param>
        /// <param name="totals">集計の加算先。</param>
        /// <param name="maxSamples">例として保持する件数の上限。</param>
        private static void ScanLogFile(string path, string sinceDate, GuardOptions options, ScanTotals totals, int maxSamples)
        {
            // IIS が書き込み中のファイルも読めるように、共有を許して開く。
            // 文字コードは行ごとに判定するので、まず 1 バイト = 1 文字 (ISO-8859-1) として読む。
            FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            try
            {
                StreamReader reader = new StreamReader(stream, Encoding.GetEncoding(28591), false, 65536);
                string[] fieldNames = null;
                int stemIndex = -1, queryIndex = -1, statusIndex = -1, dateIndex = -1, timeIndex = -1, clientIndex = -1, rawUriIndex = -1;
                int lineNumber = 0;
                string rawLine;
                while ((rawLine = reader.ReadLine()) != null)
                {
                    lineNumber++;
                    if (rawLine.Length == 0) { continue; }
                    if (rawLine[0] == '#')
                    {
                        string[] parsed = LogLineAnalyzer.ParseFieldsDirective(rawLine);
                        if (parsed != null)
                        {
                            fieldNames = parsed;
                            stemIndex = LogLineAnalyzer.IndexOfField(fieldNames, "cs-uri-stem");
                            queryIndex = LogLineAnalyzer.IndexOfField(fieldNames, "cs-uri-query");
                            statusIndex = LogLineAnalyzer.IndexOfField(fieldNames, "sc-status");
                            dateIndex = LogLineAnalyzer.IndexOfField(fieldNames, "date");
                            timeIndex = LogLineAnalyzer.IndexOfField(fieldNames, "time");
                            clientIndex = LogLineAnalyzer.IndexOfField(fieldNames, "c-ip");
                            rawUriIndex = LogLineAnalyzer.IndexOfField(fieldNames, "cs-uri");
                        }
                        continue;
                    }
                    totals.LinesScanned++;
                    string line = LogLineAnalyzer.DecodeLogLine(rawLine);

                    string date = LogLineAnalyzer.FieldAt(line, dateIndex);
                    if (sinceDate.Length > 0 && date != null && date.Length == 10
                        && String.CompareOrdinal(date, sinceDate) < 0)
                    {
                        continue;
                    }

                    ScanFinding finding = null;
                    string status = LogLineAnalyzer.FieldAt(line, statusIndex);
                    if (stemIndex >= 0)
                    {
                        finding = LogLineAnalyzer.AnalyzeW3C(LogLineAnalyzer.FieldAt(line, stemIndex),
                            LogLineAnalyzer.FieldAt(line, queryIndex), status, options);
                    }
                    else if (rawUriIndex >= 0)
                    {
                        finding = LogLineAnalyzer.AnalyzeRawUri(LogLineAnalyzer.FieldAt(line, rawUriIndex), status, options);
                    }
                    else if (fieldNames == null)
                    {
                        // #Fields の無い形式 (NCSA 形式など): '/' で始まる欄を URL とみなして調べる。
                        finding = AnalyzeUnknownFormat(line, options);
                    }
                    if (finding == null) { continue; }

                    finding.FilePath = path;
                    finding.LineNumber = lineNumber;
                    string time = LogLineAnalyzer.FieldAt(line, timeIndex);
                    finding.When = ((date == null) ? "" : date) + ((time == null) ? "" : " " + time);
                    string client = LogLineAnalyzer.FieldAt(line, clientIndex);
                    finding.ClientAddress = (client == null) ? "" : client;

                    if (finding.IsBlockedByGuard)
                    {
                        totals.BlockedByGuard++;
                        int count;
                        totals.BlockedByRule.TryGetValue(finding.RuleId, out count);
                        totals.BlockedByRule[finding.RuleId] = count + 1;
                        if (totals.BlockedSamples.Count < Math.Min(maxSamples, 5)) { totals.BlockedSamples.Add(finding); }
                    }
                    else
                    {
                        totals.Suspicious++;
                        if (totals.SuspiciousSamples.Count < maxSamples) { totals.SuspiciousSamples.Add(finding); }
                    }
                }
            }
            finally
            {
                stream.Close();
            }
        }

        /// <summary>#Fields の無い形式の行を調べる ('/' で始まる欄を URL とみなす)。</summary>
        private static ScanFinding AnalyzeUnknownFormat(string line, GuardOptions options)
        {
            string[] tokens = line.Split(' ');
            for (int i = 0; i < tokens.Length; i++)
            {
                if (tokens[i].Length < 2 || tokens[i][0] != '/') { continue; }
                ScanFinding finding = LogLineAnalyzer.AnalyzeRawUri(tokens[i], null, options);
                if (finding != null) { return finding; }
            }
            return null;
        }

        /// <summary>見つかった記録の例を表示する。</summary>
        /// <param name="title">見出し。</param>
        /// <param name="samples">表示する記録。</param>
        /// <param name="limit">表示する件数の上限。</param>
        private static void PrintSamples(string title, List<ScanFinding> samples, int limit)
        {
            if (samples.Count == 0 || limit <= 0) { return; }
            int count = Math.Min(samples.Count, limit);
            Console.WriteLine("  -- " + title + " (先頭 " + count + " 件) --");
            for (int i = 0; i < count; i++)
            {
                ScanFinding finding = samples[i];
                Console.WriteLine("  [" + (i + 1) + "] " + finding.FilePath
                    + (finding.LineNumber > 0 ? " (" + finding.LineNumber + " 行目)" : ""));
                Console.WriteLine("      日時=" + Dash(finding.When) + "  送信元=" + Dash(finding.ClientAddress)
                    + "  状態=" + Dash(finding.Status) + "  規則=" + Dash(finding.RuleId) + "  目印=" + Dash(finding.Tags));
                Console.WriteLine("      URL=" + finding.Url);
            }
        }

        private static string Dash(string value)
        {
            return String.IsNullOrEmpty(value) ? "-" : value;
        }

        // ------------------------------------------------------------------
        // scan-compiled
        // ------------------------------------------------------------------

        /// <summary>
        /// ASP.NET のコンパイル記録 (Temporary ASP.NET Files の *.compiled) から、
        /// 不自然なパスのページがコンパイルされた形跡を探す。
        /// </summary>
        /// <param name="args">args[1] 以降: 調べるフォルダー (省略時は既定の Temporary ASP.NET Files 4 か所)、--max-report 件数。</param>
        /// <returns>終了コード (0 = 形跡なし / 3 = 形跡あり / 2 = 使い方の誤り)。</returns>
        public static int ScanCompiled(string[] args)
        {
            int maxReport = 30;
            string maxText = ToolEnvironment.OptionValue(args, 1, "--max-report");
            if (maxText != null && (!Int32.TryParse(maxText, NumberStyles.Integer, CultureInfo.InvariantCulture, out maxReport) || maxReport < 0))
            {
                Report.Error("--max-report には 0 以上の数を指定してください。");
                return 2;
            }
            List<string> targets = CollectPathArguments(args, 1, new string[] { "--max-report" });
            bool automatic = (targets.Count == 0);
            if (automatic) { targets.AddRange(ToolEnvironment.TemporaryAspNetDirectories()); }

            Report.Section("ASP.NET のコンパイル記録の調査 (不自然なパスのページがコンパイルされていないかを探します)");
            List<string> files = new List<string>();
            for (int i = 0; i < targets.Count; i++)
            {
                bool exists = Directory.Exists(targets[i]);
                Console.WriteLine("  " + (exists ? "[調査]   " : "[なし]   ") + targets[i]);
                if (exists) { CollectFiles(targets[i], "*.compiled", files, 0); }
            }
            if (automatic)
            {
                Report.Info("アプリケーションで tempDirectory を変更している場合は、そのフォルダーを引数で指定してください。");
            }

            GuardOptions options = new GuardOptions();
            List<ScanFinding> findings = new List<ScanFinding>();
            int unreadable = 0;
            for (int i = 0; i < files.Count; i++)
            {
                try
                {
                    ScanFinding finding = InspectCompiledFile(files[i], options);
                    if (finding != null) { findings.Add(finding); }
                }
                catch (Exception)
                {
                    unreadable++;
                }
            }

            Report.Section("調査結果");
            Console.WriteLine("  調べた記録 (*.compiled): " + files.Count + " 件 / 読めなかった記録: " + unreadable + " 件");
            Console.WriteLine("  不自然なパスの記録: " + findings.Count + " 件");
            PrintSamples("不自然なパスの記録", findings, maxReport);
            Console.WriteLine();
            if (findings.Count == 0)
            {
                Report.Ok("不自然なパスのページがコンパイルされた形跡は見つかりませんでした。");
                Report.Info("コンパイル記録はアプリケーションの更新や手動の削除で消えるため、形跡が無いことの証明にはなりません。");
                return 0;
            }
            Report.Warn("不自然なパスのページがコンパイルされた形跡が " + findings.Count + " 件あります。");
            Report.Detail("攻撃が成立し、サーバー上でコードが実行された可能性があります。");
            Report.Detail("README の「既に攻撃を受けていないかを確認する」に沿って、サーバーの調査を行ってください。");
            return 3;
        }

        /// <summary>
        /// *.compiled ファイル 1 つを調べる。
        /// このファイルは XML で、&lt;preserve virtualPath="..."&gt; にコンパイルしたページの仮想パスが、
        /// &lt;filedeps&gt;&lt;filedep name="..."/&gt; に依存するファイルの仮想パスが記録されている。
        /// </summary>
        /// <param name="path">ファイルのパス。</param>
        /// <param name="options">判定方針。</param>
        /// <returns>不自然なパスがあればその内容。無ければ null。</returns>
        private static ScanFinding InspectCompiledFile(string path, GuardOptions options)
        {
            FileInfo info = new FileInfo(path);
            if (info.Length > 4 * 1024 * 1024) { return null; }   // 通常は数百バイト。大きすぎるものは対象外
            XmlDocument document = IisConfigReader.LoadXmlShared(path);
            XmlElement root = document.DocumentElement;
            if (root == null) { return null; }

            List<string> candidates = new List<string>();
            if (root.HasAttribute("virtualPath")) { candidates.Add(root.GetAttribute("virtualPath")); }
            XmlNodeList dependencies = root.SelectNodes("filedeps/filedep");
            foreach (XmlNode node in dependencies)
            {
                XmlElement element = node as XmlElement;
                if (element != null && element.HasAttribute("name")) { candidates.Add(element.GetAttribute("name")); }
            }

            for (int i = 0; i < candidates.Count; i++)
            {
                InspectionResult result = PathInspector.InspectVirtualPath(candidates[i], "virtualPath", options);
                string tags = LogLineAnalyzer.KeywordTags(candidates[i], null);
                if (!result.IsBlocked && tags.Length == 0) { continue; }
                ScanFinding finding = new ScanFinding();
                finding.FilePath = path;
                finding.LineNumber = 0;
                finding.When = info.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " (ファイルの更新日時)";
                finding.RuleId = result.IsBlocked ? result.RuleId : "";
                finding.Tags = tags;
                finding.Url = PathInspector.ToLogSafeString(candidates[i], 240);
                return finding;
            }
            return null;
        }
    }
}
