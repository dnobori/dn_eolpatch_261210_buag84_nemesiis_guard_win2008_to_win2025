// ============================================================================
//  NemesIIS Guard - PathInspector.cs
//  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
//
//  CVE-2026-142748 ("NemesIIS") 用 仮想パッチの「判定ロジック」本体。
//
//  このファイルは System.Web に依存しない純粋な文字列判定だけを収める。
//  次の 2 か所から同じコードを使う:
//    - HttpModule 本体 (GuardModule.cs)        ... 実際の要求を検査する
//    - 管理ツール (selftest / scan-logs など)  ... 自己診断と、ログの痕跡調査
//
//  重要: C# 2.0 の構文だけで書いてある (.NET Framework 2.0 付属の csc.exe で
//        コンパイルできるようにするため)。var / ラムダ式 / LINQ / 自動実装プロパティ /
//        オブジェクト初期化子 / 拡張メソッド / 省略可能引数 は使わないこと。
// ============================================================================
using System;
using System.Text;

namespace NemesIISGuard
{
    /// <summary>
    /// 判定方針 (どの規則を有効にするか)。既定値はすべて「最も安全側」。
    /// データ構造: 単純な真偽値の集まり。GuardModule が appSettings から読み込んで作る。
    /// 注意: 規則 NG-C1 (行区切り文字・制御文字の拒否) は攻撃の成立に不可欠な文字を止める
    ///       中核の規則であり、無効にする設定は用意していない。
    /// </summary>
    public sealed class GuardOptions
    {
        /// <summary>Unicode の引用符 (U+201C, U+201D, U+FF02) をパスで拒否するか。既定 true。
        /// VB コンパイラはこれらを ASCII の " と同じ「文字列の区切り」として扱う。</summary>
        public bool BlockUnicodeQuotes = true;

        /// <summary>ASCII の二重引用符 (") をパスで拒否するか。既定 true。</summary>
        public bool BlockAsciiQuote = true;

        /// <summary>パス部分に現れる '?' を拒否するか。既定 true。
        /// cookieless 書き換えの不具合 (クエリの一部がパスへ混入する) の決定的な痕跡。</summary>
        public bool BlockQuestionMarkInPath = true;

        /// <summary>IIS が正規化した後のパスに残る '\' を拒否するか。既定 true。</summary>
        public bool BlockBackslashInPath = true;

        /// <summary>ドットと空白だけで出来たセグメント (".", "..", "...", ".. " など) を拒否するか。既定 true。</summary>
        public bool BlockDotSegments = true;

        /// <summary>仮想パス中の ':' を拒否するか。既定 false (物理パス側の検査で足りるため)。</summary>
        public bool BlockColonInVirtualPath = false;

        /// <summary>物理パスの厳格検査 (禁止文字・ドライブ指定以外の ':'・末尾のドット/空白) を行うか。既定 true。</summary>
        public bool StrictPhysicalPath = true;

        /// <summary>アプリケーションが relaxedUrlToFileSystemMapping=true の場合 true。
        /// この場合 ASP.NET 自身が「ファイル名として不正な URL」を許す設定になっているので、
        /// 物理パスの厳格検査 (StrictPhysicalPath) は行わない。
        /// (ドットだけのセグメントと行区切り文字は、この場合も引き続き拒否する。)</summary>
        public bool RelaxedMapping = false;

        /// <summary>cookieless トークン (/(S(...))/ 等) を含む URL を一律に拒否するか。既定 false。
        /// cookieless セッション / cookieless フォーム認証を使っていないサーバーでは true を推奨。</summary>
        public bool DenyCookielessUrls = false;
    }

    /// <summary>
    /// 1 回の検査の結果。
    /// データ構造: IsBlocked (拒否すべきか) / RuleId (規則番号) / Field (どの値で検出したか) / Detail (補足)。
    /// 一度作ったら変更できない (不変オブジェクト)。
    /// </summary>
    public sealed class InspectionResult
    {
        private readonly bool isBlocked;
        private readonly string ruleId;
        private readonly string field;
        private readonly string detail;

        /// <summary>「問題なし」を表す共有インスタンス。</summary>
        public static readonly InspectionResult Allowed = new InspectionResult(false, "", "", "");

        private InspectionResult(bool isBlocked, string ruleId, string field, string detail)
        {
            this.isBlocked = isBlocked;
            this.ruleId = ruleId;
            this.field = field;
            this.detail = detail;
        }

        /// <summary>拒否結果を作る。</summary>
        /// <param name="ruleId">規則番号 (例 "NG-C1")。</param>
        /// <param name="field">検出した値の名前 (例 "FilePath")。</param>
        /// <param name="detail">補足説明 (ログ用。英数字のみ)。</param>
        /// <returns>IsBlocked=true の結果。</returns>
        public static InspectionResult Block(string ruleId, string field, string detail)
        {
            return new InspectionResult(true, ruleId, field, detail);
        }

        /// <summary>拒否すべきなら true。</summary>
        public bool IsBlocked { get { return this.isBlocked; } }

        /// <summary>規則番号。</summary>
        public string RuleId { get { return this.ruleId; } }

        /// <summary>検出した値の名前。</summary>
        public string Field { get { return this.field; } }

        /// <summary>補足説明。</summary>
        public string Detail { get { return this.detail; } }
    }

    /// <summary>
    /// パス文字列の検査を行う静的クラス。どのメソッドも例外を投げない (入力が null でも安全)。
    ///
    /// 規則番号の一覧:
    ///   NG-C1 : 改行として働く文字 / 制御文字 (CR, LF, U+0085, U+2028, U+2029, 0x00-0x1F, 0x7F)
    ///           → 生成ソースの #ExternalSource / #line 行を途中で切り、新しい行を作れてしまう。
    ///             どの言語 (VB / C# / JScript) への注入にも必要な文字。無効化できない中核の規則。
    ///   NG-C2 : 文字列の区切りとして働く引用符 (", U+201C, U+201D, U+FF02)
    ///   NG-A1 : 仮想パス中の「ドットと空白だけのセグメント」("...", ".. " など)
    ///   NG-A2 : 物理パス中の「ドットと空白だけのセグメント」
    ///   NG-A3 : 物理パス中の「末尾がドット/空白のセグメント」(Windows が黙って削る = 別名になる)
    ///   NG-B1 : パス部分の '?' (cookieless 書き換えの不具合でクエリがパスへ混入した痕跡)
    ///   NG-B2 : 正規化後パスの '\'
    ///   NG-B3 : cookieless トークン付き URL でのドット セグメント (書き換え不具合の引き金)
    ///   NG-B4 : cookieless トークン付き URL (設定で一律拒否にした場合)
    ///   NG-P1 : 物理パス中の Windows 禁止文字
    ///   NG-P2 : 物理パス中のドライブ指定以外の ':'
    ///   NG-V1 : 仮想パス中の ':' (設定で有効にした場合)
    ///   (NG-X0 / NG-X1 は HttpModule 側 (GuardModule.cs) で使う: 内部エラー / 値の取得失敗)
    /// </summary>
    public static class PathInspector
    {
        /// <summary>この判定ロジックの版。</summary>
        public const string LogicVersion = "1.0.0";

        // ------------------------------------------------------------------
        // 文字の分類
        // ------------------------------------------------------------------

        /// <summary>
        /// コンパイラが「行の終わり」とみなす文字、または URL パスに現れるはずのない制御文字か。
        /// VB: CR, LF, U+2028, U+2029 / C#: 加えて U+0085 / JScript: CR, LF, U+2028, U+2029。
        /// </summary>
        /// <param name="value">調べる文字。</param>
        /// <returns>該当すれば true。</returns>
        public static bool IsLineTerminatorOrControl(char value)
        {
            if (value < '\u0020') { return true; }      // C0 制御文字 (CR, LF, TAB, NUL を含む)
            if (value == '\u007F') { return true; }     // DEL
            if (value == '\u0085') { return true; }     // NEL (C# の改行)
            if (value == '\u2028') { return true; }     // LINE SEPARATOR
            if (value == '\u2029') { return true; }     // PARAGRAPH SEPARATOR
            return false;
        }

        /// <summary>VB コンパイラが二重引用符と同じに扱う Unicode 文字か。</summary>
        /// <param name="value">調べる文字。</param>
        /// <returns>U+201C / U+201D / U+FF02 なら true。</returns>
        public static bool IsUnicodeQuote(char value)
        {
            return value == '\u201C' || value == '\u201D' || value == '\uFF02';
        }

        /// <summary>Windows のファイル名に使えない文字か (':' と区切り文字は別扱い)。</summary>
        /// <param name="value">調べる文字。</param>
        /// <returns>該当すれば true。</returns>
        private static bool IsInvalidFileNameCharacter(char value)
        {
            return value == '<' || value == '>' || value == '|' || value == '"' || value == '*' || value == '?';
        }

        /// <summary>パスの区切り文字 ('/' または '\') か。</summary>
        private static bool IsSeparator(char value)
        {
            return value == '/' || value == '\\';
        }

        private static bool IsAsciiLetter(char value)
        {
            return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z');
        }

        private static bool IsAsciiLetterOrDigit(char value)
        {
            return IsAsciiLetter(value) || (value >= '0' && value <= '9');
        }

        /// <summary>文字を "U+XXXX" 形式で表す (ログ用)。</summary>
        private static string DescribeCharacter(char value)
        {
            return "U+" + ((int)value).ToString("X4");
        }

        // ------------------------------------------------------------------
        // 仮想パス (URL のパス部分) の検査
        // ------------------------------------------------------------------

        /// <summary>
        /// 仮想パス (IIS / ASP.NET が保持する URL パス。UriPath, FilePath, PathInfo など) を検査する。
        /// ここへ渡す値は「HTTP.SYS と IIS がデコード・正規化した後」の文字列であること。
        /// (正規化後の値に "." や ".." のセグメントが残ることは、正当な要求では起こらない。)
        /// </summary>
        /// <param name="value">検査する文字列 (null 可)。</param>
        /// <param name="field">値の名前 (ログ用)。</param>
        /// <param name="options">判定方針 (null なら既定値)。</param>
        /// <returns>検査結果。問題なければ InspectionResult.Allowed。</returns>
        public static InspectionResult InspectVirtualPath(string value, string field, GuardOptions options)
        {
            if (value == null || value.Length == 0) { return InspectionResult.Allowed; }
            if (options == null) { options = new GuardOptions(); }

            int segmentLength = 0;          // 現在のセグメントの文字数
            bool segmentHasOther = false;   // セグメントにドット・空白以外の文字があるか

            // i == value.Length のときは番兵 (最後のセグメントを閉じるための仮の区切り)。
            for (int i = 0; i <= value.Length; i++)
            {
                bool atEnd = (i == value.Length);
                char current = atEnd ? '/' : value[i];

                if (!atEnd)
                {
                    if (IsLineTerminatorOrControl(current))
                    {
                        return InspectionResult.Block("NG-C1", field, "line terminator/control " + DescribeCharacter(current));
                    }
                    if (options.BlockUnicodeQuotes && IsUnicodeQuote(current))
                    {
                        return InspectionResult.Block("NG-C2", field, "unicode quote " + DescribeCharacter(current));
                    }
                    if (options.BlockAsciiQuote && current == '"')
                    {
                        return InspectionResult.Block("NG-C2", field, "ascii quote");
                    }
                    if (options.BlockQuestionMarkInPath && current == '?')
                    {
                        return InspectionResult.Block("NG-B1", field, "question mark inside path");
                    }
                    if (options.BlockBackslashInPath && current == '\\')
                    {
                        return InspectionResult.Block("NG-B2", field, "backslash inside path");
                    }
                    if (options.BlockColonInVirtualPath && current == ':')
                    {
                        return InspectionResult.Block("NG-V1", field, "colon inside virtual path");
                    }
                }

                if (IsSeparator(current))
                {
                    // セグメントの終わり。ドットと空白だけで出来ていたら拒否。
                    if (options.BlockDotSegments && segmentLength > 0 && !segmentHasOther)
                    {
                        return InspectionResult.Block("NG-A1", field, "dot-only segment");
                    }
                    segmentLength = 0;
                    segmentHasOther = false;
                }
                else
                {
                    segmentLength++;
                    if (current != '.' && current != ' ') { segmentHasOther = true; }
                }
            }
            return InspectionResult.Allowed;
        }

        // ------------------------------------------------------------------
        // 物理パス (ディスク上のパス) の検査
        // ------------------------------------------------------------------

        /// <summary>
        /// 物理パス (例 C:\inetpub\wwwroot\app\page.aspx) を検査する。
        /// ASP.NET 自身の検査は 259 文字超やコロンを含むパスで「弱い判定」に切り替わるが、
        /// ここでは長さに関係なくセグメント単位で厳格に確認する (長さ制限は設けない)。
        /// </summary>
        /// <param name="value">検査する物理パス (null 可)。</param>
        /// <param name="field">値の名前 (ログ用)。</param>
        /// <param name="options">判定方針 (null なら既定値)。</param>
        /// <returns>検査結果。</returns>
        public static InspectionResult InspectPhysicalPath(string value, string field, GuardOptions options)
        {
            if (value == null || value.Length == 0) { return InspectionResult.Allowed; }
            if (options == null) { options = new GuardOptions(); }

            bool strict = options.StrictPhysicalPath && !options.RelaxedMapping;

            // 先頭の "\\?\" (長いパス用の接頭辞) は読み飛ばす。
            int start = 0;
            if (value.Length >= 4 && value[0] == '\\' && value[1] == '\\' && value[2] == '?' && value[3] == '\\')
            {
                start = 4;
            }
            // ドライブ指定 "X:" のコロンの位置 (無ければ -1)。
            int driveColonIndex = -1;
            if (value.Length >= start + 2 && IsAsciiLetter(value[start]) && value[start + 1] == ':')
            {
                driveColonIndex = start + 1;
            }

            int segmentLength = 0;          // 現在のセグメントの文字数
            bool segmentHasOther = false;   // セグメントにドット・空白以外の文字があるか
            char segmentLast = '\0';        // セグメントの最後の文字

            for (int i = start; i <= value.Length; i++)
            {
                bool atEnd = (i == value.Length);
                char current = atEnd ? '\\' : value[i];

                if (!atEnd)
                {
                    if (IsLineTerminatorOrControl(current))
                    {
                        return InspectionResult.Block("NG-C1", field, "line terminator/control " + DescribeCharacter(current));
                    }
                    if (options.BlockUnicodeQuotes && IsUnicodeQuote(current))
                    {
                        return InspectionResult.Block("NG-C2", field, "unicode quote " + DescribeCharacter(current));
                    }
                    if (strict)
                    {
                        if (IsInvalidFileNameCharacter(current))
                        {
                            return InspectionResult.Block("NG-P1", field, "invalid file name character " + DescribeCharacter(current));
                        }
                        if (current == ':' && i != driveColonIndex)
                        {
                            return InspectionResult.Block("NG-P2", field, "colon outside drive specifier");
                        }
                    }
                }

                if (IsSeparator(current))
                {
                    if (segmentLength > 0)
                    {
                        if (options.BlockDotSegments && !segmentHasOther)
                        {
                            return InspectionResult.Block("NG-A2", field, "dot-only segment");
                        }
                        // ドライブ指定 ("C:") 自体は末尾検査の対象外。
                        bool isDriveSegment = (driveColonIndex >= 0 && i == driveColonIndex + 1 && segmentLength == 2);
                        if (strict && !isDriveSegment && (segmentLast == '.' || segmentLast == ' '))
                        {
                            return InspectionResult.Block("NG-A3", field, "segment ends with dot or space");
                        }
                    }
                    segmentLength = 0;
                    segmentHasOther = false;
                    segmentLast = '\0';
                }
                else
                {
                    segmentLength++;
                    segmentLast = current;
                    if (current != '.' && current != ' ') { segmentHasOther = true; }
                }
            }
            return InspectionResult.Allowed;
        }

        // ------------------------------------------------------------------
        // 生の URL (クライアントが送ってきた要求行) の検査
        // ------------------------------------------------------------------

        /// <summary>
        /// 生の URL (パーセント エンコードされたまま。クエリ付き) を検査する。
        ///
        /// - クエリ文字列 ('?' 以降) は検査しない (利用者が入力した文章などが入るため)。
        /// - 文字の検査 (NG-C1 / NG-C2) は「パーセント エンコードを解除して得られた文字」と
        ///   ASCII 文字だけを対象にする。エンコードされていない非 ASCII 文字は、サーバーの
        ///   コード ページで文字列化された値であり信頼できないため、ここでは判定に使わない
        ///   (HTTP.SYS がデコードした後の値は、InspectVirtualPath で必ず検査する)。
        /// - "." と ".." だけのセグメントは HTTP.SYS が正しく解決するので通常は許可するが、
        ///   cookieless トークンと同時に現れた場合は、書き換え不具合の引き金になるため拒否する。
        /// </summary>
        /// <param name="rawUrl">生の URL (null 可)。例 "/a/b.aspx?x=1"。</param>
        /// <param name="field">値の名前 (ログ用。null なら "RawUrl")。</param>
        /// <param name="cookielessHeaderPresent">ISAPI フィルターが cookieless トークンを取り除いた痕跡
        /// (要求ヘッダー AspFilterSessionId) があれば true。</param>
        /// <param name="options">判定方針 (null なら既定値)。</param>
        /// <returns>検査結果。</returns>
        public static InspectionResult InspectRawUrl(string rawUrl, string field, bool cookielessHeaderPresent, GuardOptions options)
        {
            if (options == null) { options = new GuardOptions(); }
            if (field == null) { field = "RawUrl"; }
            if (rawUrl == null || rawUrl.Length == 0)
            {
                if (cookielessHeaderPresent && options.DenyCookielessUrls)
                {
                    return InspectionResult.Block("NG-B4", field, "cookieless url denied by policy");
                }
                return InspectionResult.Allowed;
            }

            string rawPath = ExtractRawPath(rawUrl);
            string decoded = DecodeUrlPath(NeutralizeLiteralNonAscii(rawPath));

            // 「設定による一律拒否 (NG-B4)」は、正式な形のトークン、またはフィルターの痕跡がある場合だけ。
            bool hasFormalToken = cookielessHeaderPresent || ContainsCookielessToken(decoded);
            if (hasFormalToken && options.DenyCookielessUrls)
            {
                return InspectionResult.Block("NG-B4", field, "cookieless url denied by policy");
            }
            // 「ドット セグメントとの組み合わせ (NG-B3)」は、トークンに見える形を広めに捉える。
            bool hasTokenLike = hasFormalToken || ContainsTokenLikeSegment(decoded);

            int segmentLength = 0;          // 現在のセグメントの文字数
            bool segmentHasOther = false;   // セグメントにドット・空白以外の文字があるか
            bool segmentHasSpace = false;   // セグメントに空白があるか

            for (int i = 0; i <= decoded.Length; i++)
            {
                bool atEnd = (i == decoded.Length);
                char current = atEnd ? '/' : decoded[i];

                if (!atEnd)
                {
                    if (IsLineTerminatorOrControl(current))
                    {
                        return InspectionResult.Block("NG-C1", field, "line terminator/control " + DescribeCharacter(current));
                    }
                    if (options.BlockUnicodeQuotes && IsUnicodeQuote(current))
                    {
                        return InspectionResult.Block("NG-C2", field, "unicode quote " + DescribeCharacter(current));
                    }
                    if (options.BlockAsciiQuote && current == '"')
                    {
                        return InspectionResult.Block("NG-C2", field, "ascii quote");
                    }
                }

                if (IsSeparator(current))
                {
                    if (segmentLength > 0 && !segmentHasOther)
                    {
                        // "." と ".." は HTTP.SYS が正しく解決するので、通常は許可する。
                        // ただし cookieless トークン付きの URL では、書き換え不具合の引き金になるため拒否。
                        bool plainDotSegment = (!segmentHasSpace && segmentLength <= 2);
                        if (plainDotSegment)
                        {
                            if (hasTokenLike)
                            {
                                return InspectionResult.Block("NG-B3", field, "dot segment together with cookieless token");
                            }
                        }
                        else if (options.BlockDotSegments)
                        {
                            return InspectionResult.Block("NG-A1", field, "dot-only segment");
                        }
                    }
                    segmentLength = 0;
                    segmentHasOther = false;
                    segmentHasSpace = false;
                }
                else
                {
                    segmentLength++;
                    if (current == ' ') { segmentHasSpace = true; }
                    else if (current != '.') { segmentHasOther = true; }
                }
            }
            return InspectionResult.Allowed;
        }

        /// <summary>
        /// 生の URL からパス部分だけを取り出す ('?' より前。"http://host" 形式ならホスト部も除く)。
        /// </summary>
        /// <param name="rawUrl">生の URL (null 可)。</param>
        /// <returns>パス部分 (null 入力なら空文字列)。</returns>
        public static string ExtractRawPath(string rawUrl)
        {
            if (rawUrl == null) { return ""; }
            string path = rawUrl;
            int queryIndex = path.IndexOf('?');
            if (queryIndex >= 0) { path = path.Substring(0, queryIndex); }

            // 絶対 URI 形式 (プロキシ経由の要求行) なら "scheme://host" を取り除く。
            if (path.Length > 0 && path[0] != '/')
            {
                int schemeIndex = path.IndexOf("://", StringComparison.Ordinal);
                if (schemeIndex > 0)
                {
                    int slashIndex = path.IndexOf('/', schemeIndex + 3);
                    path = (slashIndex >= 0) ? path.Substring(slashIndex) : "/";
                }
            }
            return path;
        }

        /// <summary>
        /// エンコードされていない非 ASCII 文字 (U+0080 以上) を、無害な代用文字 'X' に置き換える。
        /// 生の要求行はバイト列であり、パーセント エンコードされていない非 ASCII のバイトが
        /// どの文字になるかはサーバーのコード ページ次第で決まる。そのような文字を判定に使うと
        /// 誤検知の原因になるため、生の URL の検査では判定材料から外す。
        /// </summary>
        /// <param name="value">生のパス (null 可)。</param>
        /// <returns>置き換え後の文字列 (null 入力なら空文字列)。</returns>
        public static string NeutralizeLiteralNonAscii(string value)
        {
            if (value == null || value.Length == 0) { return ""; }
            int firstIndex = -1;
            for (int i = 0; i < value.Length; i++)
            {
                if (value[i] >= '\u0080') { firstIndex = i; break; }
            }
            if (firstIndex < 0) { return value; }   // ほとんどの要求はここで終わる (文字列を作り直さない)

            StringBuilder builder = new StringBuilder(value.Length);
            builder.Append(value, 0, firstIndex);
            for (int i = firstIndex; i < value.Length; i++)
            {
                char current = value[i];
                builder.Append(current >= '\u0080' ? 'X' : current);
            }
            return builder.ToString();
        }

        /// <summary>
        /// URL パスのパーセント エンコードを 1 回だけ解除する (%XX は UTF-8、%uXXXX も解釈)。
        /// 不正な並びはそのまま残す。例外は投げない。
        /// </summary>
        /// <param name="value">エンコードされたパス (null 可)。</param>
        /// <returns>解除後の文字列 (null 入力なら空文字列)。</returns>
        public static string DecodeUrlPath(string value)
        {
            if (value == null || value.Length == 0) { return ""; }
            if (value.IndexOf('%') < 0) { return value; }

            StringBuilder builder = new StringBuilder(value.Length);
            byte[] pending = new byte[value.Length];   // 連続する %XX のバイト列を貯める
            int pendingCount = 0;
            int index = 0;

            while (index < value.Length)
            {
                char current = value[index];
                if (current == '%')
                {
                    // %uXXXX 形式
                    if (index + 5 < value.Length && (value[index + 1] == 'u' || value[index + 1] == 'U'))
                    {
                        int h1 = HexValue(value[index + 2]);
                        int h2 = HexValue(value[index + 3]);
                        int h3 = HexValue(value[index + 4]);
                        int h4 = HexValue(value[index + 5]);
                        if (h1 >= 0 && h2 >= 0 && h3 >= 0 && h4 >= 0)
                        {
                            FlushPendingBytes(builder, pending, ref pendingCount);
                            builder.Append((char)((h1 << 12) | (h2 << 8) | (h3 << 4) | h4));
                            index += 6;
                            continue;
                        }
                    }
                    // %XX 形式
                    if (index + 2 < value.Length)
                    {
                        int high = HexValue(value[index + 1]);
                        int low = HexValue(value[index + 2]);
                        if (high >= 0 && low >= 0)
                        {
                            pending[pendingCount] = (byte)((high << 4) | low);
                            pendingCount++;
                            index += 3;
                            continue;
                        }
                    }
                }
                FlushPendingBytes(builder, pending, ref pendingCount);
                builder.Append(current);
                index++;
            }
            FlushPendingBytes(builder, pending, ref pendingCount);
            return builder.ToString();
        }

        /// <summary>貯めておいたバイト列を UTF-8 として文字にし、出力へ追加する。</summary>
        private static void FlushPendingBytes(StringBuilder builder, byte[] pending, ref int pendingCount)
        {
            if (pendingCount > 0)
            {
                // 不正な UTF-8 は置換文字 (U+FFFD) になるだけで、例外にはならない。
                builder.Append(Encoding.UTF8.GetString(pending, 0, pendingCount));
                pendingCount = 0;
            }
        }

        /// <summary>16 進数字 1 文字の値を返す (16 進数字でなければ -1)。</summary>
        private static int HexValue(char value)
        {
            if (value >= '0' && value <= '9') { return value - '0'; }
            if (value >= 'a' && value <= 'f') { return value - 'a' + 10; }
            if (value >= 'A' && value <= 'F') { return value - 'A' + 10; }
            return -1;
        }

        // ------------------------------------------------------------------
        // cookieless トークンの判定
        // ------------------------------------------------------------------

        /// <summary>
        /// パスに ASP.NET の「正式な形」の cookieless トークンが含まれるか。
        ///   - 現行の形式: /(S(xxxx))/ , /(A(..)F(..))/ のように「英字 1 文字 + (値)」を並べたもの
        ///   - 旧形式 (ASP.NET 1.x): /(24 文字の英数字)/
        /// </summary>
        /// <param name="path">デコード済みのパス (null 可)。</param>
        /// <returns>含まれていれば true。</returns>
        public static bool ContainsCookielessToken(string path)
        {
            if (path == null || path.Length < 5) { return false; }
            int index = 0;
            while (index < path.Length)
            {
                // セグメントの先頭を探す。
                int segmentStart = index;
                int segmentEnd = segmentStart;
                while (segmentEnd < path.Length && !IsSeparator(path[segmentEnd])) { segmentEnd++; }

                if (IsFormalCookielessSegment(path, segmentStart, segmentEnd)) { return true; }
                index = segmentEnd + 1;
            }
            return false;
        }

        /// <summary>
        /// 1 つのセグメント (path の start 以上 end 未満) が、正式な形の cookieless トークンか。
        /// </summary>
        /// <param name="path">パス全体。</param>
        /// <param name="start">セグメントの先頭の位置。</param>
        /// <param name="end">セグメントの終わりの次の位置。</param>
        /// <returns>トークンなら true。</returns>
        private static bool IsFormalCookielessSegment(string path, int start, int end)
        {
            int length = end - start;
            if (length < 5) { return false; }                                   // 最短は "(X())"
            if (path[start] != '(' || path[end - 1] != ')') { return false; }

            int innerStart = start + 1;
            int innerEnd = end - 1;     // 外側の閉じ括弧の位置

            // 旧形式: 括弧の中が 24 文字の英数字だけ。
            if (innerEnd - innerStart == 24)
            {
                bool allAlphanumeric = true;
                for (int k = innerStart; k < innerEnd; k++)
                {
                    if (!IsAsciiLetterOrDigit(path[k])) { allAlphanumeric = false; break; }
                }
                if (allAlphanumeric) { return true; }
            }

            // 現行の形式: 「英字 1 文字 + '(' + 値 + ')'」の繰り返し。値は最初の ')' まで。
            int position = innerStart;
            bool anyItem = false;
            while (position < innerEnd)
            {
                if (!IsAsciiLetter(path[position])) { return false; }
                if (position + 1 >= innerEnd || path[position + 1] != '(') { return false; }
                int close = path.IndexOf(')', position + 2, innerEnd - (position + 2));
                if (close < 0) { return false; }
                anyItem = true;
                position = close + 1;
            }
            return anyItem;
        }

        /// <summary>
        /// パスに「cookieless トークンの始まりに見えるセグメント」(先頭が '(' のセグメント) が含まれるか。
        /// IIS 側のフィルター (ネイティブ コード) がどこまでをトークンとみなすかに依存しないよう、
        /// 正式な形より広く捉える。規則 NG-B3 (ドット セグメントとの組み合わせ) の判定にだけ使う。
        /// </summary>
        /// <param name="path">デコード済みのパス (null 可)。</param>
        /// <returns>含まれていれば true。</returns>
        public static bool ContainsTokenLikeSegment(string path)
        {
            if (path == null || path.Length < 2) { return false; }
            for (int i = 0; i < path.Length; i++)
            {
                if (path[i] != '(') { continue; }
                if (i == 0 || IsSeparator(path[i - 1])) { return true; }
            }
            return false;
        }

        // ------------------------------------------------------------------
        // ログ用の補助
        // ------------------------------------------------------------------

        /// <summary>
        /// ログへ安全に書けるよう、ASCII 印字可能文字以外を \uXXXX 形式に変換し、長さを切り詰める。
        /// (ログを見る人の端末で、制御文字や行区切り文字が悪さをしないようにするため。)
        /// </summary>
        /// <param name="value">元の文字列 (null 可)。</param>
        /// <param name="maxLength">最大長 (これを超えたら切り詰めて "..." を付ける)。</param>
        /// <returns>ログ用の文字列。</returns>
        public static string ToLogSafeString(string value, int maxLength)
        {
            if (value == null) { return "(null)"; }
            if (maxLength < 8) { maxLength = 8; }
            StringBuilder builder = new StringBuilder();
            for (int i = 0; i < value.Length; i++)
            {
                if (builder.Length >= maxLength) { builder.Append("..."); break; }
                char current = value[i];
                if (current >= '\u0020' && current <= '\u007E' && current != '\\')
                {
                    builder.Append(current);
                }
                else if (current == '\\')
                {
                    builder.Append("\\\\");
                }
                else
                {
                    builder.Append("\\u").Append(((int)current).ToString("X4"));
                }
            }
            return builder.ToString();
        }
    }
}
