// ============================================================================
//  NemesIIS Guard - SelfTest.cs
//  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
//
//  判定ロジック (PathInspector) の自己診断テスト。
//  管理ツールの "selftest" コマンドから実行する。
//  サーバー上でビルドした直後に、判定ロジックが正しく動くことを確認するためのもの。
//
//  テスト入力は「文字の並びの形」だけを模した無害な文字列であり、実行可能なコードは含まない。
//  構文は C# 2.0 の範囲のみ。
// ============================================================================
using System;
using System.IO;
using System.Text;

namespace NemesIISGuard
{
    /// <summary>判定ロジックの自己診断テスト。</summary>
    public static class SelfTest
    {
        private static int passed;          // 合格した検査の数
        private static int failed;          // 不合格だった検査の数
        private static TextWriter writer;   // 結果の出力先 (null なら出力しない)

        /// <summary>
        /// すべてのテストを実行する。
        /// </summary>
        /// <param name="output">結果の出力先 (null なら出力しない)。</param>
        /// <returns>失敗したテストの数 (0 なら全件合格)。</returns>
        public static int Run(TextWriter output)
        {
            passed = 0;
            failed = 0;
            writer = output;

            TestVirtualPaths();
            TestPhysicalPaths();
            TestRawUrls();
            TestCookielessTokens();
            TestHelpers();
            TestLayeredDefense();
            TestRobustness();

            if (writer != null)
            {
                writer.WriteLine("selftest: passed=" + passed + " failed=" + failed
                    + " (logic version " + PathInspector.LogicVersion + ")");
            }
            return failed;
        }

        /// <summary>これまでに合格した検査の数 (Run の後で参照する)。</summary>
        public static int PassedCount { get { return passed; } }

        // ------------------------------------------------------------------
        // 検証用の補助
        // ------------------------------------------------------------------

        /// <summary>検査結果の規則番号が期待どおりかを確かめる。</summary>
        /// <param name="name">テストの名前 (失敗時の表示用)。</param>
        /// <param name="expectedRule">期待する規則番号 (通すべき入力なら空文字列)。</param>
        /// <param name="actual">実際の検査結果。</param>
        private static void Check(string name, string expectedRule, InspectionResult actual)
        {
            string actualRule = (actual != null && actual.IsBlocked) ? actual.RuleId : "";
            if (String.CompareOrdinal(expectedRule, actualRule) == 0)
            {
                passed++;
            }
            else
            {
                failed++;
                if (writer != null)
                {
                    writer.WriteLine("  FAIL: " + name + " expected=[" + expectedRule + "] actual=[" + actualRule + "]");
                }
            }
        }

        /// <summary>条件が真であることを確かめる。</summary>
        private static void CheckTrue(string name, bool condition)
        {
            if (condition) { passed++; }
            else
            {
                failed++;
                if (writer != null) { writer.WriteLine("  FAIL: " + name); }
            }
        }

        private static void Virtual(string input, string expectedRule)
        {
            Check("virtual " + PathInspector.ToLogSafeString(input, 80), expectedRule,
                PathInspector.InspectVirtualPath(input, "test", new GuardOptions()));
        }

        private static void Physical(string input, string expectedRule)
        {
            Check("physical " + PathInspector.ToLogSafeString(input, 80), expectedRule,
                PathInspector.InspectPhysicalPath(input, "test", new GuardOptions()));
        }

        private static void Raw(string input, bool cookielessHeader, string expectedRule)
        {
            Check("raw " + PathInspector.ToLogSafeString(input, 80), expectedRule,
                PathInspector.InspectRawUrl(input, "test", cookielessHeader, new GuardOptions()));
        }

        // ------------------------------------------------------------------
        // 仮想パス
        // ------------------------------------------------------------------

        private static void TestVirtualPaths()
        {
            // 通すべきもの (正当な URL)
            Virtual(null, "");
            Virtual("", "");
            Virtual("/", "");
            Virtual("/default.aspx", "");
            Virtual("/app/page.aspx", "");
            Virtual("/app/page.aspx/extra", "");
            Virtual("/(S(lit3py55t21z5v55vlm25s55))/default.aspx", "");
            Virtual("/\u65E5\u672C\u8A9E/\u30DA\u30FC\u30B8.aspx", "");       // 日本語のパス
            Virtual("/\u3057\u3085\u3046\u3051\u3044/\u30C1h.aspx", "");       // 日本語 + 英字
            Virtual("/a.b/c..d/e.aspx", "");                                 // 名前の途中の ".." は正当
            Virtual("/api/v1.0/items", "");
            Virtual("/.well-known/acme-challenge/token", "");
            Virtual("/..hidden/file.txt", "");
            Virtual("/files/my file.aspx", "");
            Virtual("/a:b/x.aspx", "");                                      // 既定では仮想パスの ':' は許可
            Virtual("/Products('abc')/Details", "");
            Virtual("/a/b/", "");
            Virtual("/a//b/x.aspx", "");                                     // 空のセグメントは問題なし
            Virtual("/WebResource.axd", "");
            Virtual("/\u2018quoted\u2019/x.aspx", "");                       // 一重引用符 (U+2018/2019) は対象外

            // 拒否すべきもの: 改行として働く文字・制御文字
            Virtual("/a\u2028b/x.aspx", "NG-C1");
            Virtual("/a\u2029b/x.aspx", "NG-C1");
            Virtual("/a\u0085b/x.aspx", "NG-C1");
            Virtual("/a\rb/x.aspx", "NG-C1");
            Virtual("/a\nb/x.aspx", "NG-C1");
            Virtual("/a\tb/x.aspx", "NG-C1");
            Virtual("/a\0b/x.aspx", "NG-C1");
            Virtual("/a\u007Fb/x.aspx", "NG-C1");
            Virtual("/a\u000Bb/x.aspx", "NG-C1");
            Virtual("/a\u000Cb/x.aspx", "NG-C1");
            Virtual("/x.aspx/\u2028", "NG-C1");

            // 拒否すべきもの: 引用符
            Virtual("/a\u201Cb/x.aspx", "NG-C2");
            Virtual("/a\u201Db/x.aspx", "NG-C2");
            Virtual("/a\uFF02b/x.aspx", "NG-C2");
            Virtual("/a\"b/x.aspx", "NG-C2");

            // 拒否すべきもの: ドットと空白だけのセグメント
            Virtual("/a/.../b/x.aspx", "NG-A1");
            Virtual("/a/..../b/x.aspx", "NG-A1");
            Virtual("/a/.. /b/x.aspx", "NG-A1");
            Virtual("/a/. ./b/x.aspx", "NG-A1");
            Virtual("/a/../b/x.aspx", "NG-A1");
            Virtual("/a/./b/x.aspx", "NG-A1");
            Virtual("/a/ /b/x.aspx", "NG-A1");
            Virtual("/a/b/...", "NG-A1");
            Virtual("/.../x.aspx", "NG-A1");
            Virtual("...", "NG-A1");

            // 拒否すべきもの: パスに混入した '?' と '\'
            Virtual("/x.aspx/?q", "NG-B1");
            Virtual("/x.aspx/a\\b", "NG-B2");
            Virtual("/?q", "NG-B1");

            // 設定で有効にした場合のみ: 仮想パスの ':'
            GuardOptions colonOptions = new GuardOptions();
            colonOptions.BlockColonInVirtualPath = true;
            Check("virtual colon (option)", "NG-V1", PathInspector.InspectVirtualPath("/a:b/x.aspx", "test", colonOptions));

            // 個別の規則を無効にした場合、その規則では止めない
            GuardOptions noDots = new GuardOptions();
            noDots.BlockDotSegments = false;
            Check("virtual dots allowed (option)", "", PathInspector.InspectVirtualPath("/a/.../b", "test", noDots));
            GuardOptions noQuestion = new GuardOptions();
            noQuestion.BlockQuestionMarkInPath = false;
            noQuestion.BlockBackslashInPath = false;
            Check("virtual question allowed (option)", "", PathInspector.InspectVirtualPath("/x.aspx/?a\\b", "test", noQuestion));
            // 行区切り文字の規則 (NG-C1) は、どの設定でも無効にならない
            GuardOptions everythingOff = new GuardOptions();
            everythingOff.BlockUnicodeQuotes = false;
            everythingOff.BlockAsciiQuote = false;
            everythingOff.BlockQuestionMarkInPath = false;
            everythingOff.BlockBackslashInPath = false;
            everythingOff.BlockDotSegments = false;
            everythingOff.StrictPhysicalPath = false;
            Check("virtual C1 cannot be disabled", "NG-C1", PathInspector.InspectVirtualPath("/a\u2028b", "test", everythingOff));
            Check("physical C1 cannot be disabled", "NG-C1", PathInspector.InspectPhysicalPath("C:\\a\u2029b", "test", everythingOff));
            Check("raw C1 cannot be disabled", "NG-C1", PathInspector.InspectRawUrl("/a%E2%80%A8b", "test", false, everythingOff));
        }

        // ------------------------------------------------------------------
        // 物理パス
        // ------------------------------------------------------------------

        private static void TestPhysicalPaths()
        {
            // 通すべきもの
            Physical(null, "");
            Physical("", "");
            Physical("C:\\inetpub\\wwwroot\\app\\page.aspx", "");
            Physical("C:\\inetpub\\wwwroot\\", "");
            Physical("C:\\", "");
            Physical("C:", "");
            Physical("\\\\server\\share\\site\\page.aspx", "");
            Physical("D:\\sites\\my site\\file name.aspx", "");
            Physical("C:\\inetpub\\wwwroot\\NOT_A_VALID_FILESYSTEM_PATH", "");
            Physical("\\\\?\\C:\\very\\long\\path\\page.aspx", "");
            Physical("C:\\inetpub\\wwwroot\\a.b\\c..d\\e.aspx", "");
            Physical("C:\\inetpub\\wwwroot\\\u65E5\u672C\u8A9E\\page.aspx", "");
            Physical("C:\\inetpub\\wwwroot\\(S(abc))\\page.aspx", "");

            // 長さ制限は設けない (300 文字超でも、形が正しければ通す)
            StringBuilder longPath = new StringBuilder("C:\\inetpub\\wwwroot");
            for (int i = 0; i < 40; i++) { longPath.Append("\\segment").Append(i); }
            longPath.Append("\\page.aspx");
            CheckTrue("long path length > 300", longPath.Length > 300);
            Physical(longPath.ToString(), "");

            // 拒否すべきもの
            Physical("C:\\inetpub\\wwwroot\\a:b\\x.aspx", "NG-P2");
            Physical("C:\\inetpub\\wwwroot\\x.aspx::$DATA", "NG-P2");
            Physical("C:\\inetpub\\wwwroot\\:x\\y.aspx", "NG-P2");
            Physical("C:\\inetpub\\wwwroot\\a\\...\\x.aspx", "NG-A2");
            Physical("C:\\inetpub\\wwwroot\\a\\..\\x.aspx", "NG-A2");
            Physical("C:\\inetpub\\wwwroot\\a\\.. \\x.aspx", "NG-A2");
            Physical("C:\\inetpub\\wwwroot\\a\\.\\x.aspx", "NG-A2");
            Physical("C:\\inetpub\\wwwroot\\x.aspx.", "NG-A3");
            Physical("C:\\inetpub\\wwwroot\\dir \\x.aspx", "NG-A3");
            Physical("C:\\inetpub\\wwwroot\\admin.\\x.aspx", "NG-A3");
            Physical("C:\\inetpub\\wwwroot\\x.aspx\\?\\..", "NG-P1");
            Physical("C:\\inetpub\\wwwroot\\a*b\\x.aspx", "NG-P1");
            Physical("C:\\inetpub\\wwwroot\\a<b\\x.aspx", "NG-P1");
            Physical("C:\\inetpub\\wwwroot\\a\"b\\x.aspx", "NG-P1");
            Physical("C:\\inetpub\\wwwroot\\a\u201Db\\x.aspx", "NG-C2");
            Physical("C:\\inetpub\\wwwroot\\a\u2028b\\x.aspx", "NG-C1");

            // 300 文字を超える長いパスの後ろに多点ドットがあっても、長さに関係なく拒否する
            // (ASP.NET 自身の検査は、長いパスでは多点ドットを見逃す)
            Physical(longPath.ToString() + "\\...\\...\\other\\page.aspx", "NG-A2");

            // relaxedUrlToFileSystemMapping=true のアプリでは、禁止文字・':'・末尾ドットの検査を行わない
            // (ASP.NET 自身がそのような URL を許す設定のため)。ドットだけのセグメントと改行は引き続き拒否。
            GuardOptions relaxed = new GuardOptions();
            relaxed.RelaxedMapping = true;
            Check("physical relaxed trailing dot", "", PathInspector.InspectPhysicalPath("C:\\app\\wiki\\Inc.", "test", relaxed));
            Check("physical relaxed colon", "", PathInspector.InspectPhysicalPath("C:\\app\\a:b\\c", "test", relaxed));
            Check("physical relaxed dot segment", "NG-A2", PathInspector.InspectPhysicalPath("C:\\app\\a\\...\\b", "test", relaxed));
            Check("physical relaxed line separator", "NG-C1", PathInspector.InspectPhysicalPath("C:\\app\\a\u2028b", "test", relaxed));
            Check("physical relaxed unicode quote", "NG-C2", PathInspector.InspectPhysicalPath("C:\\app\\a\u201Db", "test", relaxed));
        }

        // ------------------------------------------------------------------
        // 生の URL
        // ------------------------------------------------------------------

        private static void TestRawUrls()
        {
            // 通すべきもの
            Raw(null, false, "");
            Raw("", false, "");
            Raw("/default.aspx?x=1", false, "");
            Raw("/a/../b/page.aspx?x=1", false, "");                         // 通常の ".." は HTTP.SYS が解決する
            Raw("/a/./b/page.aspx", false, "");
            Raw("/page.aspx?q=..%5C..%5C&t=%E2%80%A8", false, "");           // クエリ文字列は検査しない
            Raw("/(S(lit3py55t21z5v55vlm25s55))/default.aspx", false, "");
            Raw("/(S(lit3py55t21z5v55vlm25s55))/app/page.aspx?x=..", false, "");
            Raw("http://example.test/app/page.aspx?x=1", false, "");
            Raw("/%E6%97%A5%E6%9C%AC%E8%AA%9E/page.aspx", false, "");
            Raw("/%E3%81%97%E3%82%85/page.aspx", false, "");                 // "しゅ" (UTF-8 に 0x85 を含む文字)
            Raw("/a%", false, "");
            Raw("/a%2", false, "");
            Raw("/a%zz/b", false, "");
            Raw("/%u12", false, "");
            Raw("/default.aspx", true, "");                                  // フィルターの痕跡だけなら通す

            // エンコードされていない非 ASCII 文字は、生の URL では判定材料にしない
            // (サーバーのコード ページ次第で別の文字に化けるため。デコード後の値は仮想パスの検査で見る)
            Raw("/\u30C1h\u3085/page.aspx", false, "");
            Raw("/a\u0085b/page.aspx", false, "");
            Raw("/a\u201Db/page.aspx", false, "");

            // 拒否すべきもの
            Raw("/a%E2%80%A8b/x.aspx", false, "NG-C1");
            Raw("/a%E2%80%A9b/x.aspx", false, "NG-C1");
            Raw("/a%C2%85b/x.aspx", false, "NG-C1");
            Raw("/a%u2028b/x.aspx", false, "NG-C1");
            Raw("/a%U2029b/x.aspx", false, "NG-C1");
            Raw("/a%0Ab/x.aspx", false, "NG-C1");
            Raw("/a%0Db/x.aspx", false, "NG-C1");
            Raw("/a%00b/x.aspx", false, "NG-C1");
            Raw("/a\nb/x.aspx", false, "NG-C1");
            Raw("/a%E2%80%9Db/x.aspx", false, "NG-C2");
            Raw("/a%E2%80%9Cb/x.aspx", false, "NG-C2");
            Raw("/a%EF%BC%82b/x.aspx", false, "NG-C2");
            Raw("/a%uFF02b/x.aspx", false, "NG-C2");
            Raw("/a%22b/x.aspx", false, "NG-C2");
            Raw("/a/.../b/x.aspx", false, "NG-A1");
            Raw("/a/..%20/b/x.aspx", false, "NG-A1");
            Raw("/a/%2e%2e%2e/b/x.aspx", false, "NG-A1");
            Raw("/a/%2E%2E%2E%2E/b/x.aspx", false, "NG-A1");
            Raw("http://example.test/a/.../b", false, "NG-A1");

            // cookieless トークン付き URL でのドット セグメント
            Raw("/(X(A))/a/b/..?\\..\\..?x", false, "NG-B3");
            Raw("/(S(abc))/dir/./page.aspx", false, "NG-B3");
            Raw("/(S(abc))/dir/%2e%2e/page.aspx", false, "NG-B3");
            Raw("/a/../b.aspx", true, "NG-B3");                              // フィルターがトークンを除去済みの場合
            Raw("/a/sss/..?\\..\\..?x", true, "NG-B3");
            Raw("/(anything)/a/../b.aspx", false, "NG-B3");                  // トークンに見える形は広めに捉える
            Raw("/app/(/a/../b.aspx", false, "NG-B3");
            Raw("/%28S%28abc%29%29/a/../b.aspx", false, "NG-B3");            // 括弧がエンコードされていても同じ

            // 設定で cookieless URL を一律拒否
            GuardOptions deny = new GuardOptions();
            deny.DenyCookielessUrls = true;
            Check("raw deny cookieless", "NG-B4", PathInspector.InspectRawUrl("/(S(abc))/default.aspx", "test", false, deny));
            Check("raw deny cookieless (header)", "NG-B4", PathInspector.InspectRawUrl("/default.aspx", "test", true, deny));
            Check("raw deny cookieless (header, empty url)", "NG-B4", PathInspector.InspectRawUrl("", "test", true, deny));
            Check("raw deny cookieless (no token)", "", PathInspector.InspectRawUrl("/default.aspx", "test", false, deny));
            Check("raw deny cookieless (plain parentheses)", "", PathInspector.InspectRawUrl("/foo/(bar)/baz", "test", false, deny));
        }

        // ------------------------------------------------------------------
        // cookieless トークンの判定
        // ------------------------------------------------------------------

        private static void TestCookielessTokens()
        {
            // 正式な形のトークン
            CheckTrue("token S", PathInspector.ContainsCookielessToken("/(S(abc))/x"));
            CheckTrue("token multi", PathInspector.ContainsCookielessToken("/(A(x)S(y)F(z))/x"));
            CheckTrue("token at end", PathInspector.ContainsCookielessToken("/app/(S(abc))"));
            CheckTrue("token second candidate", PathInspector.ContainsCookielessToken("/(bar)/(S(abc))/x"));
            CheckTrue("token unknown letter", PathInspector.ContainsCookielessToken("/(X(A))/x"));
            CheckTrue("token empty value", PathInspector.ContainsCookielessToken("/(S())/x"));
            CheckTrue("token value with parenthesis", PathInspector.ContainsCookielessToken("/(S(a(b))/x"));
            CheckTrue("token old style 24 chars", PathInspector.ContainsCookielessToken("/(lit3py55t21z5v55vlm25s55)/x"));
            CheckTrue("token backslash separators", PathInspector.ContainsCookielessToken("\\(S(abc))\\x"));
            CheckTrue("no token: plain parentheses", !PathInspector.ContainsCookielessToken("/foo/(bar)/baz"));
            CheckTrue("no token: odata key", !PathInspector.ContainsCookielessToken("/Products('abc')/x"));
            CheckTrue("no token: slash in value", !PathInspector.ContainsCookielessToken("/(S(a/b))/x"));
            CheckTrue("no token: null", !PathInspector.ContainsCookielessToken(null));
            CheckTrue("no token: empty", !PathInspector.ContainsCookielessToken(""));
            CheckTrue("no token: not closed", !PathInspector.ContainsCookielessToken("/(S(abc)/x"));
            CheckTrue("no token: 23 chars", !PathInspector.ContainsCookielessToken("/(lit3py55t21z5v55vlm25s5)/x"));

            // トークンに見えるセグメント (広めの判定)
            CheckTrue("token-like: formal", PathInspector.ContainsTokenLikeSegment("/(S(abc))/x"));
            CheckTrue("token-like: plain parentheses", PathInspector.ContainsTokenLikeSegment("/foo/(bar)/baz"));
            CheckTrue("token-like: open only", PathInspector.ContainsTokenLikeSegment("/foo/(bar"));
            CheckTrue("token-like: at start", PathInspector.ContainsTokenLikeSegment("(x)/y"));
            CheckTrue("token-like: backslash", PathInspector.ContainsTokenLikeSegment("\\foo\\(bar)"));
            CheckTrue("not token-like: odata key", !PathInspector.ContainsTokenLikeSegment("/Products('abc')/x"));
            CheckTrue("not token-like: none", !PathInspector.ContainsTokenLikeSegment("/a/b/c.aspx"));
            CheckTrue("not token-like: null", !PathInspector.ContainsTokenLikeSegment(null));
        }

        // ------------------------------------------------------------------
        // 補助関数
        // ------------------------------------------------------------------

        private static void TestHelpers()
        {
            CheckTrue("decode space", PathInspector.DecodeUrlPath("/a%20b") == "/a b");
            CheckTrue("decode utf8", PathInspector.DecodeUrlPath("%E3%81%82") == "\u3042");
            CheckTrue("decode %u", PathInspector.DecodeUrlPath("%u3042") == "\u3042");
            CheckTrue("decode %u at end", PathInspector.DecodeUrlPath("/a%u2028") == "/a\u2028");
            CheckTrue("decode keeps invalid", PathInspector.DecodeUrlPath("/a%zz") == "/a%zz");
            CheckTrue("decode keeps truncated", PathInspector.DecodeUrlPath("/a%2") == "/a%2");
            CheckTrue("decode single pass only", PathInspector.DecodeUrlPath("%252e") == "%2e");
            CheckTrue("decode null", PathInspector.DecodeUrlPath(null) == "");
            CheckTrue("decode plain", PathInspector.DecodeUrlPath("/plain/path") == "/plain/path");

            CheckTrue("raw path strips query", PathInspector.ExtractRawPath("/a/b?c=d") == "/a/b");
            CheckTrue("raw path strips host", PathInspector.ExtractRawPath("http://h.test/a/b?c") == "/a/b");
            CheckTrue("raw path host only", PathInspector.ExtractRawPath("http://h.test") == "/");
            CheckTrue("raw path null", PathInspector.ExtractRawPath(null) == "");

            CheckTrue("neutralize ascii unchanged", PathInspector.NeutralizeLiteralNonAscii("/a%E2%80%A8b") == "/a%E2%80%A8b");
            CheckTrue("neutralize non-ascii", PathInspector.NeutralizeLiteralNonAscii("/a\u2028b\u3042c") == "/aXbXc");
            CheckTrue("neutralize null", PathInspector.NeutralizeLiteralNonAscii(null) == "");

            CheckTrue("line terminator LS", PathInspector.IsLineTerminatorOrControl('\u2028'));
            CheckTrue("line terminator PS", PathInspector.IsLineTerminatorOrControl('\u2029'));
            CheckTrue("line terminator NEL", PathInspector.IsLineTerminatorOrControl('\u0085'));
            CheckTrue("line terminator: space is not", !PathInspector.IsLineTerminatorOrControl(' '));
            CheckTrue("line terminator: kana is not", !PathInspector.IsLineTerminatorOrControl('\u3085'));
            CheckTrue("unicode quote left", PathInspector.IsUnicodeQuote('\u201C'));
            CheckTrue("unicode quote right", PathInspector.IsUnicodeQuote('\u201D'));
            CheckTrue("unicode quote fullwidth", PathInspector.IsUnicodeQuote('\uFF02'));
            CheckTrue("unicode quote: ascii is not", !PathInspector.IsUnicodeQuote('"'));

            CheckTrue("log safe", PathInspector.ToLogSafeString("a\u2028b", 80) == "a\\u2028b");
            CheckTrue("log safe backslash", PathInspector.ToLogSafeString("a\\b", 80) == "a\\\\b");
            CheckTrue("log safe null", PathInspector.ToLogSafeString(null, 80) == "(null)");
            CheckTrue("log safe truncates", PathInspector.ToLogSafeString("abcdefghijklmnop", 8) == "abcdefgh...");
        }

        // ------------------------------------------------------------------
        // 多層防御の確認: 既知の攻撃の「文字の並びの形」が、どの規則を無効にしても
        // 別の規則で止まることを確かめる。(入力は形だけを模した無害な文字列)
        // ------------------------------------------------------------------

        private static void TestLayeredDefense()
        {
            // 形: 先頭セグメントに ':' と Unicode 引用符と行区切り、続いて多点ドットの連続、
            //     最後に Web ルート外のページ名。
            string cooked = "/:\u201D,1)\u2028TEST\u2028'x/.../.../Windows/WinSxS/dir/default.aspx";
            string cookedWithQuery = cooked + "/?\\..\\..";
            string physical = "C:\\inetpub\\wwwroot\\:\u201D,1)\u2028TEST\u2028'x\\...\\...\\Windows\\WinSxS\\dir\\default.aspx";
            string raw = "/(X(A))/:%E2%80%9D,1)%E2%80%A8TEST%E2%80%A8'x/.../.../Windows/WinSxS/dir/default.aspx/sss/..?\\..\\..?x";
            string rawAfterFilter = "/:%E2%80%9D,1)%E2%80%A8TEST%E2%80%A8'x/.../.../Windows/WinSxS/dir/default.aspx/sss/..?\\..\\..?x";

            // 既定の設定: 最初に出会う危険な文字で止まる
            Check("layer default cooked", "NG-C2", PathInspector.InspectVirtualPath(cooked, "test", new GuardOptions()));
            Check("layer default cooked+query", "NG-C2", PathInspector.InspectVirtualPath(cookedWithQuery, "test", new GuardOptions()));
            Check("layer default raw", "NG-C2", PathInspector.InspectRawUrl(raw, "test", false, new GuardOptions()));
            Check("layer default raw after filter", "NG-C2", PathInspector.InspectRawUrl(rawAfterFilter, "test", true, new GuardOptions()));
            Check("layer default physical", "NG-P2", PathInspector.InspectPhysicalPath(physical, "test", new GuardOptions()));

            // 引用符の規則を切っても、行区切りの規則 (無効化できない) で止まる
            GuardOptions noQuotes = new GuardOptions();
            noQuotes.BlockUnicodeQuotes = false;
            noQuotes.BlockAsciiQuote = false;
            Check("layer no-quote cooked", "NG-C1", PathInspector.InspectVirtualPath(cooked, "test", noQuotes));
            Check("layer no-quote raw", "NG-C1", PathInspector.InspectRawUrl(raw, "test", false, noQuotes));
            Check("layer no-quote physical", "NG-P2", PathInspector.InspectPhysicalPath(physical, "test", noQuotes));

            // 引用符も行区切りも含まない形でも、多点ドットで止まる
            Check("layer traversal cooked", "NG-A1",
                PathInspector.InspectVirtualPath("/x/.../.../Windows/WinSxS/dir/default.aspx", "test", new GuardOptions()));
            Check("layer traversal raw", "NG-A1",
                PathInspector.InspectRawUrl("/x/.../.../Windows/WinSxS/dir/default.aspx", "test", false, new GuardOptions()));
            Check("layer traversal physical", "NG-A2",
                PathInspector.InspectPhysicalPath("C:\\inetpub\\wwwroot\\x\\...\\...\\Windows\\WinSxS\\dir\\default.aspx", "test", new GuardOptions()));

            // 物理パスの厳格検査を切っても、多点ドットで止まる
            GuardOptions loosePhysical = new GuardOptions();
            loosePhysical.StrictPhysicalPath = false;
            Check("layer loose physical", "NG-A2",
                PathInspector.InspectPhysicalPath("C:\\inetpub\\wwwroot\\:x\\...\\...\\Windows\\WinSxS\\dir\\default.aspx", "test", loosePhysical));

            // cookieless 書き換えの不具合でクエリがパスへ混入した形
            Check("layer query-in-path", "NG-B1",
                PathInspector.InspectVirtualPath("/x:y/probe.ashx/?\\..\\..\\..", "test", new GuardOptions()));
            Check("layer query-in-path physical", "NG-P2",
                PathInspector.InspectPhysicalPath("C:\\inetpub\\wwwroot\\x:y\\probe.ashx", "test", new GuardOptions()));
            Check("layer query-in-path pathinfo", "NG-B1",
                PathInspector.InspectVirtualPath("/?\\..\\..\\..", "test", new GuardOptions()));
            // '?' の規則を切っても '\' の規則で止まり、両方切ってもドット セグメントで止まる
            GuardOptions noQuestion = new GuardOptions();
            noQuestion.BlockQuestionMarkInPath = false;
            Check("layer query-in-path (no B1)", "NG-B2",
                PathInspector.InspectVirtualPath("/p/probe.ashx/?\\..\\..\\..", "test", noQuestion));
            noQuestion.BlockBackslashInPath = false;
            Check("layer query-in-path (no B1/B2)", "NG-A1",
                PathInspector.InspectVirtualPath("/p/probe.ashx/?\\..\\..\\..", "test", noQuestion));

            // 引き金そのもの (トークン + 末尾の "..") は、生の要求行の検査で止まる
            Check("layer trigger raw", "NG-B3",
                PathInspector.InspectRawUrl("/(X(A))/p/ssssss/..?\\..\\..?q=1", "test", false, new GuardOptions()));
            Check("layer trigger raw (header)", "NG-B3",
                PathInspector.InspectRawUrl("/p/ssssss/..?\\..\\..?q=1", "test", true, new GuardOptions()));
        }

        // ------------------------------------------------------------------
        // 堅牢性: どんな入力でも例外を投げないこと (擬似乱数。種は固定で再現可能)
        // ------------------------------------------------------------------

        private static void TestRobustness()
        {
            char[] alphabet = new char[] {
                'a', 'Z', '0', '/', '\\', '.', ' ', '%', 'u', 'U', '2', 'e', 'E', '(', ')', ':', '?', '*', '"',
                '\u201C', '\u201D', '\uFF02', '\u2028', '\u2029', '\u0085', '\r', '\n', '\0', '\u3042', '~', '-', '_', '\'',
                '8', 'A', 'S', '\uD83D', '\uDE00'
            };
            Random random = new Random(20261210);
            GuardOptions options = new GuardOptions();
            GuardOptions relaxed = new GuardOptions();
            relaxed.RelaxedMapping = true;
            GuardOptions deny = new GuardOptions();
            deny.DenyCookielessUrls = true;
            bool noException = true;
            bool consistent = true;
            try
            {
                for (int iteration = 0; iteration < 20000; iteration++)
                {
                    int length = random.Next(0, 40);
                    StringBuilder builder = new StringBuilder(length);
                    for (int i = 0; i < length; i++)
                    {
                        builder.Append(alphabet[random.Next(alphabet.Length)]);
                    }
                    string sample = builder.ToString();
                    InspectionResult virtualResult = PathInspector.InspectVirtualPath(sample, "fuzz", options);
                    PathInspector.InspectPhysicalPath(sample, "fuzz", options);
                    PathInspector.InspectPhysicalPath(sample, "fuzz", relaxed);
                    PathInspector.InspectRawUrl(sample, "fuzz", (iteration % 2) == 0, options);
                    PathInspector.InspectRawUrl(sample, null, (iteration % 3) == 0, deny);
                    PathInspector.DecodeUrlPath(sample);
                    PathInspector.NeutralizeLiteralNonAscii(sample);
                    PathInspector.ContainsCookielessToken(sample);
                    PathInspector.ContainsTokenLikeSegment(sample);
                    PathInspector.ExtractRawPath(sample);
                    PathInspector.ToLogSafeString(sample, 32);

                    // 性質の確認: 行区切り文字を含む仮想パスは、必ず拒否される。
                    bool hasTerminator = sample.IndexOf('\u2028') >= 0 || sample.IndexOf('\u2029') >= 0
                        || sample.IndexOf('\r') >= 0 || sample.IndexOf('\n') >= 0 || sample.IndexOf('\u0085') >= 0;
                    if (hasTerminator && !virtualResult.IsBlocked) { consistent = false; }
                }
            }
            catch (Exception)
            {
                noException = false;
            }
            CheckTrue("robustness: no exception on 20000 random inputs", noException);
            CheckTrue("robustness: line terminators are always blocked", consistent);
        }
    }
}
