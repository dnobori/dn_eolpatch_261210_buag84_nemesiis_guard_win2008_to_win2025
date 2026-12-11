// ============================================================================
//  NemesIIS Guard 管理ツール - ConfigTextPreserver.cs
//  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
//
//  XML の設定ファイル (ルート web.config) を、「変更した部分だけ」書き換えるための仕組み。
//
//  背景:
//    XML 文書 (XmlDocument) を XML ライターでそのまま保存すると、内容 (意味) は同じでも、
//    変更していない行の細かい書式 (属性を囲む引用符の種類、属性の間の空白の数、
//    "/>" の前の空白、複数行に分けて書かれたタグ、XML 宣言の書き方) が、標準の形に
//    書き直されてしまう。設定ファイルを導入の前後で比べたとき、本パッチと関係のない行まで
//    違って見えるのは、管理者にとって不安の元になる。
//
//  方針:
//    1. 読み込んだ時点で、元のファイルの文字列の中での「各ノードの位置」を調べ、
//       XML 文書のノードと 1 対 1 に対応付けておく (SourceTextMap)。
//    2. 編集そのものは、これまでどおり XML 文書に対して行う (RootConfigEditor)。
//    3. 保存するときは、編集後の XML 文書をたどりながら、
//         - 元からあるノード        → 元のファイルの文字列を、そのまま写す
//         - 属性が変わった要素      → 開始タグのうち、変わった属性の部分だけを直す
//         - 新しく追加されたノード  → 標準の形で書き出す
//       として、新しい内容を組み立てる。取り除かれたノードは、たどられないので出力されない。
//    4. 組み立てた内容を XML として読み直し、編集後の XML 文書と完全に同じ内容になることを
//       確かめてから採用する。少しでも違う場合や、途中で何か問題があった場合は、この仕組みを
//       使わず、XML ライターによる通常の保存を行う (呼び出し側の ConfigDocument.Save を参照)。
//       つまり、この仕組みが原因で、設定ファイルの内容 (意味) が変わることはない。
//
//  構文は C# 2.0 の範囲のみ。
// ============================================================================
using System;
using System.Collections.Generic;
using System.Text;
using System.Xml;

namespace NemesIISGuard
{
    /// <summary>
    /// 元のファイルの文字列の中での、属性 1 つ分の位置。
    /// データ構造: 位置はすべて、文字列の先頭からの文字数 (0 始まり)。
    /// </summary>
    internal sealed class SourceAttribute
    {
        /// <summary>属性名 (接頭辞付きの場合は "接頭辞:名前")。</summary>
        public string Name;
        /// <summary>属性の手前の空白の始まり (属性を取り除くときは、ここから End の手前までを削る)。</summary>
        public int Start;
        /// <summary>値の始まり (開き引用符の次)。</summary>
        public int ValueStart;
        /// <summary>値の終わり (閉じ引用符の位置)。</summary>
        public int ValueEnd;
        /// <summary>値を囲んでいる引用符 (" または ')。</summary>
        public char Quote;
        /// <summary>属性の終わり (閉じ引用符の次)。</summary>
        public int End;
        /// <summary>読み込んだ時点の値 (XML 文書から写したもの。変更されたかどうかの判定に使う)。</summary>
        public string OriginalValue;
    }

    /// <summary>
    /// 元のファイルの文字列の中での、ノード 1 つ分の位置。
    /// データ構造: Start 以上 End 未満が、このノード全体 (要素なら開始タグから終了タグまで) の範囲。
    /// </summary>
    internal sealed class SourceNode
    {
        /// <summary>ノードの種類 (Element / Text / Comment / CDATA / ProcessingInstruction のいずれか)。</summary>
        public XmlNodeType Kind;
        /// <summary>ノードの始まり。</summary>
        public int Start;
        /// <summary>ノードの終わり (この位置は含まない)。</summary>
        public int End;
        /// <summary>要素名 (要素の場合のみ)。</summary>
        public string Name;
        /// <summary>要素名の終わり (要素の場合のみ。属性が無い要素へ属性を足す位置)。</summary>
        public int NameEnd;
        /// <summary>開始タグの終わり (要素の場合のみ。"&gt;" の次)。</summary>
        public int StartTagEnd;
        /// <summary>終了タグの始まり (要素の場合のみ)。空要素タグ (&lt;x /&gt;) の場合は -1。</summary>
        public int EndTagStart;
        /// <summary>属性の一覧 (要素の場合のみ。書かれている順)。</summary>
        public List<SourceAttribute> Attributes;
        /// <summary>子ノードの一覧 (要素の場合のみ。書かれている順)。</summary>
        public List<SourceNode> Children;
        /// <summary>読み込んだ時点の値 (要素以外の場合のみ。XML 文書から写したもの)。</summary>
        public string OriginalValue;
    }

    /// <summary>
    /// XML の文字列を先頭から順に読み、ノードの位置を調べる (内容の解釈はしない)。
    /// 対象は、XML パーサーで正しく読めることが分かっている文書だけ。
    /// 想定していない書き方に出会った場合は FormatException を投げる (呼び出し側は、この仕組みを使わない)。
    /// </summary>
    internal sealed class XmlSourceScanner
    {
        /// <summary>調べる対象の文字列。</summary>
        private readonly string text;
        /// <summary>現在の読み取り位置。</summary>
        private int position;

        private XmlSourceScanner(string text)
        {
            this.text = text;
            this.position = 0;
        }

        /// <summary>
        /// 文書全体を調べて、最上位の要素の位置情報を返す (子孫の位置情報を含む)。
        /// </summary>
        /// <param name="text">XML 文書の文字列。</param>
        /// <returns>最上位の要素。</returns>
        public static SourceNode ScanDocumentElement(string text)
        {
            XmlSourceScanner scanner = new XmlSourceScanner(text);
            List<SourceNode> topLevel = new List<SourceNode>();
            scanner.ScanContent(topLevel);
            if (scanner.position != text.Length)
            {
                throw new FormatException("対応する開始タグの無い終了タグがあります。");
            }
            SourceNode root = null;
            for (int i = 0; i < topLevel.Count; i++)
            {
                if (topLevel[i].Kind != XmlNodeType.Element) { continue; }
                if (root != null) { throw new FormatException("最上位の要素が複数あります。"); }
                root = topLevel[i];
            }
            if (root == null) { throw new FormatException("最上位の要素がありません。"); }
            return root;
        }

        /// <summary>XML の空白文字 (空白、タブ、改行) か。</summary>
        public static bool IsXmlWhitespace(char value)
        {
            return value == ' ' || value == '\t' || value == '\r' || value == '\n';
        }

        /// <summary>現在位置の文字を返す。文書の終わりを越えていれば例外。</summary>
        private char Current()
        {
            if (this.position >= this.text.Length) { throw new FormatException("文書が途中で終わっています。"); }
            return this.text[this.position];
        }

        /// <summary>現在位置が、指定の文字列で始まっているか。</summary>
        private bool StartsWith(string value)
        {
            return String.CompareOrdinal(this.text, this.position, value, 0, value.Length) == 0;
        }

        /// <summary>空白を読み飛ばす。</summary>
        private void SkipWhitespace()
        {
            while (this.position < this.text.Length && IsXmlWhitespace(this.text[this.position])) { this.position++; }
        }

        /// <summary>要素名または属性名を読む (空白や記号の手前まで)。</summary>
        /// <returns>読み取った名前。</returns>
        private string ScanName()
        {
            int start = this.position;
            while (this.position < this.text.Length)
            {
                char value = this.text[this.position];
                if (IsXmlWhitespace(value) || value == '=' || value == '/' || value == '>' || value == '<'
                    || value == '"' || value == '\'')
                {
                    break;
                }
                this.position++;
            }
            if (this.position == start) { throw new FormatException("名前がありません。"); }
            return this.text.Substring(start, this.position - start);
        }

        /// <summary>要素以外のノード 1 つ分の位置情報を作る。</summary>
        private static SourceNode CreateSimpleNode(XmlNodeType kind, int start, int end)
        {
            SourceNode node = new SourceNode();
            node.Kind = kind;
            node.Start = start;
            node.End = end;
            node.EndTagStart = -1;
            return node;
        }

        /// <summary>コメントなど、決まった文字列で終わるノードを読む。</summary>
        /// <param name="kind">ノードの種類。</param>
        /// <param name="openLength">始まりの記号の長さ (例: コメントの始まりの記号は 4 文字)。</param>
        /// <param name="close">終わりの記号。</param>
        /// <returns>読み取ったノードの位置情報。</returns>
        private SourceNode ScanDelimited(XmlNodeType kind, int openLength, string close)
        {
            int end = this.text.IndexOf(close, this.position + openLength, StringComparison.Ordinal);
            if (end < 0) { throw new FormatException("ノードが閉じられていません。"); }
            SourceNode node = CreateSimpleNode(kind, this.position, end + close.Length);
            this.position = node.End;
            return node;
        }

        /// <summary>
        /// 要素の中身 (または文書の最上位) を、終了タグの手前まで読む。
        /// </summary>
        /// <param name="nodes">読み取ったノードの追加先。</param>
        private void ScanContent(List<SourceNode> nodes)
        {
            while (this.position < this.text.Length)
            {
                if (this.text[this.position] != '<')
                {
                    // 次のタグの手前までが、テキスト (空白だけのものを含む) 1 つ分。
                    int next = this.text.IndexOf('<', this.position);
                    if (next < 0) { next = this.text.Length; }
                    nodes.Add(CreateSimpleNode(XmlNodeType.Text, this.position, next));
                    this.position = next;
                }
                else if (this.StartsWith("</"))
                {
                    return;     // 終了タグ (呼び出し元が読む)
                }
                else if (this.StartsWith("<!--"))
                {
                    nodes.Add(this.ScanDelimited(XmlNodeType.Comment, 4, "-->"));
                }
                else if (this.StartsWith("<![CDATA["))
                {
                    nodes.Add(this.ScanDelimited(XmlNodeType.CDATA, 9, "]]>"));
                }
                else if (this.StartsWith("<?"))
                {
                    nodes.Add(this.ScanDelimited(XmlNodeType.ProcessingInstruction, 2, "?>"));
                }
                else if (this.StartsWith("<!"))
                {
                    throw new FormatException("文書型宣言 (DOCTYPE) のある文書には対応していません。");
                }
                else
                {
                    nodes.Add(this.ScanElement());
                }
            }
        }

        /// <summary>
        /// 要素 1 つ分 (開始タグ、中身、終了タグ) を読む。現在位置は "&lt;" にあること。
        /// </summary>
        /// <returns>読み取った要素の位置情報。</returns>
        private SourceNode ScanElement()
        {
            SourceNode node = new SourceNode();
            node.Kind = XmlNodeType.Element;
            node.Start = this.position;
            node.EndTagStart = -1;
            node.Attributes = new List<SourceAttribute>();
            node.Children = new List<SourceNode>();

            this.position++;                    // "<"
            node.Name = this.ScanName();
            node.NameEnd = this.position;

            // 属性を順に読む。
            while (true)
            {
                int whitespaceStart = this.position;
                this.SkipWhitespace();
                char current = this.Current();
                if (current == '>')
                {
                    this.position++;
                    node.StartTagEnd = this.position;
                    break;
                }
                if (current == '/')
                {
                    // 空要素タグ (<x ... />)
                    this.position++;
                    if (this.Current() != '>') { throw new FormatException("タグの終わりが正しくありません。"); }
                    this.position++;
                    node.StartTagEnd = this.position;
                    node.End = this.position;
                    return node;
                }
                if (whitespaceStart == this.position) { throw new FormatException("属性の前に空白がありません。"); }

                SourceAttribute attribute = new SourceAttribute();
                attribute.Start = whitespaceStart;
                attribute.Name = this.ScanName();
                this.SkipWhitespace();
                if (this.Current() != '=') { throw new FormatException("属性に = がありません。"); }
                this.position++;
                this.SkipWhitespace();
                char quote = this.Current();
                if (quote != '"' && quote != '\'') { throw new FormatException("属性の値が引用符で囲まれていません。"); }
                attribute.Quote = quote;
                this.position++;
                attribute.ValueStart = this.position;
                int close = this.text.IndexOf(quote, this.position);
                if (close < 0) { throw new FormatException("属性の値が閉じられていません。"); }
                attribute.ValueEnd = close;
                this.position = close + 1;
                attribute.End = this.position;
                node.Attributes.Add(attribute);
            }

            // 中身と終了タグを読む。
            this.ScanContent(node.Children);
            if (!this.StartsWith("</")) { throw new FormatException("要素が閉じられていません: " + node.Name); }
            node.EndTagStart = this.position;
            this.position += 2;                 // "</"
            string closingName = this.ScanName();
            if (closingName != node.Name) { throw new FormatException("開始タグと終了タグの名前が合いません: " + node.Name); }
            this.SkipWhitespace();
            if (this.Current() != '>') { throw new FormatException("終了タグが閉じられていません: " + node.Name); }
            this.position++;
            node.End = this.position;
            return node;
        }
    }

    /// <summary>
    /// 元のファイルの内容と、読み込んだ XML 文書のノードとの対応表。
    /// 編集後の XML 文書から、「変更した部分だけが違う」ファイルの内容を組み立てる。
    /// </summary>
    internal sealed class SourceTextMap
    {
        /// <summary>元のファイルの内容 (BOM を除いた部分を文字列にしたもの)。</summary>
        private string text;
        /// <summary>元のファイルの文字コード。</summary>
        private Encoding encoding;
        /// <summary>元のファイルの先頭にあった BOM (無ければ長さ 0)。</summary>
        private byte[] preamble;
        /// <summary>最上位の要素の位置情報。</summary>
        private SourceNode root;
        /// <summary>XML 文書のノード → 元のファイルでの位置情報。</summary>
        private Dictionary<XmlNode, SourceNode> nodes;

        private SourceTextMap()
        {
        }

        /// <summary>
        /// 対応表を作る。作れない場合 (想定していない書き方、文字コードを特定できない場合など) は null を返す。
        /// </summary>
        /// <param name="content">元のファイルの内容 (バイト列)。</param>
        /// <param name="document">同じファイルを読み込んだ XML 文書 (空白を保持して読み込んだもの。まだ編集していないこと)。</param>
        /// <returns>対応表、または null。</returns>
        public static SourceTextMap TryCreate(byte[] content, XmlDocument document)
        {
            try
            {
                SourceTextMap map = new SourceTextMap();
                if (!map.Decode(content)) { return null; }
                if (document.DocumentElement == null) { return null; }

                map.root = XmlSourceScanner.ScanDocumentElement(map.text);
                map.nodes = new Dictionary<XmlNode, SourceNode>();
                if (!map.Bind(document.DocumentElement, map.root)) { return null; }

                // 自前で文字列にした内容が、XML パーサーがファイルから読んだ内容と同じであることを確かめる。
                XmlDocument second = new XmlDocument();
                second.PreserveWhitespace = true;
                second.LoadXml(map.text);
                if (!String.Equals(second.OuterXml, document.OuterXml, StringComparison.Ordinal)) { return null; }
                return map;
            }
            catch (Exception)
            {
                return null;    // この仕組みを使わない (通常の保存を行う)
            }
        }

        /// <summary>
        /// バイト列を文字列にする。BOM と XML 宣言から文字コードを決める。
        /// </summary>
        /// <param name="content">元のファイルの内容。</param>
        /// <returns>元のバイト列を正確に再現できる形で文字列にできた場合は true。</returns>
        private bool Decode(byte[] content)
        {
            int offset = 0;
            if (content.Length >= 3 && content[0] == 0xEF && content[1] == 0xBB && content[2] == 0xBF)
            {
                this.encoding = new UTF8Encoding(false, true);              // UTF-8 (BOM あり)
                offset = 3;
            }
            else if (content.Length >= 2 && content[0] == 0xFF && content[1] == 0xFE)
            {
                this.encoding = new UnicodeEncoding(false, false, true);    // UTF-16 (リトル エンディアン)
                offset = 2;
            }
            else if (content.Length >= 2 && content[0] == 0xFE && content[1] == 0xFF)
            {
                this.encoding = new UnicodeEncoding(true, false, true);     // UTF-16 (ビッグ エンディアン)
                offset = 2;
            }
            else
            {
                string declared = ReadDeclaredEncoding(content);
                if (declared.Length == 0 || String.Compare(declared, "utf-8", StringComparison.OrdinalIgnoreCase) == 0)
                {
                    this.encoding = new UTF8Encoding(false, true);          // UTF-8 (BOM なし)
                }
                else
                {
                    this.encoding = Encoding.GetEncoding(declared);         // 知らない名前なら例外 (呼び出し元で null にする)
                }
            }
            this.preamble = new byte[offset];
            Array.Copy(content, this.preamble, offset);
            this.text = this.encoding.GetString(content, offset, content.Length - offset);

            // 文字列を元の文字コードへ戻したとき、元のバイト列と 1 バイトも違わないことを確かめる。
            byte[] again = this.encoding.GetBytes(this.text);
            if (again.Length != content.Length - offset) { return false; }
            for (int i = 0; i < again.Length; i++)
            {
                if (again[i] != content[offset + i]) { return false; }
            }
            return true;
        }

        /// <summary>
        /// ファイルの先頭にある XML 宣言から、encoding の指定を読む。
        /// </summary>
        /// <param name="content">元のファイルの内容。</param>
        /// <returns>文字コードの名前。XML 宣言や encoding の指定が無ければ空文字列。</returns>
        private static string ReadDeclaredEncoding(byte[] content)
        {
            int length = Math.Min(content.Length, 512);
            StringBuilder head = new StringBuilder(length);
            for (int i = 0; i < length; i++) { head.Append((char)content[i]); }
            string start = head.ToString();
            if (!start.StartsWith("<?xml", StringComparison.Ordinal)) { return ""; }
            int end = start.IndexOf("?>", StringComparison.Ordinal);
            if (end < 0) { return ""; }
            string declaration = start.Substring(0, end);
            int index = declaration.IndexOf("encoding", StringComparison.Ordinal);
            if (index < 0) { return ""; }
            index += "encoding".Length;
            while (index < declaration.Length && XmlSourceScanner.IsXmlWhitespace(declaration[index])) { index++; }
            if (index >= declaration.Length || declaration[index] != '=') { return ""; }
            index++;
            while (index < declaration.Length && XmlSourceScanner.IsXmlWhitespace(declaration[index])) { index++; }
            if (index >= declaration.Length) { return ""; }
            char quote = declaration[index];
            if (quote != '"' && quote != '\'') { return ""; }
            int close = declaration.IndexOf(quote, index + 1);
            if (close < 0) { return ""; }
            return declaration.Substring(index + 1, close - index - 1).Trim();
        }

        /// <summary>
        /// XML 文書の要素と、元のファイルでの位置情報を対応付ける (子孫も順にたどる)。
        /// </summary>
        /// <param name="element">XML 文書の要素。</param>
        /// <param name="source">同じ要素の、元のファイルでの位置情報。</param>
        /// <returns>名前、属性、子ノードの並びがすべて一致して、対応付けられた場合は true。</returns>
        private bool Bind(XmlElement element, SourceNode source)
        {
            if (element.Name != source.Name) { return false; }
            if (element.Attributes.Count != source.Attributes.Count) { return false; }
            for (int i = 0; i < source.Attributes.Count; i++)
            {
                XmlAttribute attribute = element.Attributes[i];
                if (attribute.Name != source.Attributes[i].Name) { return false; }
                source.Attributes[i].OriginalValue = attribute.Value;
            }
            this.nodes[element] = source;

            int index = 0;
            for (XmlNode child = element.FirstChild; child != null; child = child.NextSibling)
            {
                if (index >= source.Children.Count) { return false; }
                SourceNode childSource = source.Children[index];
                index++;
                switch (child.NodeType)
                {
                    case XmlNodeType.Element:
                        if (childSource.Kind != XmlNodeType.Element) { return false; }
                        if (!this.Bind((XmlElement)child, childSource)) { return false; }
                        break;
                    case XmlNodeType.Text:
                    case XmlNodeType.Whitespace:
                    case XmlNodeType.SignificantWhitespace:
                        if (childSource.Kind != XmlNodeType.Text) { return false; }
                        this.BindSimpleNode(child, childSource);
                        break;
                    case XmlNodeType.Comment:
                    case XmlNodeType.CDATA:
                    case XmlNodeType.ProcessingInstruction:
                        if (childSource.Kind != child.NodeType) { return false; }
                        this.BindSimpleNode(child, childSource);
                        break;
                    default:
                        return false;   // 実体参照など、想定していない種類のノード
                }
            }
            return index == source.Children.Count;
        }

        /// <summary>要素以外のノードを対応付ける。</summary>
        private void BindSimpleNode(XmlNode node, SourceNode source)
        {
            source.OriginalValue = node.Value;
            this.nodes[node] = source;
        }

        /// <summary>
        /// 編集後の XML 文書から、ファイルへ書く内容 (バイト列) を組み立てる。
        /// 変更していない部分は、元のファイルの内容がそのまま使われる。
        /// </summary>
        /// <param name="document">編集後の XML 文書 (TryCreate に渡したものと同じ文書)。</param>
        /// <returns>ファイルへ書く内容。組み立てられない場合は null。</returns>
        public byte[] TryBuild(XmlDocument document)
        {
            try
            {
                XmlElement rootElement = document.DocumentElement;
                SourceNode rootSource;
                if (rootElement == null) { return null; }
                if (!this.nodes.TryGetValue(rootElement, out rootSource) || rootSource != this.root) { return null; }

                StringBuilder output = new StringBuilder(this.text.Length + 1024);
                output.Append(this.text, 0, this.root.Start);                   // 最上位の要素より前 (XML 宣言、コメントなど)
                this.AppendNode(output, rootElement);
                output.Append(this.text, this.root.End, this.text.Length - this.root.End);   // 最上位の要素より後

                byte[] body = this.encoding.GetBytes(output.ToString());
                byte[] result = new byte[this.preamble.Length + body.Length];
                Array.Copy(this.preamble, 0, result, 0, this.preamble.Length);
                Array.Copy(body, 0, result, this.preamble.Length, body.Length);
                return result;
            }
            catch (Exception)
            {
                return null;    // この仕組みを使わない (通常の保存を行う)
            }
        }

        /// <summary>
        /// ノード 1 つ分 (子孫を含む) を出力する。
        /// </summary>
        /// <param name="output">出力先。</param>
        /// <param name="node">編集後の XML 文書のノード。</param>
        private void AppendNode(StringBuilder output, XmlNode node)
        {
            SourceNode source;
            if (!this.nodes.TryGetValue(node, out source))
            {
                // 新しく追加されたノード: 空白はそのまま、それ以外は標準の形で書き出す。
                if (node.NodeType == XmlNodeType.Whitespace || node.NodeType == XmlNodeType.SignificantWhitespace)
                {
                    output.Append(node.Value);
                }
                else if (node.NodeType == XmlNodeType.Element)
                {
                    this.AppendNewElement(output, (XmlElement)node);
                }
                else
                {
                    output.Append(node.OuterXml);
                }
                return;
            }

            if (node.NodeType != XmlNodeType.Element)
            {
                // 元からある、要素以外のノード (空白、コメントなど): 元の文字列をそのまま写す。
                if (String.Equals(node.Value, source.OriginalValue, StringComparison.Ordinal))
                {
                    output.Append(this.text, source.Start, source.End - source.Start);
                }
                else
                {
                    output.Append(node.OuterXml);
                }
                return;
            }

            XmlElement element = (XmlElement)node;
            string startTag = this.BuildStartTag(element, source);
            if (source.EndTagStart < 0)
            {
                // 元は空要素タグ (<x ... />)。
                if (!element.HasChildNodes)
                {
                    output.Append(startTag);
                    return;
                }
                // 子が追加された: 末尾の "/>" を ">" に替えて、中身と終了タグを書く。
                int cut = startTag.Length - 2;
                while (cut > 0 && XmlSourceScanner.IsXmlWhitespace(startTag[cut - 1])) { cut--; }
                output.Append(startTag, 0, cut);
                output.Append('>');
                this.AppendChildren(output, element);
                output.Append("</").Append(element.Name).Append('>');
                return;
            }

            output.Append(startTag);
            this.AppendChildren(output, element);
            output.Append(this.text, source.EndTagStart, source.End - source.EndTagStart);   // 元の終了タグ
        }

        /// <summary>
        /// 新しく追加された要素を、標準の形 (属性は二重引用符、空要素は " /&gt;") で出力する。
        /// 名前空間の宣言は足さない (新しい要素は、親と同じ名前空間に作られているため)。
        /// </summary>
        /// <param name="output">出力先。</param>
        /// <param name="element">新しく追加された要素。</param>
        private void AppendNewElement(StringBuilder output, XmlElement element)
        {
            output.Append('<');
            output.Append(element.Name);
            for (int i = 0; i < element.Attributes.Count; i++)
            {
                XmlAttribute attribute = element.Attributes[i];
                output.Append(' ');
                output.Append(attribute.Name);
                output.Append("=\"");
                output.Append(EscapeAttributeValue(attribute.Value, '"'));
                output.Append('"');
            }
            if (!element.HasChildNodes && element.IsEmpty)
            {
                output.Append(" />");
                return;
            }
            output.Append('>');
            this.AppendChildren(output, element);
            output.Append("</").Append(element.Name).Append('>');
        }

        /// <summary>要素の子ノードを、現在の並びの順に出力する。</summary>
        private void AppendChildren(StringBuilder output, XmlElement element)
        {
            for (XmlNode child = element.FirstChild; child != null; child = child.NextSibling)
            {
                this.AppendNode(output, child);
            }
        }

        /// <summary>
        /// 元からある要素の開始タグを作る。属性が変わっていなければ、元の文字列そのまま。
        /// 変わっている場合は、変わった属性の部分だけを直す (ほかの属性の書式は保つ)。
        /// </summary>
        /// <param name="element">編集後の要素。</param>
        /// <param name="source">元のファイルでの位置情報。</param>
        /// <returns>開始タグの文字列 ("&lt;" から "&gt;" まで)。</returns>
        private string BuildStartTag(XmlElement element, SourceNode source)
        {
            int originalCount = source.Attributes.Count;
            bool unchanged = (element.Attributes.Count == originalCount);
            for (int i = 0; unchanged && i < originalCount; i++)
            {
                XmlAttribute current = element.Attributes[i];
                SourceAttribute original = source.Attributes[i];
                if (current.Name != original.Name
                    || !String.Equals(current.Value, original.OriginalValue, StringComparison.Ordinal))
                {
                    unchanged = false;
                }
            }
            if (unchanged)
            {
                return this.text.Substring(source.Start, source.StartTagEnd - source.Start);
            }

            StringBuilder tag = new StringBuilder();
            int cursor = source.Start;      // 元の文字列のうち、ここより前は出力済み

            // (1) 元からある属性: 取り除かれたものは削り、値が変わったものは値だけを置き換える。
            for (int i = 0; i < originalCount; i++)
            {
                SourceAttribute original = source.Attributes[i];
                XmlAttribute current = element.GetAttributeNode(original.Name);
                if (current == null)
                {
                    tag.Append(this.text, cursor, original.Start - cursor);
                    cursor = original.End;
                }
                else if (!String.Equals(current.Value, original.OriginalValue, StringComparison.Ordinal))
                {
                    tag.Append(this.text, cursor, original.ValueStart - cursor);
                    tag.Append(EscapeAttributeValue(current.Value, original.Quote));
                    cursor = original.ValueEnd;
                }
            }

            // (2) 新しい属性: 最後の属性の直後 (属性が無ければ要素名の直後) に、標準の形で足す。
            int insertion = (originalCount > 0) ? source.Attributes[originalCount - 1].End : source.NameEnd;
            if (cursor < insertion)
            {
                tag.Append(this.text, cursor, insertion - cursor);
                cursor = insertion;
            }
            for (int i = 0; i < element.Attributes.Count; i++)
            {
                XmlAttribute current = element.Attributes[i];
                if (HasAttribute(source, current.Name)) { continue; }
                tag.Append(' ');
                tag.Append(current.Name);
                tag.Append("=\"");
                tag.Append(EscapeAttributeValue(current.Value, '"'));
                tag.Append('"');
            }

            // (3) 残り (空白と、タグの終わりの記号)。
            tag.Append(this.text, cursor, source.StartTagEnd - cursor);
            return tag.ToString();
        }

        /// <summary>元の開始タグに、その名前の属性があったか。</summary>
        private static bool HasAttribute(SourceNode source, string name)
        {
            for (int i = 0; i < source.Attributes.Count; i++)
            {
                if (source.Attributes[i].Name == name) { return true; }
            }
            return false;
        }

        /// <summary>
        /// 属性の値を、XML の属性値として書ける形にする (特別な意味を持つ文字を置き換える)。
        /// </summary>
        /// <param name="value">属性の値。</param>
        /// <param name="quote">値を囲む引用符 (" または ')。</param>
        /// <returns>置き換え後の文字列。</returns>
        private static string EscapeAttributeValue(string value, char quote)
        {
            StringBuilder builder = new StringBuilder(value.Length + 16);
            for (int i = 0; i < value.Length; i++)
            {
                char current = value[i];
                switch (current)
                {
                    case '&': builder.Append("&amp;"); break;
                    case '<': builder.Append("&lt;"); break;
                    case '>': builder.Append("&gt;"); break;
                    case '"':
                        if (quote == '"') { builder.Append("&quot;"); } else { builder.Append(current); }
                        break;
                    case '\'':
                        if (quote == '\'') { builder.Append("&apos;"); } else { builder.Append(current); }
                        break;
                    case '\r': builder.Append("&#xD;"); break;
                    case '\n': builder.Append("&#xA;"); break;
                    case '\t': builder.Append("&#x9;"); break;
                    default: builder.Append(current); break;
                }
            }
            return builder.ToString();
        }
    }
}
