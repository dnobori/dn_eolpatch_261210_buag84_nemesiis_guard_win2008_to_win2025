// ============================================================================
//  NemesIIS Guard 管理ツール - RootConfigEditor.cs
//  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
//
//  ルート web.config (%windir%\Microsoft.NET\Framework[64]\v*\Config\web.config) の編集。
//    - <system.web>/<httpModules> へのモジュール登録・解除 (クラシック パイプライン用)
//    - <appSettings> の値の設定・削除 (本パッチの動作設定、レガシー パス処理の無効化)
//    - <system.web>/<httpRuntime> の属性の設定・削除 (X-AspNet-Version の抑止)
//
//  方針:
//    - 既存の書式 (空白・改行・文字コード・BOM の有無) をそのまま保つ。
//      変更していない行は、1 文字も変えない (仕組みは ConfigTextPreserver.cs を参照)。
//    - 書き換える前に、必ず日時付きのバックアップを同じフォルダーに作る。
//    - いったん別名で書き出し、XML として読み直せることを確かめてから置き換える
//      (壊れた設定ファイルを残さないため。ルート web.config が壊れると、
//       サーバー上のすべての ASP.NET アプリケーションが動かなくなる)。
//    - 追加した内容は、解除コマンドで追加前と同じ状態へ戻せる。
//
//  構文は C# 2.0 の範囲のみ。
// ============================================================================
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Xml;

namespace NemesIISGuard
{
    /// <summary>
    /// 読み込んだ XML 設定ファイル 1 つ分。
    /// データ構造: ファイルのパス、XML 文書、元のファイルに BOM があったかどうか、元のファイルの改行の種類、
    /// 元のファイルの内容との対応表 (編集のために読み込んだ場合のみ)。
    /// </summary>
    internal sealed class ConfigDocument
    {
        /// <summary>ファイルのフル パス。</summary>
        public string Path;
        /// <summary>読み込んだ XML 文書 (空白を保持)。</summary>
        public XmlDocument Document;
        /// <summary>元のファイルの先頭に UTF-8 の BOM があったか。</summary>
        public bool HadByteOrderMark;
        /// <summary>新しく入れる改行に使う文字列 (元のファイルの改行に合わせる。通常は CR+LF)。</summary>
        public string NewLine;
        /// <summary>元のファイルの内容との対応表 (書式を保って書き戻すためのもの)。使えない場合は null。</summary>
        private SourceTextMap sourceMap;

        /// <summary>
        /// XML 設定ファイルを、空白・改行をそのまま保つ形で読み込む (内容を調べるだけの場合に使う)。
        /// </summary>
        /// <param name="path">ファイルのフル パス。</param>
        /// <returns>読み込んだ文書。</returns>
        public static ConfigDocument Load(string path)
        {
            return Load(path, false);
        }

        /// <summary>
        /// XML 設定ファイルを、編集するために読み込む。
        /// 「変更した部分だけ」を書き換えられるように、元のファイルの内容との対応表も用意する。
        /// </summary>
        /// <param name="path">ファイルのフル パス。</param>
        /// <returns>読み込んだ文書。</returns>
        public static ConfigDocument LoadForEdit(string path)
        {
            return Load(path, true);
        }

        /// <summary>XML 設定ファイルを読み込む (共通の処理)。</summary>
        /// <param name="path">ファイルのフル パス。</param>
        /// <param name="forEdit">編集するために読み込むなら true (対応表を用意する)。</param>
        /// <returns>読み込んだ文書。</returns>
        private static ConfigDocument Load(string path, bool forEdit)
        {
            ConfigDocument result = new ConfigDocument();
            result.Path = path;
            byte[] content = ReadAllBytesShared(path);
            result.HadByteOrderMark = content.Length >= 3 && content[0] == 0xEF && content[1] == 0xBB && content[2] == 0xBF;
            result.NewLine = DetectNewLine(content);
            XmlDocument document = new XmlDocument();
            document.PreserveWhitespace = true;   // 既存の書式 (空白・改行) をそのまま保つ
            document.Load(path);
            result.Document = document;
            if (forEdit)
            {
                result.sourceMap = SourceTextMap.TryCreate(content, document);
            }
            return result;
        }

        /// <summary>ファイルの内容をすべて読む (ほかのプロセスが開いているファイルも読めるようにする)。</summary>
        /// <param name="path">ファイルのフル パス。</param>
        /// <returns>ファイルの内容。</returns>
        private static byte[] ReadAllBytesShared(string path)
        {
            FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            try
            {
                byte[] content = new byte[(int)stream.Length];
                int total = 0;
                while (total < content.Length)
                {
                    int read = stream.Read(content, total, content.Length - total);
                    if (read <= 0) { break; }
                    total += read;
                }
                if (total != content.Length)
                {
                    byte[] shorter = new byte[total];
                    Array.Copy(content, shorter, total);
                    content = shorter;
                }
                return content;
            }
            finally
            {
                stream.Close();
            }
        }

        /// <summary>
        /// 元のファイルの改行の種類を調べる。
        /// </summary>
        /// <param name="content">元のファイルの内容。</param>
        /// <returns>改行がすべて LF だけのファイルなら "\n"、それ以外 (CR+LF のファイル、改行の無いファイルなど) は "\r\n"。</returns>
        private static string DetectNewLine(byte[] content)
        {
            int lineFeeds = 0;          // LF の数
            int carriageReturns = 0;    // CR の数
            bool littleEndian = content.Length >= 2 && content[0] == 0xFF && content[1] == 0xFE;
            bool bigEndian = content.Length >= 2 && content[0] == 0xFE && content[1] == 0xFF;
            if (littleEndian || bigEndian)
            {
                // UTF-16 のファイル: 2 バイトで 1 文字なので、2 バイトずつ調べる。
                for (int i = 2; i + 1 < content.Length; i += 2)
                {
                    int low = littleEndian ? content[i] : content[i + 1];
                    int high = littleEndian ? content[i + 1] : content[i];
                    if (high != 0) { continue; }
                    if (low == 0x0A) { lineFeeds++; }
                    else if (low == 0x0D) { carriageReturns++; }
                }
            }
            else
            {
                for (int i = 0; i < content.Length; i++)
                {
                    if (content[i] == 0x0A) { lineFeeds++; }
                    else if (content[i] == 0x0D) { carriageReturns++; }
                }
            }
            return (lineFeeds > 0 && carriageReturns == 0) ? "\n" : "\r\n";
        }

        /// <summary>
        /// 新しい要素の手前に入れる字下げ (改行 + 空白) を作る。
        /// 字下げを写せる要素が近くに無い場合にだけ使われる (ある場合は、その要素と同じ字下げにそろえる)。
        /// </summary>
        /// <param name="level">字下げの深さ (1 段につき空白 4 つ)。</param>
        /// <returns>改行 + 空白の文字列。</returns>
        public string Indent(int level)
        {
            return this.NewLine + new String(' ', 4 * level);
        }

        /// <summary>&lt;configuration&gt; 要素 (文書の最上位要素) を返す。違う文書なら例外。</summary>
        /// <returns>最上位要素。</returns>
        public XmlElement ConfigurationRoot()
        {
            XmlElement root = this.Document.DocumentElement;
            if (root == null || root.Name != "configuration")
            {
                throw new InvalidOperationException("<configuration> が見つかりません。構成ファイルではない可能性があります: " + this.Path);
            }
            return root;
        }

        /// <summary>
        /// 文書をファイルへ安全に書き戻す。
        /// 別名で書き出し → 読み直して検証 → 元のファイルへ上書き、の順で行う。
        /// まず「変更した部分だけ」を書き換えた内容を作り、それが編集後の文書と完全に同じ内容であることを
        /// 確かめられた場合は、それを使う (変更していない行は、元のファイルと 1 文字も変わらない)。
        /// 確かめられない場合は、XML ライターで文書全体を書き出す (内容は同じだが、属性の引用符や空白などの
        /// 細かい書式が標準の形になる)。この場合、文字コードは元の宣言に合わせ、UTF-8 の場合は BOM の有無も
        /// 元のファイルに合わせる。
        /// </summary>
        public void Save()
        {
            string temporaryPath = this.Path + ".NemesIISGuard-new";
            try
            {
                if (!this.TryWritePreservingFormat(temporaryPath))
                {
                    this.WriteWithXmlWriter(temporaryPath);
                }

                // 元のファイルへ上書きする (アクセス許可などは元のファイルのものが保たれる)。
                File.Copy(temporaryPath, this.Path, true);
            }
            finally
            {
                try { if (File.Exists(temporaryPath)) { File.Delete(temporaryPath); } }
                catch (Exception) { }
            }
        }

        /// <summary>
        /// 「変更した部分だけ」を書き換えた内容を、別名のファイルへ書き出す。
        /// 書き出したファイルを XML として読み直し、編集後の文書と完全に同じ内容であることを確かめる。
        /// </summary>
        /// <param name="temporaryPath">書き出し先 (別名のファイル)。</param>
        /// <returns>書き出して、内容を確かめられた場合は true。false の場合は、通常の書き出しを行うこと。</returns>
        private bool TryWritePreservingFormat(string temporaryPath)
        {
            if (this.sourceMap == null) { return false; }
            try
            {
                byte[] content = this.sourceMap.TryBuild(this.Document);
                if (content == null) { return false; }
                File.WriteAllBytes(temporaryPath, content);

                XmlDocument verification = new XmlDocument();
                verification.PreserveWhitespace = true;
                verification.Load(temporaryPath);
                if (verification.DocumentElement == null || verification.DocumentElement.Name != "configuration") { return false; }
                return String.Equals(verification.OuterXml, this.Document.OuterXml, StringComparison.Ordinal);
            }
            catch (Exception)
            {
                return false;
            }
        }

        /// <summary>
        /// XML ライターで文書全体を、別名のファイルへ書き出す (通常の書き出し)。
        /// 書き出したファイルが XML として読めることを確かめる。読めなければ例外。
        /// </summary>
        /// <param name="temporaryPath">書き出し先 (別名のファイル)。</param>
        private void WriteWithXmlWriter(string temporaryPath)
        {
            Encoding encoding = this.ResolveEncoding();
            StreamWriter writer = new StreamWriter(temporaryPath, false, encoding);
            try
            {
                this.Document.Save(writer);
            }
            finally
            {
                writer.Close();
            }

            // 書き出した内容が XML として読めることを確かめる。
            XmlDocument verification = new XmlDocument();
            verification.PreserveWhitespace = true;
            verification.Load(temporaryPath);
            if (verification.DocumentElement == null || verification.DocumentElement.Name != "configuration")
            {
                throw new InvalidOperationException("書き出した内容の検証に失敗しました。元のファイルは変更していません。");
            }
        }

        /// <summary>書き戻しに使う文字コードを決める (XML 宣言の encoding に従う)。</summary>
        private Encoding ResolveEncoding()
        {
            string declared = "";
            XmlDeclaration declaration = this.Document.FirstChild as XmlDeclaration;
            if (declaration != null && declaration.Encoding != null) { declared = declaration.Encoding.Trim(); }
            if (declared.Length == 0 || String.Compare(declared, "utf-8", StringComparison.OrdinalIgnoreCase) == 0)
            {
                return new UTF8Encoding(this.HadByteOrderMark);
            }
            try
            {
                return Encoding.GetEncoding(declared);
            }
            catch (Exception)
            {
                return new UTF8Encoding(this.HadByteOrderMark);
            }
        }
    }

    /// <summary>ルート web.config を編集するコマンド群。</summary>
    internal static class RootConfigEditor
    {
        /// <summary>.NET Framework 4.6.2 以降の「レガシー パス処理」を切り替える appSettings のキー。</summary>
        public const string LegacyPathSwitchKey = "AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling";

        // ------------------------------------------------------------------
        // XML 編集の補助 (書式を崩さずに要素を追加・削除する)
        // ------------------------------------------------------------------

        /// <summary>空白だけのノードか。</summary>
        private static bool IsWhitespaceNode(XmlNode node)
        {
            return node.NodeType == XmlNodeType.Whitespace || node.NodeType == XmlNodeType.SignificantWhitespace;
        }

        /// <summary>親要素の直下にある、指定名の最初の子要素を返す (無ければ null)。</summary>
        /// <param name="parent">親要素。</param>
        /// <param name="name">子要素の名前。</param>
        /// <returns>見つかった子要素、または null。</returns>
        public static XmlElement FindChild(XmlNode parent, string name)
        {
            for (XmlNode node = parent.FirstChild; node != null; node = node.NextSibling)
            {
                if (node.NodeType == XmlNodeType.Element && node.Name == name) { return (XmlElement)node; }
            }
            return null;
        }

        /// <summary>
        /// 親要素の直下にある指定名の子要素を返す。無ければ作って末尾に追加する。
        /// </summary>
        /// <param name="document">対象の XML 文書。</param>
        /// <param name="parent">親要素。</param>
        /// <param name="name">子要素の名前。</param>
        /// <param name="indent">新しく作る場合に前へ入れる空白 (改行 + 字下げ)。</param>
        /// <returns>見つかった、または作成した子要素。</returns>
        private static XmlElement GetOrCreateChild(XmlDocument document, XmlNode parent, string name, string indent)
        {
            XmlElement existing = FindChild(parent, name);
            if (existing != null) { return existing; }

            // 新しい要素は、親と同じ名前空間に作る (<configuration> に xmlns の指定がある文書でも、余分な xmlns="" を出さないため)。
            XmlElement created = document.CreateElement(name, parent.NamespaceURI);
            XmlNode last = parent.LastChild;
            if (last != null && IsWhitespaceNode(last))
            {
                // 親の閉じタグ直前の空白はそのまま残し、その手前に挿入する (余分な空行を作らない)。
                parent.InsertBefore(document.CreateWhitespace(indent), last);
                parent.InsertBefore(created, last);
            }
            else
            {
                // 親の中身が空 (または空白で終わっていない) 場合: 親の閉じタグの手前に、1 段浅い字下げを入れる。
                parent.AppendChild(document.CreateWhitespace(indent));
                parent.AppendChild(created);
                parent.AppendChild(document.CreateWhitespace(ShallowerIndent(indent)));
            }
            return created;
        }

        /// <summary>字下げ文字列 (改行 + 空白) から、1 段浅い字下げを作る (閉じタグ用)。</summary>
        private static string ShallowerIndent(string indent)
        {
            return (indent.Length >= 4 && indent.EndsWith("    ", StringComparison.Ordinal))
                ? indent.Substring(0, indent.Length - 4) : indent;
        }

        /// <summary>要素が「属性なし・中身は空白だけ」なら true。</summary>
        private static bool IsEmptyContainer(XmlElement element)
        {
            if (element.Attributes.Count > 0) { return false; }
            for (XmlNode node = element.FirstChild; node != null; node = node.NextSibling)
            {
                if (!IsWhitespaceNode(node)) { return false; }
            }
            return true;
        }

        /// <summary>要素の末尾に、既存の子要素と同じ字下げで新しい子要素を追加する。</summary>
        /// <param name="document">対象の XML 文書。</param>
        /// <param name="parent">追加先の要素。</param>
        /// <param name="child">追加する子要素。</param>
        /// <param name="defaultIndent">既存の子要素が無い場合に使う字下げ (改行 + 空白)。</param>
        private static void AppendChildWithIndent(XmlDocument document, XmlElement parent, XmlElement child, string defaultIndent)
        {
            XmlNode lastElement = null;
            for (XmlNode node = parent.FirstChild; node != null; node = node.NextSibling)
            {
                if (node.NodeType == XmlNodeType.Element) { lastElement = node; }
            }
            if (lastElement == null)
            {
                XmlNode last = parent.LastChild;
                if (last != null && IsWhitespaceNode(last))
                {
                    parent.InsertBefore(document.CreateWhitespace(defaultIndent), last);
                    parent.InsertBefore(child, last);
                }
                else
                {
                    parent.AppendChild(document.CreateWhitespace(defaultIndent));
                    parent.AppendChild(child);
                    parent.AppendChild(document.CreateWhitespace(ShallowerIndent(defaultIndent)));
                }
                return;
            }
            XmlNode previous = lastElement.PreviousSibling;
            XmlNode indentNode;
            if (previous != null && IsWhitespaceNode(previous))
            {
                indentNode = document.CreateWhitespace(previous.Value);
            }
            else
            {
                indentNode = document.CreateWhitespace(defaultIndent);
            }
            parent.InsertAfter(indentNode, lastElement);
            parent.InsertAfter(child, indentNode);
        }

        /// <summary>要素と、その直前の空白ノードを取り除く。</summary>
        private static void RemoveElementWithIndent(XmlNode element)
        {
            XmlNode parent = element.ParentNode;
            XmlNode previous = element.PreviousSibling;
            if (previous != null && IsWhitespaceNode(previous))
            {
                parent.RemoveChild(previous);
            }
            parent.RemoveChild(element);
        }

        /// <summary>親要素の直下から、「属性の値が一致する子要素」を探す (大文字小文字は区別しない)。</summary>
        /// <param name="parent">親要素。</param>
        /// <param name="elementName">子要素の名前 (例 "add")。</param>
        /// <param name="attributeName">属性の名前 (例 "name")。</param>
        /// <param name="attributeValue">属性の値。</param>
        /// <returns>見つかった要素、または null。</returns>
        public static XmlElement FindChildByAttribute(XmlNode parent, string elementName, string attributeName, string attributeValue)
        {
            for (XmlNode node = parent.FirstChild; node != null; node = node.NextSibling)
            {
                if (node.NodeType != XmlNodeType.Element || node.Name != elementName) { continue; }
                XmlElement element = (XmlElement)node;
                if (String.Compare(element.GetAttribute(attributeName), attributeValue, StringComparison.OrdinalIgnoreCase) == 0)
                {
                    return element;
                }
            }
            return null;
        }

        /// <summary>
        /// &lt;configuration&gt; 直下の &lt;system.web&gt; にある &lt;httpModules&gt; の、&lt;add&gt; 要素の一覧を返す。
        /// (&lt;location&gt; の中の &lt;system.web&gt; は対象にしない。)
        /// </summary>
        /// <param name="root">&lt;configuration&gt; 要素。</param>
        /// <returns>&lt;add&gt; 要素の一覧 (&lt;httpModules&gt; が無ければ空)。</returns>
        private static List<XmlElement> ListHttpModuleEntries(XmlElement root)
        {
            List<XmlElement> result = new List<XmlElement>();
            XmlElement systemWeb = FindChild(root, "system.web");
            XmlElement modules = (systemWeb == null) ? null : FindChild(systemWeb, "httpModules");
            if (modules == null) { return result; }
            for (XmlNode node = modules.FirstChild; node != null; node = node.NextSibling)
            {
                if (node.NodeType == XmlNodeType.Element && node.Name == "add") { result.Add((XmlElement)node); }
            }
            return result;
        }

        /// <summary>ファイルが無ければ、その旨を表示して true を返す (呼び出し側は処理を飛ばす)。</summary>
        private static bool SkipIfMissing(string fullPath)
        {
            if (File.Exists(fullPath)) { return false; }
            Report.Skip("ファイルがありません (このランタイムは未導入のため対象外): " + fullPath);
            return true;
        }

        // ------------------------------------------------------------------
        // <system.web>/<httpModules> (クラシック パイプライン用の登録)
        // ------------------------------------------------------------------

        /// <summary>
        /// ルート web.config の system.web/httpModules へモジュールを登録する (クラシック パイプライン用)。
        /// </summary>
        /// <param name="path">ルート web.config のパス。</param>
        /// <param name="name">モジュール名。</param>
        /// <param name="type">型の完全名 ("名前空間.クラス, アセンブリ完全名")。</param>
        /// <param name="lockItem">下位の web.config から削除できないようにするなら true。</param>
        /// <returns>終了コード (0 = 成功。ファイルが無い場合も 0)。</returns>
        public static int AddHttpModule(string path, string name, string type, bool lockItem)
        {
            string fullPath = Path.GetFullPath(path);
            if (SkipIfMissing(fullPath)) { return 0; }

            ConfigDocument config = ConfigDocument.LoadForEdit(fullPath);
            XmlDocument document = config.Document;
            XmlElement root = config.ConfigurationRoot();
            XmlElement systemWeb = GetOrCreateChild(document, root, "system.web", config.Indent(1));
            XmlElement modules = GetOrCreateChild(document, systemWeb, "httpModules", config.Indent(2));

            XmlElement existing = FindChildByAttribute(modules, "add", "name", name);
            if (existing != null)
            {
                bool same = (existing.GetAttribute("type") == type)
                    && ((existing.GetAttribute("lockItem") == "true") == lockItem);
                if (same)
                {
                    Report.Ok("登録済みです (変更なし): " + fullPath);
                    return 0;
                }
                ToolEnvironment.BackupFile(fullPath);
                existing.SetAttribute("type", type);
                if (lockItem) { existing.SetAttribute("lockItem", "true"); }
                else { existing.RemoveAttribute("lockItem"); }
            }
            else
            {
                ToolEnvironment.BackupFile(fullPath);
                XmlElement element = document.CreateElement("add", modules.NamespaceURI);
                element.SetAttribute("name", name);
                element.SetAttribute("type", type);
                if (lockItem) { element.SetAttribute("lockItem", "true"); }
                AppendChildWithIndent(document, modules, element, config.Indent(3));
            }
            config.Save();
            Report.Ok("<httpModules> へ登録しました: " + fullPath);
            return 0;
        }

        /// <summary>
        /// ルート web.config の system.web/httpModules からモジュールの登録を取り除く。
        /// </summary>
        /// <param name="path">ルート web.config のパス。</param>
        /// <param name="name">モジュール名。</param>
        /// <returns>終了コード (0 = 成功。登録が無い場合も 0)。</returns>
        public static int RemoveHttpModule(string path, string name)
        {
            string fullPath = Path.GetFullPath(path);
            if (SkipIfMissing(fullPath)) { return 0; }

            ConfigDocument config = ConfigDocument.LoadForEdit(fullPath);
            XmlElement root = config.ConfigurationRoot();
            List<XmlNode> targets = new List<XmlNode>();
            List<XmlElement> candidates = ListHttpModuleEntries(root);
            for (int i = 0; i < candidates.Count; i++)
            {
                if (String.Compare(candidates[i].GetAttribute("name"), name, StringComparison.OrdinalIgnoreCase) == 0)
                {
                    targets.Add(candidates[i]);
                }
            }
            if (targets.Count == 0)
            {
                Report.Ok("<httpModules> に登録はありません (変更なし): " + fullPath);
                return 0;
            }
            ToolEnvironment.BackupFile(fullPath);
            for (int i = 0; i < targets.Count; i++) { RemoveElementWithIndent(targets[i]); }
            config.Save();
            Report.Ok("<httpModules> から登録を取り除きました: " + fullPath);
            return 0;
        }

        /// <summary>
        /// ルート web.config の httpModules に登録されている、本パッチのモジュールの一覧を返す (表示用)。
        /// </summary>
        /// <param name="path">ルート web.config のパス。</param>
        /// <returns>"モジュール名 | 型名" の一覧。ファイルが無ければ null。</returns>
        public static List<string> ListGuardHttpModules(string path)
        {
            if (!File.Exists(path)) { return null; }
            List<string> result = new List<string>();
            ConfigDocument config = ConfigDocument.Load(path);
            List<XmlElement> entries = ListHttpModuleEntries(config.ConfigurationRoot());
            for (int i = 0; i < entries.Count; i++)
            {
                XmlElement element = entries[i];
                if (element.GetAttribute("name").StartsWith(ProductInfo.BaseName, StringComparison.OrdinalIgnoreCase))
                {
                    result.Add(element.GetAttribute("name") + " | " + element.GetAttribute("type")
                        + (element.GetAttribute("lockItem") == "true" ? " | lockItem=true" : ""));
                }
            }
            return result;
        }

        // ------------------------------------------------------------------
        // <appSettings>
        // ------------------------------------------------------------------

        /// <summary>
        /// appSettings の値を設定する (無ければ追加、あれば上書き)。
        /// </summary>
        /// <param name="path">web.config のパス。</param>
        /// <param name="key">キー。</param>
        /// <param name="value">値。</param>
        /// <returns>終了コード (0 = 成功。ファイルが無い場合も 0)。</returns>
        public static int SetAppSetting(string path, string key, string value)
        {
            string fullPath = Path.GetFullPath(path);
            if (SkipIfMissing(fullPath)) { return 0; }

            ConfigDocument config = ConfigDocument.LoadForEdit(fullPath);
            XmlDocument document = config.Document;
            XmlElement root = config.ConfigurationRoot();
            XmlElement appSettings = GetOrCreateChild(document, root, "appSettings", config.Indent(1));
            XmlElement existing = FindChildByAttribute(appSettings, "add", "key", key);
            if (existing != null && existing.GetAttribute("value") == value)
            {
                Report.Ok("設定済みです (変更なし): " + key + "=" + value + " : " + fullPath);
                return 0;
            }
            ToolEnvironment.BackupFile(fullPath);
            if (existing != null)
            {
                existing.SetAttribute("value", value);
            }
            else
            {
                XmlElement element = document.CreateElement("add", appSettings.NamespaceURI);
                element.SetAttribute("key", key);
                element.SetAttribute("value", value);
                AppendChildWithIndent(document, appSettings, element, config.Indent(2));
            }
            config.Save();
            Report.Ok("<appSettings> を設定しました: " + key + "=" + value + " : " + fullPath);
            return 0;
        }

        /// <summary>
        /// appSettings の値を削除する。中身が無くなった &lt;appSettings&gt; は取り除く (追加前の状態へ戻す)。
        /// </summary>
        /// <param name="path">web.config のパス。</param>
        /// <param name="key">キー。</param>
        /// <returns>終了コード (0 = 成功。値が無い場合も 0)。</returns>
        public static int RemoveAppSetting(string path, string key)
        {
            string fullPath = Path.GetFullPath(path);
            if (SkipIfMissing(fullPath)) { return 0; }

            ConfigDocument config = ConfigDocument.LoadForEdit(fullPath);
            XmlElement root = config.ConfigurationRoot();
            XmlElement appSettings = FindChild(root, "appSettings");
            XmlElement existing = (appSettings == null) ? null : FindChildByAttribute(appSettings, "add", "key", key);
            if (existing == null)
            {
                Report.Ok("<appSettings> にその設定はありません (変更なし): " + key + " : " + fullPath);
                return 0;
            }
            ToolEnvironment.BackupFile(fullPath);
            RemoveElementWithIndent(existing);
            if (IsEmptyContainer(appSettings))
            {
                RemoveElementWithIndent(appSettings);
            }
            config.Save();
            Report.Ok("<appSettings> から設定を取り除きました: " + key + " : " + fullPath);
            return 0;
        }

        /// <summary>appSettings の値を読む (表示用)。</summary>
        /// <param name="path">web.config のパス。</param>
        /// <param name="key">キー。</param>
        /// <returns>値。ファイルや設定が無ければ null。</returns>
        public static string ReadAppSetting(string path, string key)
        {
            if (!File.Exists(path)) { return null; }
            ConfigDocument config = ConfigDocument.Load(path);
            XmlElement appSettings = FindChild(config.ConfigurationRoot(), "appSettings");
            if (appSettings == null) { return null; }
            XmlElement existing = FindChildByAttribute(appSettings, "add", "key", key);
            return (existing == null) ? null : existing.GetAttribute("value");
        }

        /// <summary>appSettings のうち、キーが指定の接頭辞で始まるものを列挙する (表示用)。</summary>
        /// <param name="path">web.config のパス。</param>
        /// <param name="prefix">キーの接頭辞。</param>
        /// <returns>"キー=値" の一覧。ファイルが無ければ null。</returns>
        public static List<string> ListAppSettings(string path, string prefix)
        {
            if (!File.Exists(path)) { return null; }
            List<string> result = new List<string>();
            ConfigDocument config = ConfigDocument.Load(path);
            XmlElement appSettings = FindChild(config.ConfigurationRoot(), "appSettings");
            if (appSettings == null) { return result; }
            for (XmlNode node = appSettings.FirstChild; node != null; node = node.NextSibling)
            {
                if (node.NodeType != XmlNodeType.Element || node.Name != "add") { continue; }
                XmlElement element = (XmlElement)node;
                string key = element.GetAttribute("key");
                if (key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    result.Add(key + "=" + element.GetAttribute("value"));
                }
            }
            return result;
        }

        // ------------------------------------------------------------------
        // <system.web>/<httpRuntime>
        // ------------------------------------------------------------------

        /// <summary>
        /// &lt;httpRuntime&gt; の属性を設定する (要素が無ければ作る)。
        /// </summary>
        /// <param name="path">web.config のパス。</param>
        /// <param name="attribute">属性名 (例 "enableVersionHeader")。</param>
        /// <param name="value">値。</param>
        /// <returns>終了コード (0 = 成功。ファイルが無い場合も 0)。</returns>
        public static int SetHttpRuntimeAttribute(string path, string attribute, string value)
        {
            string fullPath = Path.GetFullPath(path);
            if (SkipIfMissing(fullPath)) { return 0; }

            ConfigDocument config = ConfigDocument.LoadForEdit(fullPath);
            XmlDocument document = config.Document;
            XmlElement root = config.ConfigurationRoot();
            XmlElement systemWeb = GetOrCreateChild(document, root, "system.web", config.Indent(1));
            XmlElement runtime = FindChild(systemWeb, "httpRuntime");
            if (runtime != null && runtime.GetAttribute(attribute) == value)
            {
                Report.Ok("設定済みです (変更なし): httpRuntime " + attribute + "=" + value + " : " + fullPath);
                return 0;
            }
            ToolEnvironment.BackupFile(fullPath);
            if (runtime == null)
            {
                runtime = document.CreateElement("httpRuntime", systemWeb.NamespaceURI);
                AppendChildWithIndent(document, systemWeb, runtime, config.Indent(2));
            }
            runtime.SetAttribute(attribute, value);
            config.Save();
            Report.Ok("<httpRuntime> を設定しました: " + attribute + "=" + value + " : " + fullPath);
            return 0;
        }

        /// <summary>
        /// &lt;httpRuntime&gt; の属性を削除する。属性も子も無くなった要素は取り除く。
        /// </summary>
        /// <param name="path">web.config のパス。</param>
        /// <param name="attribute">属性名。</param>
        /// <returns>終了コード (0 = 成功。属性が無い場合も 0)。</returns>
        public static int RemoveHttpRuntimeAttribute(string path, string attribute)
        {
            string fullPath = Path.GetFullPath(path);
            if (SkipIfMissing(fullPath)) { return 0; }

            ConfigDocument config = ConfigDocument.LoadForEdit(fullPath);
            XmlElement root = config.ConfigurationRoot();
            XmlElement systemWeb = FindChild(root, "system.web");
            XmlElement runtime = (systemWeb == null) ? null : FindChild(systemWeb, "httpRuntime");
            if (runtime == null || !runtime.HasAttribute(attribute))
            {
                Report.Ok("<httpRuntime> にその属性はありません (変更なし): " + attribute + " : " + fullPath);
                return 0;
            }
            ToolEnvironment.BackupFile(fullPath);
            runtime.RemoveAttribute(attribute);
            if (runtime.Attributes.Count == 0 && !runtime.HasChildNodes)
            {
                RemoveElementWithIndent(runtime);
            }
            config.Save();
            Report.Ok("<httpRuntime> から属性を取り除きました: " + attribute + " : " + fullPath);
            return 0;
        }

        /// <summary>&lt;httpRuntime&gt; の属性の値を読む (表示用)。</summary>
        /// <param name="path">web.config のパス。</param>
        /// <param name="attribute">属性名。</param>
        /// <returns>値。ファイル・要素・属性が無ければ null。</returns>
        public static string ReadHttpRuntimeAttribute(string path, string attribute)
        {
            if (!File.Exists(path)) { return null; }
            ConfigDocument config = ConfigDocument.Load(path);
            XmlElement systemWeb = FindChild(config.ConfigurationRoot(), "system.web");
            XmlElement runtime = (systemWeb == null) ? null : FindChild(systemWeb, "httpRuntime");
            if (runtime == null || !runtime.HasAttribute(attribute)) { return null; }
            return runtime.GetAttribute(attribute);
        }

        // ------------------------------------------------------------------
        // 本パッチの動作設定 (NemesIISGuard.*) を、すべてのルート web.config へまとめて設定する
        // ------------------------------------------------------------------

        /// <summary>設定キーが本パッチのもの ("NemesIISGuard." で始まる) かを確かめる。</summary>
        private static bool IsGuardSettingKey(string key)
        {
            return key != null && key.Length > ProductInfo.SettingsPrefix.Length
                && key.StartsWith(ProductInfo.SettingsPrefix, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// 本パッチの動作設定を、存在するすべてのルート web.config (最大 4 つ) へ設定する。
        /// </summary>
        /// <param name="key">キー ("NemesIISGuard." で始まること)。</param>
        /// <param name="value">値。</param>
        /// <returns>終了コード。</returns>
        public static int SetGuardSettingEverywhere(string key, string value)
        {
            if (!IsGuardSettingKey(key))
            {
                Report.Error("キーは \"" + ProductInfo.SettingsPrefix + "\" で始めてください (例 " + ProductInfo.SettingsPrefix + "Mode)。");
                return 2;
            }
            ToolEnvironment.WarnIfNotAdministrator();
            RootConfigLocation[] all = ToolEnvironment.RootWebConfigs();
            int result = 0;
            for (int i = 0; i < all.Length; i++)
            {
                Console.WriteLine("--- " + all[i].Label + " ---");
                int code = SetAppSetting(all[i].Path, key, value);
                if (code != 0) { result = code; }
            }
            if (result == 0)
            {
                Report.Info("設定は、各アプリケーションが次に再起動したとき (または iisreset の後) から有効になります。");
            }
            return result;
        }

        /// <summary>
        /// 本パッチの動作設定を、存在するすべてのルート web.config から取り除く (既定値に戻す)。
        /// </summary>
        /// <param name="key">キー ("NemesIISGuard." で始まること)。</param>
        /// <returns>終了コード。</returns>
        public static int RemoveGuardSettingEverywhere(string key)
        {
            if (!IsGuardSettingKey(key))
            {
                Report.Error("キーは \"" + ProductInfo.SettingsPrefix + "\" で始めてください (例 " + ProductInfo.SettingsPrefix + "Mode)。");
                return 2;
            }
            ToolEnvironment.WarnIfNotAdministrator();
            RootConfigLocation[] all = ToolEnvironment.RootWebConfigs();
            int result = 0;
            for (int i = 0; i < all.Length; i++)
            {
                Console.WriteLine("--- " + all[i].Label + " ---");
                int code = RemoveAppSetting(all[i].Path, key);
                if (code != 0) { result = code; }
            }
            return result;
        }

        /// <summary>
        /// すべてのルート web.config にある本パッチの動作設定を表示する。
        /// </summary>
        /// <returns>終了コード (表示のみなので 0)。</returns>
        public static int ListGuardSettings()
        {
            RootConfigLocation[] all = ToolEnvironment.RootWebConfigs();
            for (int i = 0; i < all.Length; i++)
            {
                Console.WriteLine("--- " + all[i].Label + " : " + all[i].Path + " ---");
                try
                {
                    List<string> settings = ListAppSettings(all[i].Path, ProductInfo.SettingsPrefix);
                    if (settings == null) { Console.WriteLine("  (ファイルなし: このランタイムは未導入)"); continue; }
                    if (settings.Count == 0) { Console.WriteLine("  (設定なし: すべて既定値で動作)"); continue; }
                    for (int k = 0; k < settings.Count; k++) { Console.WriteLine("  " + settings[k]); }
                }
                catch (Exception error)
                {
                    Console.WriteLine("  (読み取れません: " + error.Message + ")");
                }
            }
            return 0;
        }

        // ------------------------------------------------------------------
        // 追加の緩和設定
        // ------------------------------------------------------------------

        /// <summary>
        /// .NET Framework 4.6.2 以降のランタイムで、レガシー パス処理 ("..." を ".." と同一視する古い正規化)
        /// を全アプリケーションで無効にする設定を、CLR 4 のルート web.config (64 ビット / 32 ビット) に入れる/外す。
        /// ASP.NET では AppContext スイッチを &lt;appSettings&gt; の "AppContext.SetSwitch:" キーで指定する。
        /// (CLR 2.0 にはこのスイッチが無いため、CLR 2.0 用のファイルは対象外。)
        /// </summary>
        /// <param name="disable">true = 無効化の設定を入れる / false = 設定を取り除く。</param>
        /// <returns>終了コード。</returns>
        public static int ChangeLegacyPathHandling(bool disable)
        {
            ToolEnvironment.WarnIfNotAdministrator();
            RootConfigLocation[] all = ToolEnvironment.RootWebConfigs();
            int result = 0;
            for (int i = 0; i < all.Length; i++)
            {
                if (!all[i].IsClr4) { continue; }
                Console.WriteLine("--- " + all[i].Label + " ---");
                int code = disable
                    ? SetAppSetting(all[i].Path, LegacyPathSwitchKey, "false")
                    : RemoveAppSetting(all[i].Path, LegacyPathSwitchKey);
                if (code != 0) { result = code; }
            }
            if (result == 0)
            {
                if (disable)
                {
                    Report.Info("この設定は .NET Framework 4.6.2 以降が入っている場合にだけ効果があります (それより古い版では無視されます)。");
                }
                Report.Info("反映には iisreset が必要です。");
            }
            return result;
        }

        /// <summary>レガシー パス処理の無効化設定の有無を表示する。</summary>
        /// <returns>終了コード (表示のみなので 0)。</returns>
        public static int ShowLegacyPathHandling()
        {
            RootConfigLocation[] all = ToolEnvironment.RootWebConfigs();
            for (int i = 0; i < all.Length; i++)
            {
                if (!all[i].IsClr4) { continue; }
                Console.WriteLine("  " + all[i].Label.PadRight(20) + DescribeLegacyPathState(all[i].Path));
            }
            return 0;
        }

        /// <summary>レガシー パス処理の設定状態を 1 行の文にする (表示用)。</summary>
        /// <param name="path">ルート web.config のパス。</param>
        /// <returns>状態を表す文。</returns>
        public static string DescribeLegacyPathState(string path)
        {
            try
            {
                if (!File.Exists(path)) { return "ファイルなし (このランタイムは未導入)"; }
                string value = ReadAppSetting(path, LegacyPathSwitchKey);
                if (value == null) { return "設定なし (既定の動作)"; }
                if (String.Compare(value, "false", StringComparison.OrdinalIgnoreCase) == 0) { return "無効化の設定あり (UseLegacyPathHandling=false)"; }
                return "設定あり (値=" + value + ")";
            }
            catch (Exception error)
            {
                return "読み取れません: " + error.Message;
            }
        }

        /// <summary>
        /// 応答ヘッダー X-AspNet-Version を出さない設定 (httpRuntime enableVersionHeader="false") を
        /// すべてのルート web.config に入れる/外す。クラシック パイプラインにも効く。
        /// </summary>
        /// <param name="disable">true = 出さない設定を入れる / false = 設定を取り除く。</param>
        /// <returns>終了コード。</returns>
        public static int ChangeVersionHeader(bool disable)
        {
            ToolEnvironment.WarnIfNotAdministrator();
            RootConfigLocation[] all = ToolEnvironment.RootWebConfigs();
            int result = 0;
            for (int i = 0; i < all.Length; i++)
            {
                Console.WriteLine("--- " + all[i].Label + " ---");
                int code = disable
                    ? SetHttpRuntimeAttribute(all[i].Path, "enableVersionHeader", "false")
                    : RemoveHttpRuntimeAttribute(all[i].Path, "enableVersionHeader");
                if (code != 0) { result = code; }
            }
            if (result == 0)
            {
                Report.Info("反映には iisreset が必要です。");
            }
            return result;
        }

        /// <summary>X-AspNet-Version ヘッダーの抑止設定の有無を、4 つのルート web.config について表示する。</summary>
        /// <returns>終了コード (表示のみなので 0)。</returns>
        public static int ShowVersionHeader()
        {
            RootConfigLocation[] all = ToolEnvironment.RootWebConfigs();
            for (int i = 0; i < all.Length; i++)
            {
                Console.WriteLine("  " + all[i].Label.PadRight(20) + DescribeVersionHeaderState(all[i].Path));
            }
            return 0;
        }

        /// <summary>X-AspNet-Version ヘッダーの抑止設定の状態を 1 行の文にする (表示用)。</summary>
        /// <param name="path">ルート web.config のパス。</param>
        /// <returns>状態を表す文。</returns>
        public static string DescribeVersionHeaderState(string path)
        {
            try
            {
                if (!File.Exists(path)) { return "ファイルなし (このランタイムは未導入)"; }
                string value = ReadHttpRuntimeAttribute(path, "enableVersionHeader");
                if (value == null) { return "設定なし (既定: ヘッダーを出す)"; }
                if (String.Compare(value, "false", StringComparison.OrdinalIgnoreCase) == 0) { return "抑止の設定あり (enableVersionHeader=false)"; }
                return "設定あり (enableVersionHeader=" + value + ")";
            }
            catch (Exception error)
            {
                return "読み取れません: " + error.Message;
            }
        }
    }
}
