// ============================================================================
//  NemesIIS Guard 管理ツール - ProbeCommand.cs
//  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
//
//  導入後の動作確認 (probe)。
//  自分のサーバーへ「無害な確認用の要求」をいくつか送り、本パッチが遮断していることを確かめる。
//
//  送る要求について:
//    - 存在しないページ名 (/ng-check/...) に対する GET 要求だけを送る。
//    - 攻撃コードに当たるものは一切含まない。攻撃で使われる「文字の形」
//      (行区切り文字・Unicode の引用符・ドットだけのセグメントなど) が 1 つ入っているだけである。
//    - 本パッチが動いていれば HTTP 400 (本文 "Bad Request") が返る。
//      動いていなければ、単に「ページが見つからない」(HTTP 404) などが返るだけで、害は無い。
//
//  構文は C# 2.0 の範囲のみ。
// ============================================================================
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace NemesIISGuard
{
    /// <summary>
    /// 1 回の HTTP 応答の要点。
    /// データ構造: 状態コード、ヘッダー (小文字の名前 → 値)、本文の先頭、エラー文字列。
    /// </summary>
    internal sealed class ProbeResponse
    {
        /// <summary>HTTP 状態コード (取得できなければ 0)。</summary>
        public int StatusCode;
        /// <summary>応答ヘッダー (名前は小文字)。</summary>
        public Dictionary<string, string> Headers = new Dictionary<string, string>();
        /// <summary>応答の本文 (先頭部分)。</summary>
        public string Body = "";
        /// <summary>接続などに失敗した場合の理由 (成功なら null)。</summary>
        public string Error;
    }

    /// <summary>
    /// 確認用の要求 1 つ分。
    /// データ構造: 表示名、要求行に書くパス (エンコード済み)、期待する結果の種類。
    /// </summary>
    internal sealed class ProbeTest
    {
        /// <summary>表示名。</summary>
        public string Title;
        /// <summary>要求行に書くパス (パーセント エンコード済みの ASCII 文字列)。</summary>
        public string RawPath;
        /// <summary>期待する結果: "" = 参考 (基準) / "404" = 通常どおり / "block" = 遮断 / "block-optional" = 遮断 (環境によっては対象外)。</summary>
        public string Expectation;

        /// <summary>確認用の要求を作る。</summary>
        /// <param name="title">表示名。</param>
        /// <param name="rawPath">要求行に書くパス。</param>
        /// <param name="expectation">期待する結果の種類。</param>
        public ProbeTest(string title, string rawPath, string expectation)
        {
            this.Title = title;
            this.RawPath = rawPath;
            this.Expectation = expectation;
        }
    }

    /// <summary>probe コマンド。</summary>
    internal static class ProbeCommand
    {
        /// <summary>確認用の要求の一覧を作る。</summary>
        /// <returns>要求の一覧。</returns>
        private static ProbeTest[] BuildTests()
        {
            return new ProbeTest[] {
                new ProbeTest("通常の要求 (/)", "/", ""),
                new ProbeTest("存在しないページ (過剰遮断の確認)", "/ng-check/not-found.aspx", "404"),
                new ProbeTest("行区切り文字 U+2028", "/ng-check%E2%80%A8/x.aspx", "block"),
                new ProbeTest("引用符 U+201D", "/ng-check%E2%80%9D/x.aspx", "block"),
                new ProbeTest("全角の引用符 U+FF02", "/ng-check%EF%BC%82/x.aspx", "block"),
                new ProbeTest("ドット 3 つのセグメント", "/ng-check/.../x.aspx", "block"),
                new ProbeTest("ドット 2 つ + 空白のセグメント", "/ng-check/..%20/x.aspx", "block"),
                new ProbeTest("cookieless トークン + ドット", "/(S(ngcheck))/ng-check/a/../x.aspx", "block-optional")
            };
        }

        /// <summary>サーバー証明書の検証 (確認対象は管理者自身のサーバーなので、検証は行わない)。</summary>
        private static bool AcceptAnyCertificate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
        {
            return true;
        }

        /// <summary>タイムアウトを設定した TCP 接続を作る。</summary>
        private static TcpClient Connect(string host, int port)
        {
            TcpClient client = new TcpClient();
            client.SendTimeout = 15000;
            client.ReceiveTimeout = 15000;
            client.Connect(host, port);
            return client;
        }

        /// <summary>
        /// TLS で接続する。新しいランタイムから古いランタイムまで動くように、プロトコルの指定を順に試す。
        ///   1 回目: OS の既定に任せる (.NET Framework 4.7 以降)
        ///   2 回目: TLS 1.0 / 1.1 / 1.2 を数値で指定 (.NET Framework 4.5 以降)
        ///   3 回目: ランタイムの既定 (.NET Framework 2.0 - 4.0)
        /// </summary>
        /// <param name="host">接続先ホスト。</param>
        /// <param name="port">ポート番号。</param>
        /// <param name="hostHeader">証明書の名前の照合に使うホスト名。</param>
        /// <param name="client">出力: 接続に使った TcpClient (呼び出し側が閉じる)。</param>
        /// <returns>TLS のストリーム。</returns>
        private static Stream ConnectSecure(string host, int port, string hostHeader, out TcpClient client)
        {
            // -1 は「プロトコルを指定しない呼び出し」を表す目印。
            int[] candidates = new int[] { 0, 192 | 768 | 3072, -1 };
            Exception lastError = null;
            for (int i = 0; i < candidates.Length; i++)
            {
                TcpClient attempt = null;
                try
                {
                    attempt = Connect(host, port);
                    SslStream secure = new SslStream(attempt.GetStream(), false, new RemoteCertificateValidationCallback(AcceptAnyCertificate));
                    if (candidates[i] < 0) { secure.AuthenticateAsClient(hostHeader); }
                    else { secure.AuthenticateAsClient(hostHeader, null, (SslProtocols)candidates[i], false); }
                    client = attempt;
                    return secure;
                }
                catch (Exception error)
                {
                    // このランタイムが受け付けない指定、またはその指定では接続できなかった。次の指定を試す。
                    lastError = error;
                    if (attempt != null) { attempt.Close(); }
                }
            }
            client = null;
            throw lastError;
        }

        /// <summary>
        /// 生の HTTP/1.1 要求を 1 つ送り、応答を読む。
        /// (WebClient などは URL を勝手に正規化するため、ソケットで要求行をそのまま送る。)
        /// </summary>
        /// <param name="host">接続先ホスト。</param>
        /// <param name="port">ポート番号。</param>
        /// <param name="useSsl">HTTPS なら true。</param>
        /// <param name="hostHeader">Host ヘッダーの値。</param>
        /// <param name="rawPath">要求行に書くパス (エンコード済み)。</param>
        /// <returns>応答の要点。接続できなければ Error に理由が入る。</returns>
        public static ProbeResponse Send(string host, int port, bool useSsl, string hostHeader, string rawPath)
        {
            ProbeResponse response = new ProbeResponse();
            TcpClient client = null;
            try
            {
                Stream stream;
                if (useSsl)
                {
                    stream = ConnectSecure(host, port, hostHeader, out client);
                }
                else
                {
                    client = Connect(host, port);
                    stream = client.GetStream();
                }

                string request = "GET " + rawPath + " HTTP/1.1\r\nHost: " + hostHeader
                    + "\r\nUser-Agent: " + ProductInfo.BaseName + "Tool-probe\r\nAccept: */*\r\nConnection: close\r\n\r\n";
                byte[] requestBytes = Encoding.ASCII.GetBytes(request);
                stream.Write(requestBytes, 0, requestBytes.Length);
                stream.Flush();

                MemoryStream buffer = new MemoryStream();
                byte[] chunk = new byte[8192];
                while (buffer.Length < 262144)
                {
                    int read;
                    try { read = stream.Read(chunk, 0, chunk.Length); }
                    catch (IOException) { break; }
                    if (read <= 0) { break; }
                    buffer.Write(chunk, 0, read);
                }
                Parse(buffer.ToArray(), response);
                if (response.StatusCode == 0 && response.Error == null)
                {
                    response.Error = "HTTP の応答を受け取れませんでした。";
                }
            }
            catch (Exception error)
            {
                response.Error = error.GetType().Name + ": " + error.Message;
            }
            finally
            {
                if (client != null) { client.Close(); }
            }
            return response;
        }

        /// <summary>受け取ったバイト列を、状態コード・ヘッダー・本文に分ける。</summary>
        /// <param name="data">受け取ったバイト列。</param>
        /// <param name="response">結果を入れる先。</param>
        private static void Parse(byte[] data, ProbeResponse response)
        {
            string text = Encoding.GetEncoding(28591).GetString(data);   // ISO-8859-1: バイトをそのまま文字にする
            int headerEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            string head = (headerEnd >= 0) ? text.Substring(0, headerEnd) : text;
            response.Body = (headerEnd >= 0) ? text.Substring(headerEnd + 4) : "";
            string[] lines = head.Split(new string[] { "\r\n" }, StringSplitOptions.None);
            if (lines.Length > 0)
            {
                string[] parts = lines[0].Split(' ');
                int code;
                if (parts.Length >= 2 && parts[0].StartsWith("HTTP/", StringComparison.Ordinal)
                    && Int32.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out code))
                {
                    response.StatusCode = code;
                }
            }
            for (int i = 1; i < lines.Length; i++)
            {
                int colon = lines[i].IndexOf(':');
                if (colon <= 0) { continue; }
                string name = lines[i].Substring(0, colon).Trim().ToLowerInvariant();
                string value = lines[i].Substring(colon + 1).Trim();
                response.Headers[name] = value;
            }
        }

        /// <summary>
        /// 応答が「本パッチのモジュールによる遮断」かを判定する。
        /// モジュールは HTTP 400 と、本文 "Bad Request" (それだけ) を返す。
        /// (本文は chunked 形式で届くことがあるため、「含むか」と「短いか」で判定する。)
        /// </summary>
        /// <param name="response">応答。</param>
        /// <returns>モジュールによる遮断なら true。</returns>
        public static bool IsBlockedByGuard(ProbeResponse response)
        {
            if (response.StatusCode != 400) { return false; }
            string body = response.Body.Trim();
            if (body.Length > 64) { return false; }   // HTTP.SYS や IIS のエラー ページは HTML で、もっと長い
            return body.IndexOf("Bad Request", StringComparison.Ordinal) >= 0 && body.IndexOf('<') < 0;
        }

        /// <summary>
        /// 導入後の確認: 無害な要求をいくつか送り、遮断の様子と、素性を示す応答ヘッダーの有無を表示する。
        /// </summary>
        /// <param name="args">args[1] = ホスト、数字の引数 = ポート (省略時 80 / --ssl なら 443)、--ssl、--host-header 名前。</param>
        /// <returns>終了コード (0 = 遮断を確認 / 3 = 遮断を確認できない / 1 = 接続できない)。</returns>
        public static int Run(string[] args)
        {
            string host = args[1];
            bool useSsl = ToolEnvironment.HasFlag(args, 2, "--ssl");
            int port = useSsl ? 443 : 80;
            string hostHeader = host;
            for (int i = 2; i < args.Length; i++)
            {
                if (String.Compare(args[i], "--host-header", StringComparison.OrdinalIgnoreCase) == 0)
                {
                    if (i + 1 < args.Length) { hostHeader = args[i + 1]; }
                    i++;   // 次の引数 (ホスト名) をポート番号と取り違えないように読み飛ばす
                    continue;
                }
                int parsed;
                if (Int32.TryParse(args[i], NumberStyles.Integer, CultureInfo.InvariantCulture, out parsed) && parsed > 0 && parsed < 65536)
                {
                    port = parsed;
                }
            }

            Report.Section("動作確認 (無害な確認用の要求を送ります)");
            Console.WriteLine("  送信先: " + (useSsl ? "https://" : "http://") + host + ":" + port.ToString(CultureInfo.InvariantCulture)
                + "  (Host ヘッダー: " + hostHeader + ")");
            Console.WriteLine();
            Console.WriteLine("  状態  確認の内容                          判定");
            Console.WriteLine("  ----  ----------------------------------  ----------------------------------------");

            ProbeTest[] tests = BuildTests();
            int guardBlocks = 0;      // 本パッチのモジュールが遮断した数
            int otherBlocks = 0;      // モジュール以外 (HTTP.SYS / IIS / ASP.NET) が 400 で拒否した数
            int notBlocked = 0;       // 遮断されなかった数
            ProbeResponse first = null;
            for (int i = 0; i < tests.Length; i++)
            {
                ProbeResponse response = Send(host, port, useSsl, hostHeader, tests[i].RawPath);
                if (i == 0) { first = response; }
                if (response.Error != null)
                {
                    Console.WriteLine("  ----  " + PadDisplay(tests[i].Title, 34) + "  接続エラー: " + response.Error);
                    if (i == 0)
                    {
                        Console.WriteLine();
                        Report.Error("サーバーへ接続できませんでした。ホスト名・ポート番号・--ssl の指定を確認してください。");
                        Report.Detail("例: probe localhost 80 / probe localhost 443 --ssl / probe 127.0.0.1 80 --host-header www.example.jp");
                        return 1;
                    }
                    continue;
                }
                string verdict = "";
                bool byGuard = IsBlockedByGuard(response);
                if (tests[i].Expectation == "block")
                {
                    if (byGuard) { verdict = "遮断 (NemesIIS Guard)"; guardBlocks++; }
                    else if (response.StatusCode == 400) { verdict = "400 で拒否 (HTTP.SYS / IIS / ASP.NET 側)"; otherBlocks++; }
                    else if (response.StatusCode == 404) { verdict = "404 (未遮断、または要求フィルターが先に拒否)"; notBlocked++; }
                    else { verdict = "遮断されていません"; notBlocked++; }
                }
                else if (tests[i].Expectation == "block-optional")
                {
                    if (byGuard) { verdict = "遮断 (NemesIIS Guard: 生の要求行の検査)"; guardBlocks++; }
                    else { verdict = "参考: 遮断なし (クラシック パイプライン等では正常)"; }
                }
                else if (tests[i].Expectation == "404")
                {
                    if (byGuard) { verdict = "注意: 通常の要求が遮断されました (設定を確認)"; }
                    else { verdict = (response.StatusCode == 404) ? "通常どおり (過剰な遮断なし)" : "参考"; }
                }
                else
                {
                    verdict = "参考 (基準)";
                }
                Console.WriteLine("  " + response.StatusCode.ToString(CultureInfo.InvariantCulture).PadRight(4)
                    + "  " + PadDisplay(tests[i].Title, 34) + "  " + verdict);
            }

            Console.WriteLine();
            Console.WriteLine("  素性を示す応答ヘッダー (通常の要求 \"/\" に対する応答):");
            string[] names = new string[] { "server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version" };
            for (int i = 0; i < names.Length; i++)
            {
                string value;
                bool present = first.Headers.TryGetValue(names[i], out value);
                Console.WriteLine("    " + names[i].PadRight(22) + (present ? value : "(なし)"));
            }

            Console.WriteLine();
            Console.WriteLine("  集計: NemesIIS Guard による遮断 = " + guardBlocks + " / その他の 400 = " + otherBlocks + " / 遮断なし = " + notBlocked);
            if (guardBlocks > 0)
            {
                Report.Ok("NemesIIS Guard が動作しています。");
                if (notBlocked > 0)
                {
                    Report.Info("一部の確認用要求は、モジュールより手前 (要求フィルター等) で処理された可能性があります。");
                }
                return 0;
            }
            if (otherBlocks > 0 && notBlocked == 0)
            {
                Report.Warn("確認用の要求は 400 で拒否されましたが、NemesIIS Guard による遮断とは確認できませんでした。");
                Report.Detail("(エラー ページを差し替える設定があると、モジュールが遮断していても応答の本文からは判別できません。)");
                Report.Detail("モジュールが遮断したかどうかは、次のどちらかで確かめられます:");
                Report.Detail("  - IIS ログの cs-uri-query 欄に「" + ProductInfo.IisLogMarker + "NG-...」という印が付いている");
                Report.Detail("  - イベント ログ (アプリケーション) に、ソース「" + ProductInfo.EventSourceName + "」の警告が記録されている");
            }
            else
            {
                Report.Warn("NemesIIS Guard による遮断を確認できませんでした。");
            }
            Report.Detail("次の点を確認してください:");
            Report.Detail("  - 導入後に iisreset を実行したか");
            Report.Detail("  - status コマンドと coverage コマンドの結果に [WARN] が無いか");
            Report.Detail("  - 送信先のサイトで ASP.NET が動いているか (ASP.NET が動かないサイトは攻撃の対象外で、遮断も行われません)");
            Report.Detail("  - 動作モードを Audit (記録のみ) や Off にしていないか (setting-list コマンド)");
            Report.Detail("  - IIS の要求フィルターが先に 404 を返していないか (IIS ログの sc-substatus が 5 / 12 / 18 など)");
            return 3;
        }

        /// <summary>
        /// 表示幅をそろえるため、文字列の右側を空白で埋める (全角文字は 2 桁として数える)。
        /// </summary>
        /// <param name="value">文字列。</param>
        /// <param name="width">そろえる桁数。</param>
        /// <returns>空白で埋めた文字列。</returns>
        public static string PadDisplay(string value, int width)
        {
            int displayWidth = 0;
            for (int i = 0; i < value.Length; i++)
            {
                displayWidth += (value[i] > '\u00FF') ? 2 : 1;
            }
            if (displayWidth >= width) { return value; }
            return value + new string(' ', width - displayWidth);
        }
    }
}
