@echo off
chcp 932 >nul 2>&1
chcp | findstr /c:"932" >nul 2>&1
if errorlevel 1 goto :CodePageUnavailable
rem ============================================================================
rem  NemesIIS Guard - CheckInstall.cmd  (導入後の確認)
rem  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
rem
rem  NemesIIS Guard が正しく導入され、実際に働いているかを確認します。
rem  このファイルは確認するだけで、サーバーの設定は何も変更しません。
rem
rem  行う内容:
rem    1. 自己診断        判定ロジックが設計どおりに動くかを確かめる
rem    2. 導入状態の表示  GAC / applicationHost.config / ルート web.config の登録を表示する
rem    3. 適用範囲の確認  アプリケーション プールごとに、パッチが適用されるかを表示する
rem    4. 動作確認        このサーバーへ「無害な確認用の要求」を送り、遮断されることを確かめる
rem                       (存在しないページの名前に、攻撃で使われる種類の文字を混ぜた URL を
rem                        送るだけです。攻撃用のコードは一切含みません。)
rem
rem  使い方:
rem    CheckInstall.cmd                                      http://localhost:80/ を確認する
rem    CheckInstall.cmd ホスト名 ポート番号                  例: CheckInstall.cmd localhost 8080
rem    CheckInstall.cmd ホスト名 ポート番号 --ssl            例: CheckInstall.cmd www.example.jp 443 --ssl
rem    CheckInstall.cmd ホスト名 ポート番号 --host-header 名前
rem                        例: CheckInstall.cmd 127.0.0.1 80 --host-header www.example.jp
rem                        (サイトが特定のホスト名でだけ応答する場合に、Host ヘッダーを指定します)
rem
rem  ※ 4 の動作確認は、ASP.NET が動いているサイトに対して行ってください。
rem     ASP.NET が動いていないサイト (静的ファイルだけのサイトなど) は攻撃の対象にならず、
rem     本パッチによる遮断も行われないため、「遮断を確認できませんでした」と表示されます。
rem
rem  終了コード: 0 = 遮断を確認できた / 3 = 確認できなかった (要確認) / 1 = 失敗 / 2 = 使い方の誤り
rem
rem  [このファイルの文字コード] Shift_JIS (コード ページ 932)、BOM なし、改行は CRLF。
rem ============================================================================
setlocal EnableExtensions

rem ---- 32 ビットのコマンド プロンプトから起動された場合は、64 ビットのコマンド プロンプトで実行し直す ----
if not defined PROCESSOR_ARCHITEW6432 goto :NativeCommandPrompt
if not exist "%windir%\Sysnative\cmd.exe" goto :NativeCommandPrompt
"%windir%\Sysnative\cmd.exe" /c ""%~f0" %*"
exit /b %errorlevel%
:NativeCommandPrompt

rem ---- フォルダーとファイルの場所 ----
set "PatchDirectory=%~dp0"
set "OutputDirectory=%PatchDirectory%out"
set "Tool=%OutputDirectory%\NemesIISGuardToolClr4.exe"
if not exist "%Tool%" set "Tool=%OutputDirectory%\NemesIISGuardToolClr2.exe"
if not exist "%Tool%" goto :ToolNotFound

rem ---- 確認先 (省略時は localhost の 80 番ポート) ----
set "ProbeHost=%~1"
set "ProbePort=%~2"
if "%ProbeHost%"=="" set "ProbeHost=localhost"
if "%ProbePort%"=="" set "ProbePort=80"
rem      1 番目がオプション (-- で始まる) の場合は、指定の順序が違うので使い方を表示する
if "%ProbeHost:~0,1%"=="-" goto :Usage
if "%ProbePort:~0,1%"=="-" goto :Usage

echo.
echo ============================================================
echo  [1/4] 自己診断
echo ============================================================
"%Tool%" selftest
set "SelfTestResult=%errorlevel%"

echo.
echo ============================================================
echo  [2/4] 導入状態
echo ============================================================
"%Tool%" status

echo.
echo ============================================================
echo  [3/4] 適用範囲 (アプリケーション プールごと)
echo ============================================================
"%Tool%" coverage
set "CoverageResult=%errorlevel%"

echo.
echo ============================================================
echo  [4/4] 動作確認 (無害な確認用の要求を %ProbeHost%:%ProbePort% へ送ります)
echo ============================================================
"%Tool%" probe "%ProbeHost%" %ProbePort% %3 %4 %5 %6
set "ProbeResult=%errorlevel%"

echo.
echo ============================================================
echo  確認結果のまとめ
echo ============================================================
if "%SelfTestResult%"=="0" echo   [OK]    1. 自己診断     : 合格
if not "%SelfTestResult%"=="0" echo   [ERROR] 1. 自己診断     : 不合格（このまま使用しないでください）
if "%CoverageResult%"=="0" echo   [OK]    3. 適用範囲     : すべてのアプリケーション プールに適用されます
if "%CoverageResult%"=="3" echo   [WARN]  3. 適用範囲     : 適用されない箇所があります（上の [3/4] の [WARN] を確認してください）
if "%CoverageResult%"=="1" echo   [WARN]  3. 適用範囲     : IIS の構成を読み取れませんでした
if "%ProbeResult%"=="0" echo   [OK]    4. 動作確認     : NemesIIS Guard による遮断を確認できました
if "%ProbeResult%"=="3" echo   [WARN]  4. 動作確認     : 遮断を確認できませんでした（上の [4/4] の説明を確認してください）
if "%ProbeResult%"=="1" echo   [WARN]  4. 動作確認     : サーバーへ接続できませんでした（ホスト名とポート番号を確認してください）
echo.
echo   ※ 導入や設定変更の直後は、iisreset を実行してから確認してください。
if not "%SelfTestResult%"=="0" exit /b 1
if not "%ProbeResult%"=="0" exit /b %ProbeResult%
if not "%CoverageResult%"=="0" exit /b 3
exit /b 0

:Usage
echo.
echo [ERROR] 引数の順序が違います。ホスト名、ポート番号、オプションの順に指定してください。
echo   使い方:
echo     CheckInstall.cmd
echo     CheckInstall.cmd ホスト名 ポート番号
echo     CheckInstall.cmd ホスト名 ポート番号 --ssl
echo     CheckInstall.cmd ホスト名 ポート番号 --host-header 名前
echo   例:
echo     CheckInstall.cmd localhost 80
echo     CheckInstall.cmd www.example.jp 443 --ssl
echo     CheckInstall.cmd 127.0.0.1 80 --host-header www.example.jp
exit /b 2

:ToolNotFound
echo.
echo [ERROR] 管理ツールが見つかりません: "%OutputDirectory%"
echo         先に Build.cmd (または Install.cmd) を実行してください。
exit /b 1

:CodePageUnavailable
echo ERROR: Could not switch this console to code page 932 (Japanese, Shift_JIS).
echo        The messages of this script are written in Japanese and need code page 932.
echo        Use the PowerShell scripts (*.ps1) in this folder instead, or see README.
exit /b 1
