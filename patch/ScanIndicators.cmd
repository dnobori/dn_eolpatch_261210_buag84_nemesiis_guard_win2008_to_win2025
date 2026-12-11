@echo off
chcp 932 >nul 2>&1
chcp | findstr /c:"932" >nul 2>&1
if errorlevel 1 goto :CodePageUnavailable
rem ============================================================================
rem  NemesIIS Guard - ScanIndicators.cmd  (既に攻撃を受けていないかの手がかりを探す)
rem  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
rem
rem  CVE-2026-142748 は、公開の直後から実際の攻撃に使われています。
rem  このファイルは、このサーバーが既に攻撃を受けていないかを調べる「手がかり」を探します。
rem  このファイルは調べるだけで、サーバーの設定やファイルは何も変更しません。
rem
rem  行う内容:
rem    1. IIS ログ (および HTTP.SYS のエラー ログ) から、攻撃で使われる形の URL を探す
rem    2. ASP.NET のコンパイル記録 (Temporary ASP.NET Files) から、不自然なパスの
rem       ページがコンパイルされた形跡を探す
rem
rem  使い方: 「管理者として実行」したコマンド プロンプトで、このフォルダーへ移動して実行します。
rem    ScanIndicators.cmd                         2026-11-01 以降のログを調べる (既定)
rem    ScanIndicators.cmd --since 2026-10-01      指定した日付以降のログを調べる
rem    ScanIndicators.cmd --all                   すべての期間のログを調べる
rem    ScanIndicators.cmd D:\Logs\W3SVC1          ログの場所を指定して調べる
rem  (引数は、1 の IIS ログの調査にそのまま渡されます。)
rem
rem  ※ 大切な注意
rem    - 「見つからなかった」ことは、「攻撃を受けていない」ことの証明にはなりません
rem      (ログの保存期間が過ぎている、ログが消されている、などの場合があります)。
rem    - 「見つかった」場合でも、攻撃が成功したとは限りません (探索だけの場合もあります)。
rem      README の「既に攻撃を受けていないかを確認する」に沿って、調査を進めてください。
rem
rem  終了コード: 0 = 手がかりは見つからなかった / 3 = 要確認の記録が見つかった / 1 = 失敗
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

set "PatchDirectory=%~dp0"
set "Tool=%PatchDirectory%out\NemesIISGuardToolClr4.exe"
if not exist "%Tool%" set "Tool=%PatchDirectory%out\NemesIISGuardToolClr2.exe"
if not exist "%Tool%" goto :ToolNotFound

echo.
echo ============================================================
echo  [1/2] IIS ログの調査
echo ============================================================
"%Tool%" scan-logs %*
set "LogResult=%errorlevel%"

echo.
echo ============================================================
echo  [2/2] ASP.NET のコンパイル記録の調査
echo ============================================================
"%Tool%" scan-compiled
set "CompiledResult=%errorlevel%"

echo.
echo ============================================================
echo  調査結果のまとめ
echo ============================================================
if "%LogResult%"=="0" echo   [OK]    1. IIS ログ           : 攻撃の形の要求は見つかりませんでした
if "%LogResult%"=="3" echo   [WARN]  1. IIS ログ           : 要確認の記録が見つかりました（上の [1/2] を確認してください）
if "%LogResult%"=="1" echo   [WARN]  1. IIS ログ           : 調べられるログがありませんでした（ログの場所を引数で指定してください）
if "%LogResult%"=="2" echo   [ERROR] 1. IIS ログ           : 引数の指定に誤りがあります
if "%CompiledResult%"=="0" echo   [OK]    2. コンパイル記録     : 不自然なパスの記録は見つかりませんでした
if "%CompiledResult%"=="3" echo   [WARN]  2. コンパイル記録     : 不自然なパスの記録が見つかりました（上の [2/2] を確認してください）
if "%CompiledResult%"=="2" echo   [ERROR] 2. コンパイル記録     : 調査に失敗しました
echo.
echo   ※ 「見つからなかった」ことは、「攻撃を受けていない」ことの証明にはなりません。
echo      README の「既に攻撃を受けていないかを確認する」も参照してください。
if "%LogResult%"=="3" exit /b 3
if "%CompiledResult%"=="3" exit /b 3
if "%LogResult%"=="2" exit /b 1
if "%CompiledResult%"=="2" exit /b 1
exit /b 0

:ToolNotFound
echo.
echo [ERROR] 管理ツールが見つかりません: "%PatchDirectory%out"
echo         先に Build.cmd (または Install.cmd) を実行してください。
exit /b 1

:CodePageUnavailable
echo ERROR: Could not switch this console to code page 932 (Japanese, Shift_JIS).
echo        The messages of this script are written in Japanese and need code page 932.
echo        Use the PowerShell scripts (*.ps1) in this folder instead, or see README.
exit /b 1
