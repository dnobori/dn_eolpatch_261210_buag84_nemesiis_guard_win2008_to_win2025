@echo off
chcp 932 >nul 2>&1
chcp | findstr /c:"932" >nul 2>&1
if errorlevel 1 goto :CodePageUnavailable
rem ============================================================================
rem  NemesIIS Guard - LegacyPathHandling.cmd  (追加の防御: レガシー パス処理の無効化)
rem  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
rem
rem  CVE-2026-142748 の攻撃は、.NET Framework の古いパス処理 (レガシー パス処理) が
rem  「...」のようなフォルダー名を「..」(1 つ上のフォルダー) と同じに扱うことを利用します。
rem  .NET Framework 4.6.2 以降には新しいパス処理があり、設定で切り替えられます。
rem  このファイルは、その切り替えの設定を、サーバー全体 (CLR 4 用のルート web.config。
rem  64 ビット用と 32 ビット用の 2 つ) に入れます。NemesIIS Guard 本体 (Install.cmd) とは
rem  独立した、もう 1 枚の防御です。実施は任意です。
rem
rem  入れる設定 (appSettings):
rem    add key="AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling" value="false"
rem
rem  注意:
rem    - .NET Framework 4.6.2 以降が入っているサーバーでだけ効果があります。
rem      4.6.1 以前、および CLR 2.0 (.NET Framework 2.0 / 3.0 / 3.5) には、新しいパス処理が
rem      ありません (設定を入れても害はありませんが、効果もありません)。
rem    - パスの扱い (末尾の空白やピリオドの切り捨て、長いパスなど) が変わります。
rem      ファイルのパスを細かく扱うアプリケーションは、事前に検証用のサーバーで確認してください。
rem
rem  使い方: 「管理者として実行」したコマンド プロンプトで、このフォルダーへ移動して実行します。
rem    LegacyPathHandling.cmd status    現在の設定を表示する (何も変更しません)
rem    LegacyPathHandling.cmd apply     レガシー パス処理を無効にする設定を入れる
rem    LegacyPathHandling.cmd remove    設定を取り除く (元に戻す)
rem  設定の後は iisreset を実行してください。
rem
rem  終了コード: 0 = 成功 / 1 = 失敗 / 2 = 使い方の誤り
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

set "Action=%~1"
if /i "%Action%"=="status" goto :ShowStatus
if /i "%Action%"=="apply" goto :Apply
if /i "%Action%"=="remove" goto :Remove
goto :Usage

:Apply
call :RequireAdministrator
if errorlevel 1 exit /b 1
echo.
echo レガシー パス処理を無効にする設定を、CLR 4 用のルート web.config (64 ビット用と 32 ビット用) に入れます。
"%Tool%" legacypath-disable
if errorlevel 1 goto :Failed
goto :ShowStatus

:Remove
call :RequireAdministrator
if errorlevel 1 exit /b 1
echo.
echo レガシー パス処理を無効にする設定を、CLR 4 用のルート web.config (64 ビット用と 32 ビット用) から取り除きます。
"%Tool%" legacypath-restore
if errorlevel 1 goto :Failed
goto :ShowStatus

:ShowStatus
echo.
echo ============================================================
echo  レガシー パス処理の無効化の設定 (CLR 4 用のルート web.config)
echo ============================================================
"%Tool%" legacypath-status
echo.
echo  ※ CLR 2.0 (.NET Framework 2.0 / 3.0 / 3.5) には、この設定はありません (対象外)。
echo  ※ 設定を変更した後は、iisreset を実行してください。
echo ============================================================
exit /b 0

:Failed
echo.
echo [ERROR] 設定を変更できませんでした。上に表示されたメッセージを確認してください。
exit /b 1

rem ----------------------------------------------------------------------------
rem  管理者として実行されているかを確かめるサブルーチン。
rem    戻り値 (errorlevel): 0 = 管理者 / 1 = 管理者ではない
rem ----------------------------------------------------------------------------
:RequireAdministrator
whoami /groups 2>nul | findstr /c:"S-1-16-12288" /c:"S-1-16-16384" >nul 2>&1
if not errorlevel 1 exit /b 0
echo.
echo [ERROR] 管理者として実行されていません。何も変更していません。
echo         スタート メニューで「cmd」を検索し、右クリックして「管理者として実行」を選んで
echo         開いたコマンド プロンプトから、もう一度実行してください。
exit /b 1

:ToolNotFound
echo.
echo [ERROR] 管理ツールが見つかりません: "%PatchDirectory%out"
echo         先に Build.cmd (または Install.cmd) を実行してください。
exit /b 1

:Usage
echo.
echo 使い方: LegacyPathHandling.cmd 動作
echo   動作:
echo     status   現在の設定を表示する (何も変更しません)
echo     apply    レガシー パス処理を無効にする設定を入れる (.NET Framework 4.6.2 以降で有効)
echo     remove   設定を取り除く (元に戻す)
exit /b 2

:CodePageUnavailable
echo ERROR: Could not switch this console to code page 932 (Japanese, Shift_JIS).
echo        The messages of this script are written in Japanese and need code page 932.
echo        Use the PowerShell scripts (*.ps1) in this folder instead, or see README.
exit /b 1
