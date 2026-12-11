@echo off
chcp 932 >nul 2>&1
chcp | findstr /c:"932" >nul 2>&1
if errorlevel 1 goto :CodePageUnavailable
rem ============================================================================
rem  NemesIIS Guard - Uninstall.cmd  (解除 = アンインストール)
rem  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
rem
rem  Install.cmd で導入した NemesIIS Guard を、このサーバーから取り除きます。
rem
rem  行う内容 (CLR 4 用と CLR 2.0 用のそれぞれについて):
rem    1. applicationHost.config の modules から登録を取り除く      (統合パイプライン用)
rem    2. 4 つのルート web.config の httpModules から登録を取り除く  (クラシック パイプライン用)
rem    3. GAC (グローバル アセンブリ キャッシュ) から DLL を削除する
rem    4. イベント ログのソース NemesIISGuard を削除する
rem  先に設定ファイルの登録を外し、その後で DLL を削除します (順序を逆にすると
rem  ASP.NET アプリケーションがエラーになるためです)。
rem
rem  モジュールの名前 (NemesIISGuardClr4 / NemesIISGuardClr2) を指定して解除するので、
rem  導入時の out フォルダーや key フォルダーを無くしていても解除できます
rem  (管理ツールが無い場合は、Build.cmd を自動で実行して作り直します)。
rem
rem  使い方: 「管理者として実行」したコマンド プロンプトで、このフォルダーへ移動して実行します。
rem            Uninstall.cmd
rem            iisreset
rem          「GAC にまだ残っています」と表示された場合は、iisreset の後で、
rem          もう一度 Uninstall.cmd を実行してください (DLL が使用中だったためです)。
rem
rem  オプション (そのまま管理ツールへ渡されます):
rem    --keep-gac             GAC の DLL は残し、設定ファイルの登録だけを外す (緊急解除用)
rem    --no-integrated        applicationHost.config は変更しない
rem    --allow-shared-config  共有構成 (Web ファーム) の IIS でも applicationHost.config を変更する
rem
rem  ※ RequestFiltering.cmd / ResponseHeaders.cmd / LegacyPathHandling.cmd /
rem     CookielessFilter.cmd で行った追加の設定は、このファイルでは元に戻しません。
rem     それぞれのファイルに remove を指定して実行してください (例: RequestFiltering.cmd remove)。
rem
rem  終了コード: 0 = 成功 / 1 = 失敗 (または、もう一度実行が必要)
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
set "ToolClr4=%OutputDirectory%\NemesIISGuardToolClr4.exe"
set "ToolClr2=%OutputDirectory%\NemesIISGuardToolClr2.exe"
set "UninstallOptions=%*"
set "HasFailure=0"

whoami /groups 2>nul | findstr /c:"S-1-16-12288" /c:"S-1-16-16384" >nul 2>&1
if errorlevel 1 goto :NotAdministrator

rem ---- 管理ツールが無ければ、Build.cmd を実行して作る ----
if exist "%ToolClr4%" goto :ToolReady
if exist "%ToolClr2%" goto :ToolReady
echo.
echo 管理ツールが見つからないため、先に Build.cmd を実行します。
call "%PatchDirectory%Build.cmd"
if errorlevel 1 goto :BuildFailed
:ToolReady

rem ---- どの管理ツールで解除するかを決める ----
rem      CLR 4 用のモジュールは CLR 4 用のツールで、CLR 2.0 用のモジュールは CLR 2.0 用のツールで解除する。
rem      片方のツールしか無い場合は、あるほうのツールで両方の登録を取り除く。
set "ToolForClr4=%ToolClr4%"
if not exist "%ToolForClr4%" set "ToolForClr4=%ToolClr2%"
set "ToolForClr2=%ToolClr2%"
if not exist "%ToolForClr2%" set "ToolForClr2=%ToolClr4%"

echo.
echo ============================================================
echo  NemesIIS Guard の解除
echo ============================================================

rem ---- CLR 4 (.NET Framework 4.x) 用 ----
"%ToolForClr4%" uninstall NemesIISGuardClr4 %UninstallOptions%
if errorlevel 1 set "HasFailure=1"

rem ---- CLR 2.0 (.NET Framework 2.0 / 3.0 / 3.5) 用 ----
"%ToolForClr2%" uninstall NemesIISGuardClr2 %UninstallOptions%
if errorlevel 1 set "HasFailure=1"

echo.
echo ============================================================
if "%HasFailure%"=="1" goto :UninstallIncomplete
echo [OK]    解除が終わりました。
echo         稼働中のアプリケーションへ確実に反映するには、iisreset を実行してください。
echo ============================================================
exit /b 0

:UninstallIncomplete
echo [WARN]  解除は完了していません。上に表示されたメッセージを確認してください。
echo         - 「GAC にまだ残っています」と表示された場合:
echo             iisreset を実行した後で、もう一度 Uninstall.cmd を実行してください。
echo             (設定ファイルの登録は既に外れているので、Web サイトの動作には影響ありません。)
echo         - 「共有構成」と表示された場合:
echo             README の「Web ファーム (共有構成) の場合」を参照してください。
echo ============================================================
exit /b 1

:NotAdministrator
echo.
echo [ERROR] 管理者として実行されていません。何も変更していません。
echo         スタート メニューで「cmd」を検索し、右クリックして「管理者として実行」を選んで
echo         開いたコマンド プロンプトから、もう一度実行してください。
exit /b 1

:BuildFailed
echo.
echo [ERROR] 管理ツールをコンパイルできなかったため、解除を中止しました。何も変更していません。
echo         手作業で解除する方法は、README の「手作業で解除する」を参照してください。
exit /b 1

:CodePageUnavailable
echo ERROR: Could not switch this console to code page 932 (Japanese, Shift_JIS).
echo        The messages of this script are written in Japanese and need code page 932.
echo        Use the PowerShell scripts (*.ps1) in this folder instead, or see README.
exit /b 1
