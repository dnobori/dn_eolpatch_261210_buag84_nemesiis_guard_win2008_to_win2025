@echo off
chcp 932 >nul 2>&1
chcp | findstr /c:"932" >nul 2>&1
if errorlevel 1 goto :CodePageUnavailable
rem ============================================================================
rem  NemesIIS Guard - CookielessFilter.cmd  (追加の防御・上級者向け: cookieless 用フィルターの無効化)
rem  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
rem
rem  ASP.NET は、IIS に「aspnet_filter.dll」という ISAPI フィルターを登録しています。
rem  このフィルターは、URL に埋め込まれた cookieless トークン (例: /(S(xxxx))/page.aspx の
rem  (S(xxxx)) の部分) を取り除く処理を行います。CVE-2026-142748 の攻撃の一部は、この処理の
rem  不具合を利用します。この処理は NemesIIS Guard (マネージド コード) が動くより前の段階で
rem  行われるため、フィルター自体を無効にすると、その不具合を根元から避けられます。
rem
rem  ※ これは上級者向けの任意の設定です。次に当てはまる場合は、実施しないでください。
rem     - URL にセッション ID や認証情報を埋め込む方式 (cookieless セッション、cookieless の
rem       フォーム認証など) を使っているアプリケーションがある (動かなくなります)
rem     - クラシック パイプラインの .NET Framework 4.x アプリケーションで、拡張子の無い URL を
rem       使っている (影響を受ける可能性があります)
rem     - IIS の「要求フィルター」(Request Filtering) を入れていない
rem     - 検証用のサーバーで事前に確認できない
rem     通常は、Install.cmd による NemesIIS Guard の導入だけで、既知の攻撃経路は遮断されます。
rem
rem  使い方: 「管理者として実行」したコマンド プロンプトで、このフォルダーへ移動して実行します。
rem    CookielessFilter.cmd status    現在の状態を表示する (何も変更しません)
rem    CookielessFilter.cmd apply     ASP.NET の ISAPI フィルターを無効にする
rem    CookielessFilter.cmd remove    有効に戻す (元に戻す)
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
echo ASP.NET の ISAPI フィルター (aspnet_filter.dll) を無効にします。
"%Tool%" cookieless-filter-disable %2 %3
if errorlevel 1 goto :Failed
goto :ShowStatus

:Remove
call :RequireAdministrator
if errorlevel 1 exit /b 1
echo.
echo ASP.NET の ISAPI フィルター (aspnet_filter.dll) を有効に戻します。
"%Tool%" cookieless-filter-restore %2 %3
if errorlevel 1 goto :Failed
goto :ShowStatus

:ShowStatus
rem      (applicationHost.config は、管理者でないと読み取れない)
call :RequireAdministrator
if errorlevel 1 exit /b 1
echo.
echo ============================================================
echo  ASP.NET の ISAPI フィルター (aspnet_filter.dll) の状態
echo ============================================================
"%Tool%" cookieless-filter-status
echo.
echo  ※ [有効] が既定の状態です。設定を変更した後は、iisreset を実行してください。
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
echo         (状態の表示だけの場合も、IIS の構成を読み取るために管理者の権限が必要です。)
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
echo 使い方: CookielessFilter.cmd 動作
echo   動作:
echo     status   現在の状態を表示する (何も変更しません)
echo     apply    ASP.NET の ISAPI フィルター (aspnet_filter.dll) を無効にする
echo     remove   有効に戻す (元に戻す)
echo   ※ 上級者向けの任意の設定です。実施の前に README の説明を必ず読んでください。
exit /b 2

:CodePageUnavailable
echo ERROR: Could not switch this console to code page 932 (Japanese, Shift_JIS).
echo        The messages of this script are written in Japanese and need code page 932.
echo        Use the PowerShell scripts (*.ps1) in this folder instead, or see README.
exit /b 1
