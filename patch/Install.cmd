@echo off
chcp 932 >nul 2>&1
chcp | findstr /c:"932" >nul 2>&1
if errorlevel 1 goto :CodePageUnavailable
rem ============================================================================
rem  NemesIIS Guard - Install.cmd  (導入)
rem  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
rem
rem  NemesIIS Guard (CVE-2026-142748 "NemesIIS" の攻撃を緩和するパッチ) を、
rem  このサーバーの IIS 全体 (すべてのサイト・すべてのアプリケーション プール) に導入します。
rem  まだコンパイルしていない場合は、先に Build.cmd を自動で実行します。
rem
rem  行う内容 (このサーバーに入っている CLR 4 / CLR 2.0 のそれぞれについて):
rem    1. パッチ本体の DLL を GAC (グローバル アセンブリ キャッシュ) に登録する
rem    2. applicationHost.config の modules に登録する        (統合パイプライン用)
rem    3. ルート web.config の httpModules に登録する          (クラシック パイプライン用。
rem       64 ビット用と 32 ビット用の両方のファイル)
rem    4. イベント ログのソース NemesIISGuard を登録する
rem  設定ファイルを書き換える前に、必ず同じフォルダーへバックアップを作ります
rem  (ファイル名の末尾が .NemesIISGuard-backup-日時 のファイル)。
rem
rem  使い方: 「管理者として実行」したコマンド プロンプトで、このフォルダーへ移動して実行します。
rem            Install.cmd --dry-run     変更せずに、行う内容だけを表示する (まずこれで確認)
rem            Install.cmd               導入する
rem            iisreset                  導入後、稼働中のアプリケーションへ確実に反映する
rem            CheckInstall.cmd          導入できたかを確認する
rem
rem  オプション (そのまま管理ツールへ渡されます):
rem    --dry-run              変更せず、行う内容だけを表示する
rem    --no-lock              applicationHost.config の登録をロックしない
rem    --lock-classic         ルート web.config の登録もロックする
rem    --all-requests         統合パイプラインで、静的ファイルなども含むすべての要求を検査する
rem    --no-integrated        applicationHost.config へ登録しない
rem    --no-classic           ルート web.config へ登録しない
rem    --allow-shared-config  共有構成 (Web ファーム) の IIS でも applicationHost.config を変更する
rem    --force                事前確認で問題が見つかっても続行する
rem
rem  終了コード: 0 = 成功 / 1 = 失敗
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

rem ---- 本パッチは 64 ビット版 (x64) の Windows Server 専用 ----
if /i "%PROCESSOR_ARCHITECTURE%"=="x86" goto :Not64BitWindows

rem ---- フォルダーとファイルの場所 ----
set "PatchDirectory=%~dp0"
set "OutputDirectory=%PatchDirectory%out"
set "ToolClr4=%OutputDirectory%\NemesIISGuardToolClr4.exe"
set "ToolClr2=%OutputDirectory%\NemesIISGuardToolClr2.exe"
set "ModuleClr4=%OutputDirectory%\NemesIISGuardClr4.dll"
set "ModuleClr2=%OutputDirectory%\NemesIISGuardClr2.dll"
set "InstallOptions=%*"

rem ---- このサーバーに入っている .NET Framework (CLR) を調べる ----
set "FrameworkDirectory=%windir%\Microsoft.NET\Framework64"
set "HasClr4=0"
set "HasClr2=0"
if exist "%FrameworkDirectory%\v4.0.30319\csc.exe" set "HasClr4=1"
if exist "%FrameworkDirectory%\v2.0.50727\csc.exe" set "HasClr2=1"
if "%HasClr4%%HasClr2%"=="00" goto :FrameworkNotFound

rem ---- --dry-run (確認だけ) かどうか。確認だけなら管理者の権限は不要 ----
set "IsDryRun=0"
echo %InstallOptions% | findstr /i /c:"--dry-run" >nul 2>&1
if not errorlevel 1 set "IsDryRun=1"
if "%IsDryRun%"=="1" goto :AdministratorChecked
whoami /groups 2>nul | findstr /c:"S-1-16-12288" /c:"S-1-16-16384" >nul 2>&1
if errorlevel 1 goto :NotAdministrator
:AdministratorChecked

rem ---- まだコンパイルしていないものがあれば、先に Build.cmd を実行する ----
set "NeedBuild=0"
if "%HasClr4%"=="1" if not exist "%ToolClr4%" set "NeedBuild=1"
if "%HasClr4%"=="1" if not exist "%ModuleClr4%" set "NeedBuild=1"
if "%HasClr2%"=="1" if not exist "%ToolClr2%" set "NeedBuild=1"
if "%HasClr2%"=="1" if not exist "%ModuleClr2%" set "NeedBuild=1"
if "%NeedBuild%"=="0" goto :BuildReady
echo.
echo コンパイル済みのファイルがそろっていないため、先に Build.cmd を実行します。
call "%PatchDirectory%Build.cmd"
if errorlevel 1 goto :BuildFailed
:BuildReady

echo.
echo ============================================================
if "%IsDryRun%"=="1" echo  NemesIIS Guard の導入内容の確認（--dry-run: 何も変更しません）
if "%IsDryRun%"=="0" echo  NemesIIS Guard の導入
echo ============================================================

rem ---- CLR 4 (.NET Framework 4.x) 用 ----
if "%HasClr4%"=="1" goto :InstallClr4
echo.
echo [INFO]  CLR 4 (.NET Framework 4.x) は、このサーバーに入っていないため対象外です。
goto :Clr4Done
:InstallClr4
"%ToolClr4%" install "%ModuleClr4%" %InstallOptions%
if errorlevel 1 goto :InstallFailed
:Clr4Done

rem ---- CLR 2.0 (.NET Framework 2.0 / 3.0 / 3.5) 用 ----
if "%HasClr2%"=="1" goto :InstallClr2
echo.
echo [INFO]  CLR 2.0 (.NET Framework 2.0 / 3.0 / 3.5) は、このサーバーに入っていないため対象外です。
echo         CLR 2.0 が入っていないサーバーでは、CLR 2.0 用のパッチは不要です。
echo         後から .NET Framework 3.5 を追加した場合は、もう一度 Install.cmd を実行してください。
goto :Clr2Done
:InstallClr2
"%ToolClr2%" install "%ModuleClr2%" %InstallOptions%
if errorlevel 1 goto :InstallFailed
:Clr2Done

echo.
echo ============================================================
if "%IsDryRun%"=="1" goto :DryRunFinished
echo [OK]    導入が終わりました。
echo.
echo  次の手順:
echo    1) iisreset           稼働中のアプリケーションへ確実に反映します。
echo                          (すべてのサイトが数秒から数十秒のあいだ停止します。実行する時刻に注意してください。)
echo    2) CheckInstall.cmd   導入できたかどうかを確認します。
echo ============================================================
exit /b 0

:DryRunFinished
echo [OK]    確認が終わりました (--dry-run のため、何も変更していません)。
echo         実際に導入するには、オプションを付けずに Install.cmd を実行してください。
echo ============================================================
exit /b 0

:NotAdministrator
echo.
echo [ERROR] 管理者として実行されていません。何も変更していません。
echo         スタート メニューで「cmd」を検索し、右クリックして「管理者として実行」を選んで
echo         開いたコマンド プロンプトから、もう一度実行してください。
exit /b 1

:FrameworkNotFound
echo.
echo [ERROR] .NET Framework (CLR 4 / CLR 2.0) が見つかりません。
echo         探した場所: %FrameworkDirectory%\v4.0.30319\csc.exe
echo                     %FrameworkDirectory%\v2.0.50727\csc.exe
echo         .NET Framework が入っていないサーバーでは ASP.NET は動かないため、本パッチは不要です。
exit /b 1

:Not64BitWindows
echo.
echo [ERROR] 本パッチは 64 ビット版 (x64) の Windows Server 専用です。32 ビット版の Windows では使用できません。
exit /b 1

:BuildFailed
echo.
echo [ERROR] コンパイルに失敗したため、導入を中止しました。何も変更していません。
exit /b 1

:InstallFailed
echo.
if "%IsDryRun%"=="1" echo [WARN]  確認の結果、このままでは導入できない点が見つかりました。上に表示されたメッセージを確認してください。
if "%IsDryRun%"=="1" echo        （--dry-run のため、何も変更していません。）
if "%IsDryRun%"=="1" exit /b 1
echo [ERROR] 導入は完了していません。上に表示されたメッセージを確認してください。
echo         - 設定ファイルを変更した場合は、変更前のバックアップが同じフォルダーに残っています
echo           (ファイル名の末尾が .NemesIISGuard-backup-日時 のファイル)。
echo         - 途中まで行われた登録を取り消したい場合は、Uninstall.cmd を実行してください。
exit /b 1

:CodePageUnavailable
echo ERROR: Could not switch this console to code page 932 (Japanese, Shift_JIS).
echo        The messages of this script are written in Japanese and need code page 932.
echo        Use the PowerShell scripts (*.ps1) in this folder instead, or see README.
exit /b 1
