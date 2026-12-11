@echo off
chcp 932 >nul 2>&1
chcp | findstr /c:"932" >nul 2>&1
if errorlevel 1 goto :CodePageUnavailable
rem ============================================================================
rem  NemesIIS Guard - Build.cmd  (ビルド = コンパイル)
rem  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
rem
rem  このサーバーに入っている .NET Framework に付属の C# コンパイラ (csc.exe) を使って、
rem  NemesIIS Guard (CVE-2026-142748 "NemesIIS" の攻撃を緩和するパッチ) をコンパイルします。
rem  Visual Studio や SDK は不要です。
rem  このファイルは、ファイルを作るだけで、サーバーの設定は何も変更しません。
rem
rem  できあがるファイル (このフォルダーの中の out フォルダー):
rem    NemesIISGuardClr4.dll      パッチ本体  (CLR 4   = .NET Framework 4.0 から 4.8.1 用)
rem    NemesIISGuardToolClr4.exe  管理ツール  (同上)
rem    NemesIISGuardClr2.dll      パッチ本体  (CLR 2.0 = .NET Framework 2.0 / 3.0 / 3.5 用)
rem    NemesIISGuardToolClr2.exe  管理ツール  (同上)
rem  サーバーに入っている .NET Framework の分だけが作られます。
rem  (例: Windows Server 2012 以降で .NET Framework 3.5 を「機能」として追加していない
rem       サーバーには CLR 2.0 が無いので、CLR 4 用だけが作られます。それで正常です。)
rem
rem  あわせて、key フォルダーに、このサーバー専用の「厳密名の鍵」を自動で作ります
rem  (既にあれば、それをそのまま使います)。
rem
rem  使い方: 「管理者として実行」したコマンド プロンプトで、このフォルダーへ移動して実行します。
rem            Build.cmd
rem
rem  終了コード: 0 = 成功 / 1 = 失敗
rem
rem  [このファイルの文字コード] Shift_JIS (コード ページ 932)、BOM なし、改行は CRLF。
rem  メモ帳などで編集するときは、文字コードを変えずに保存してください。
rem ============================================================================
setlocal EnableExtensions

rem ---- 32 ビットのコマンド プロンプトから起動された場合は、64 ビットのコマンド プロンプトで実行し直す ----
rem      (32 ビット側からは System32 や 64 ビット用の .NET Framework のフォルダーが正しく見えないため)
if not defined PROCESSOR_ARCHITEW6432 goto :NativeCommandPrompt
if not exist "%windir%\Sysnative\cmd.exe" goto :NativeCommandPrompt
"%windir%\Sysnative\cmd.exe" /c ""%~f0" %*"
exit /b %errorlevel%
:NativeCommandPrompt

rem ---- 本パッチは 64 ビット版 (x64) の Windows Server 専用 ----
if /i "%PROCESSOR_ARCHITECTURE%"=="x86" goto :Not64BitWindows

rem ---- フォルダーとファイルの場所 ----
set "PatchDirectory=%~dp0"
set "SourceDirectory=%PatchDirectory%src"
set "OutputDirectory=%PatchDirectory%out"
set "KeyDirectory=%PatchDirectory%key"
set "KeyFile=%KeyDirectory%\NemesIISGuard.snk"

set "ToolClr4=%OutputDirectory%\NemesIISGuardToolClr4.exe"
set "ToolClr2=%OutputDirectory%\NemesIISGuardToolClr2.exe"
set "ModuleClr4=%OutputDirectory%\NemesIISGuardClr4.dll"
set "ModuleClr2=%OutputDirectory%\NemesIISGuardClr2.dll"

if not exist "%SourceDirectory%\NemesIISGuard\GuardModule.cs" goto :SourceNotFound
if not exist "%SourceDirectory%\NemesIISGuardTool\Program.cs" goto :SourceNotFound

rem ---- C# コンパイラ (csc.exe) を探す ----
rem      64 ビット用のフォルダー (Framework64) のコンパイラを使う。
rem      作られる DLL と EXE は「CPU に依存しない形式 (AnyCPU)」なので、
rem      同じ 1 つの DLL が 64 ビットと 32 ビットの両方のアプリケーション プールで使える。
set "FrameworkDirectory=%windir%\Microsoft.NET\Framework64"
set "CompilerClr4=%FrameworkDirectory%\v4.0.30319\csc.exe"
set "CompilerClr2=%FrameworkDirectory%\v2.0.50727\csc.exe"
set "HasClr4=0"
set "HasClr2=0"
if exist "%CompilerClr4%" set "HasClr4=1"
if exist "%CompilerClr2%" set "HasClr2=1"
if "%HasClr4%%HasClr2%"=="00" goto :CompilerNotFound

rem ---- IIS の管理用ライブラリ (管理ツールが applicationHost.config へ登録するときに使う) ----
set "ManagementLibrary=%windir%\System32\inetsrv\Microsoft.Web.Administration.dll"
set "IisOption=/define:NO_IIS"
if exist "%ManagementLibrary%" set IisOption=/r:"%ManagementLibrary%"

echo.
echo ============================================================
echo  NemesIIS Guard のコンパイル
echo ============================================================
if "%HasClr4%"=="0" goto :ShowClr4Absent
echo   CLR 4   (.NET Framework 4.x)             : コンパイルします
goto :ShowClr4Done
:ShowClr4Absent
echo   CLR 4   (.NET Framework 4.x)             : 対象外 (このサーバーには入っていません)
:ShowClr4Done
if "%HasClr2%"=="0" goto :ShowClr2Absent
echo   CLR 2.0 (.NET Framework 2.0 / 3.0 / 3.5) : コンパイルします
goto :ShowClr2Done
:ShowClr2Absent
echo   CLR 2.0 (.NET Framework 2.0 / 3.0 / 3.5) : 対象外 (このサーバーには入っていません)
echo       ※ CLR 2.0 が入っていないサーバーでは、CLR 2.0 用のパッチは不要です。
echo          後から .NET Framework 3.5 を追加した場合は、もう一度 Build.cmd と Install.cmd を実行してください。
:ShowClr2Done
if exist "%ManagementLibrary%" goto :ManagementLibraryChecked
echo.
echo [WARN]  IIS の管理用ライブラリ (Microsoft.Web.Administration.dll) が見つかりません。
echo         管理ツールは、applicationHost.config を書き換える機能なしで作られます。
echo         その場合、Install.cmd の途中で appcmd.exe のコマンドを 1 つ、手で実行していただきます。
:ManagementLibraryChecked

if not exist "%OutputDirectory%\" mkdir "%OutputDirectory%"
if not exist "%OutputDirectory%\" goto :CannotCreateDirectory
if not exist "%KeyDirectory%\" mkdir "%KeyDirectory%"
if not exist "%KeyDirectory%\" goto :CannotCreateDirectory

rem ---- [1/4] 管理ツール ----
echo.
echo [1/4] 管理ツールをコンパイルしています...
if "%HasClr4%"=="0" goto :ToolClr4Done
call :BuildTool "%CompilerClr4%" "%ToolClr4%"
if errorlevel 1 goto :BuildFailed
:ToolClr4Done
if "%HasClr2%"=="0" goto :ToolClr2Done
call :BuildTool "%CompilerClr2%" "%ToolClr2%"
if errorlevel 1 goto :BuildFailed
:ToolClr2Done

rem      以降の共通作業 (鍵の生成など) に使う管理ツールを決める (CLR 4 用があればそれを使う)
set "AnyTool=%ToolClr4%"
if "%HasClr4%"=="0" set "AnyTool=%ToolClr2%"

rem ---- [2/4] 厳密名の鍵 (DLL を GAC に登録するために必要。既にあれば作り直さない) ----
echo.
echo [2/4] 厳密名の鍵を用意しています...
"%AnyTool%" keygen "%KeyFile%"
if errorlevel 1 goto :BuildFailed

rem ---- [3/4] パッチ本体 (ASP.NET の HttpModule) ----
echo.
echo [3/4] パッチ本体をコンパイルしています...
if "%HasClr4%"=="0" goto :ModuleClr4Done
call :BuildModule "%CompilerClr4%" "%ModuleClr4%"
if errorlevel 1 goto :BuildFailed
:ModuleClr4Done
if "%HasClr2%"=="0" goto :ModuleClr2Done
call :BuildModule "%CompilerClr2%" "%ModuleClr2%"
if errorlevel 1 goto :BuildFailed
:ModuleClr2Done

rem ---- [4/4] 自己診断 (判定ロジックが、この .NET Framework の上で設計どおりに動くかを確かめる) ----
echo.
echo [4/4] 自己診断を実行しています...
if "%HasClr4%"=="0" goto :SelfTestClr4Done
"%ToolClr4%" selftest
if errorlevel 1 goto :BuildFailed
:SelfTestClr4Done
if "%HasClr2%"=="0" goto :SelfTestClr2Done
"%ToolClr2%" selftest
if errorlevel 1 goto :BuildFailed
:SelfTestClr2Done

echo.
echo ------------------------------------------------------------
echo  できあがったパッチ本体 (アセンブリの完全名):
if "%HasClr4%"=="1" "%ToolClr4%" fullname "%ModuleClr4%"
if "%HasClr2%"=="1" "%ToolClr2%" fullname "%ModuleClr2%"
echo ------------------------------------------------------------
echo.
echo [OK]    コンパイルに成功しました。出力先: "%OutputDirectory%"
echo         次の手順: Install.cmd --dry-run  (変更内容の確認だけを行います)
echo                   Install.cmd            (導入します)
exit /b 0

rem ----------------------------------------------------------------------------
rem  管理ツールをコンパイルするサブルーチン
rem    %1 = csc.exe のパス   %2 = 出力する EXE のパス
rem    戻り値 (errorlevel): 0 = 成功 / 0 以外 = 失敗
rem ----------------------------------------------------------------------------
:BuildTool
echo   %~nx2
"%~1" /nologo /noconfig /codepage:65001 /target:exe /platform:anycpu /optimize+ %IisOption% /out:"%~2" /r:System.dll /r:System.Xml.dll /r:System.EnterpriseServices.dll "%SourceDirectory%\Shared\ProductInfo.cs" "%SourceDirectory%\Shared\SelfTest.cs" "%SourceDirectory%\NemesIISGuard\PathInspector.cs" "%SourceDirectory%\NemesIISGuardTool\*.cs"
exit /b %errorlevel%

rem ----------------------------------------------------------------------------
rem  パッチ本体をコンパイルするサブルーチン
rem    %1 = csc.exe のパス   %2 = 出力する DLL のパス
rem    戻り値 (errorlevel): 0 = 成功 / 0 以外 = 失敗
rem ----------------------------------------------------------------------------
:BuildModule
echo   %~nx2
"%~1" /nologo /noconfig /codepage:65001 /target:library /platform:anycpu /optimize+ /keyfile:"%KeyFile%" /out:"%~2" /r:System.dll /r:System.Web.dll /r:System.Configuration.dll "%SourceDirectory%\Shared\ProductInfo.cs" "%SourceDirectory%\NemesIISGuard\PathInspector.cs" "%SourceDirectory%\NemesIISGuard\GuardModule.cs" "%SourceDirectory%\NemesIISGuard\AssemblyInfo.cs"
exit /b %errorlevel%

:CompilerNotFound
echo.
echo [ERROR] C# コンパイラ (csc.exe) が見つかりません。
echo         探した場所: %CompilerClr4%
echo                     %CompilerClr2%
echo         .NET Framework が入っていない可能性があります。
echo         サーバー マネージャーの「役割と機能の追加」で .NET Framework を追加してから、もう一度実行してください。
exit /b 1

:SourceNotFound
echo.
echo [ERROR] ソース ファイルが見つかりません: "%SourceDirectory%"
echo         配布物 (zip) の中身を、フォルダー構成を保ったまま展開し直してください。
exit /b 1

:CannotCreateDirectory
echo.
echo [ERROR] 出力用のフォルダー (out または key) を作成できません: "%PatchDirectory%"
echo         「管理者として実行」したコマンド プロンプトで実行しているか、フォルダーに書き込めるかを確認してください。
exit /b 1

:Not64BitWindows
echo.
echo [ERROR] 本パッチは 64 ビット版 (x64) の Windows Server 専用です。32 ビット版の Windows では使用できません。
exit /b 1

:BuildFailed
echo.
echo [ERROR] コンパイルに失敗しました。上に表示されたメッセージを確認してください。
echo         - 「アクセスが拒否されました」の場合: 「管理者として実行」したコマンド プロンプトで実行してください。
echo         - 文字化けしたエラーや構文エラーの場合: 配布物 (zip) を展開し直してください (ソースの文字コードが変わった可能性があります)。
exit /b 1

:CodePageUnavailable
echo ERROR: Could not switch this console to code page 932 (Japanese, Shift_JIS).
echo        The messages of this script are written in Japanese and need code page 932.
echo        Use the PowerShell scripts (*.ps1) in this folder instead, or see README.
exit /b 1
