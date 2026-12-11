@echo off
chcp 932 >nul 2>&1
chcp | findstr /c:"932" >nul 2>&1
if errorlevel 1 goto :CodePageUnavailable
rem ============================================================================
rem  NemesIIS Guard - GuardTool.cmd  (管理ツールの呼び出し)
rem  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
rem
rem  管理ツール (out フォルダーの NemesIISGuardToolClr4.exe または NemesIISGuardToolClr2.exe) を、
rem  このサーバーに合うほうを自動で選んで呼び出します。引数はそのまま管理ツールへ渡されます。
rem  (CLR 4 用のツールがあればそれを、無ければ CLR 2.0 用のツールを使います。
rem   ここで使うコマンドは、どちらのツールでも同じ結果になります。)
rem
rem  よく使う例:
rem    GuardTool.cmd help                                      コマンドの一覧を表示する
rem    GuardTool.cmd status                                    導入状態を表示する
rem    GuardTool.cmd coverage                                  アプリケーション プールごとの適用状況を表示する
rem    GuardTool.cmd setting-list                              動作設定を表示する
rem    GuardTool.cmd setting-set NemesIISGuard.Mode Audit      サーバー全体を「記録のみ」にする
rem    GuardTool.cmd setting-remove NemesIISGuard.Mode         動作設定を既定 (遮断する) に戻す
rem
rem  設定を変更するコマンドは、「管理者として実行」したコマンド プロンプトで実行してください。
rem
rem  終了コード: 管理ツールの終了コード (0 = 成功 / 1 = 失敗 / 2 = 使い方の誤り / 3 = 要対応の結果)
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
set "OutputDirectory=%PatchDirectory%out"
set "Tool=%OutputDirectory%\NemesIISGuardToolClr4.exe"
if not exist "%Tool%" set "Tool=%OutputDirectory%\NemesIISGuardToolClr2.exe"
if not exist "%Tool%" goto :ToolNotFound

"%Tool%" %*
exit /b %errorlevel%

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
