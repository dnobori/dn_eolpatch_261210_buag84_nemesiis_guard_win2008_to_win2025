@echo off
chcp 932 >nul 2>&1
chcp | findstr /c:"932" >nul 2>&1
if errorlevel 1 goto :CodePageUnavailable
rem ============================================================================
rem  NemesIIS Guard - ResponseHeaders.cmd  (追加の設定: 素性を示す応答ヘッダーを出さない)
rem  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
rem
rem  「このサーバーは IIS と ASP.NET で動いている」と外部に知らせてしまう応答ヘッダーを、
rem  サーバーの設定で出さないようにします。攻撃者が攻撃先を探す手がかりを減らすための設定で、
rem  攻撃そのものを止める設定ではありません。実施は任意です。
rem
rem  設定の内容:
rem    (1) X-Powered-By      IIS のカスタム ヘッダーから取り除く   (applicationHost.config)
rem    (2) X-AspNet-Version  ASP.NET に出力させない                (4 つのルート web.config の
rem                          httpRuntime に enableVersionHeader="false" を設定)
rem    (3) Server            IIS に出力させない                    (removeServerHeader="true"。
rem                          Windows Server 2019 以降の IIS 10 でだけ使える設定です。
rem                          それより古い IIS ではエラーが表示されますが、問題ありません。)
rem
rem  使い方: 「管理者として実行」したコマンド プロンプトで、このフォルダーへ移動して実行します。
rem    ResponseHeaders.cmd status     現在の設定を表示する (何も変更しません)
rem    ResponseHeaders.cmd apply      (1) (2) (3) を設定する
rem    ResponseHeaders.cmd remove     (1) (2) (3) を元 (既定) に戻す
rem  設定の後は iisreset を実行してください。
rem
rem  このファイルでは変更しないもの (README を参照):
rem    IIS に届く前に HTTP.SYS が返すエラー応答の「Server: Microsoft-HTTPAPI/2.0」。
rem    レジストリ (DisableServerHeader) の変更と、サーバーの再起動が必要です。
rem
rem  終了コード: 0 = 終了 (設定の結果は、最後に表示される「現在の設定」で確認してください)
rem              1 = 中止または失敗 (管理者ではない、バックアップを作成できない、
rem                  ルート web.config を変更できない、など)
rem              2 = 使い方の誤り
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
set "Tool=%PatchDirectory%out\NemesIISGuardToolClr4.exe"
if not exist "%Tool%" set "Tool=%PatchDirectory%out\NemesIISGuardToolClr2.exe"
set "AppCmd=%windir%\System32\inetsrv\appcmd.exe"
if not exist "%AppCmd%" goto :AppCmdNotFound

set "Action=%~1"
set "HasFailure=0"
set "HeaderSection=-section:system.webServer/httpProtocol"
set "FilterSection=-section:system.webServer/security/requestFiltering"
if /i "%Action%"=="status" goto :ShowStatus
if /i "%Action%"=="apply" goto :Apply
if /i "%Action%"=="remove" goto :Remove
goto :Usage

rem ----------------------------------------------------------------------------
:Apply
call :RequireAdministrator
if errorlevel 1 exit /b 1
if not exist "%Tool%" goto :ToolNotFound
call :CreateBackup
if errorlevel 1 exit /b 1
echo.
echo [1/3] X-Powered-By を、IIS のカスタム ヘッダーから取り除きます (サーバー全体)
"%AppCmd%" set config %HeaderSection% /-"customHeaders.[name='X-Powered-By']" /commit:apphost
if errorlevel 1 echo [INFO]  エラーが表示された場合: 既に取り除かれている可能性があります（問題ありません）。
echo.
echo [2/3] X-AspNet-Version を出さない設定を、ルート web.config に入れます
"%Tool%" versionheader-disable
if errorlevel 1 set "HasFailure=1"
echo.
echo [3/3] Server ヘッダーを出さない設定 (removeServerHeader) を入れます
"%AppCmd%" set config %FilterSection% /removeServerHeader:"True" /commit:apphost
if errorlevel 1 echo [INFO]  エラーが表示された場合: この IIS には removeServerHeader の機能がありません
if errorlevel 1 echo        （Windows Server 2019 以降の機能です）。問題ありません。
if errorlevel 1 echo         統合パイプラインで ASP.NET が処理する応答からは、NemesIIS Guard が Server ヘッダーを取り除きます。
goto :ShowStatus

rem ----------------------------------------------------------------------------
:Remove
call :RequireAdministrator
if errorlevel 1 exit /b 1
if not exist "%Tool%" goto :ToolNotFound
call :CreateBackup
if errorlevel 1 exit /b 1
rem      変更の前の状態を調べておく (変更の後の状態と比べるため)
echo.
echo 変更の前に、各サイトと各アプリケーションが構成を読み込めているかを確認しています...
echo (サイトの数が多いサーバーでは、少し時間がかかります。)
set "ValidationPhase=before"
call :CountBrokenLocations
set "BrokenBefore=%BrokenCount%"
set "AddedPoweredBy=0"
echo.
echo [1/3] X-Powered-By を、IIS のカスタム ヘッダーへ戻します (既定の状態)
"%AppCmd%" set config %HeaderSection% /+"customHeaders.[name='X-Powered-By',value='ASP.NET']" /commit:apphost
if not errorlevel 1 set "AddedPoweredBy=1"
if "%AddedPoweredBy%"=="0" echo [INFO]  エラーが表示された場合: 既にヘッダーがある可能性があります（問題ありません）。
echo.
echo 変更の後で、各サイトと各アプリケーションが構成を読み込めるかを確認しています...
set "ValidationPhase=after"
call :CountBrokenLocations
if %BrokenCount% GTR %BrokenBefore% goto :RollbackPoweredBy
:PoweredByChecked
echo.
echo [2/3] X-AspNet-Version を出さない設定を、ルート web.config から取り除きます
"%Tool%" versionheader-restore
if errorlevel 1 set "HasFailure=1"
echo.
echo [3/3] Server ヘッダーを出さない設定 (removeServerHeader) を既定に戻します
"%AppCmd%" set config %FilterSection% /removeServerHeader:"False" /commit:apphost
if errorlevel 1 echo [INFO]  エラーが表示された場合: この IIS には removeServerHeader の機能がありません（問題ありません）。
goto :ShowStatus

rem ---- X-Powered-By を戻したことで構成エラーが起きた場合: 戻した設定を取り消す ----
:RollbackPoweredBy
echo.
echo [WARN]  X-Powered-By を戻したことによって、構成エラーになったサイトまたはアプリケーションが
echo         あります (上の [WARN])。そのサイトまたはアプリケーション自身の設定 (web.config など) に、
echo         同じ名前のヘッダーが既に入っているためです (同じ項目が二重になると HTTP 500.19 になります)。
echo         Web サイトを止めないために、X-Powered-By は戻さず、取り除いた状態のままにします。
if "%AddedPoweredBy%"=="1" "%AppCmd%" set config %HeaderSection% /-"customHeaders.[name='X-Powered-By']" /commit:apphost
set "HasFailure=1"
goto :PoweredByChecked

rem ----------------------------------------------------------------------------
:ShowStatus
rem      (appcmd.exe は、管理者でないと IIS の構成を読み取れない)
call :RequireAdministrator
if errorlevel 1 exit /b 1
echo.
echo ============================================================
echo  応答ヘッダーに関する現在の設定
echo ============================================================
echo  (1) X-Powered-By (IIS のカスタム ヘッダー、サーバー全体):
"%AppCmd%" list config %HeaderSection% | findstr /i /c:"X-Powered-By" >nul 2>&1
if errorlevel 1 goto :PoweredByRemoved
echo        設定されています (既定の状態: ヘッダーが出ます)
goto :PoweredByShown
:PoweredByRemoved
echo        取り除かれています (ヘッダーは出ません)
:PoweredByShown
echo.
echo  (2) X-AspNet-Version (ルート web.config の httpRuntime enableVersionHeader):
if not exist "%Tool%" goto :VersionHeaderUnknown
"%Tool%" versionheader-status
goto :VersionHeaderShown
:VersionHeaderUnknown
echo        管理ツールが無いため表示できません (先に Build.cmd を実行してください)
:VersionHeaderShown
echo.
echo  (3) Server (IIS の removeServerHeader、サーバー全体):
"%AppCmd%" list config %FilterSection% /text:removeServerHeader 2>nul | findstr /i /b /c:"true" >nul 2>&1
if not errorlevel 1 goto :ServerHeaderRemoved
"%AppCmd%" list config %FilterSection% /text:removeServerHeader 2>nul | findstr /i /b /c:"false" >nul 2>&1
if not errorlevel 1 goto :ServerHeaderShown
echo        この IIS には removeServerHeader の機能がありません (Windows Server 2019 以降の機能です)
goto :ServerHeaderDone
:ServerHeaderRemoved
echo        removeServerHeader=true (ヘッダーは出ません)
goto :ServerHeaderDone
:ServerHeaderShown
echo        removeServerHeader=false (既定の状態: ヘッダーが出ます)
:ServerHeaderDone
echo.
echo  ※ 設定を変更した後は、iisreset を実行してください。
echo ============================================================
if "%HasFailure%"=="1" goto :FinishedWithFailure
exit /b 0

:FinishedWithFailure
echo.
echo [WARN]  一部の設定を変更できませんでした。上に表示されたメッセージを確認してください。
exit /b 1

rem ----------------------------------------------------------------------------
rem  すべてのサイトとアプリケーションについて、カスタム ヘッダーの構成を読み込めるかを確かめる
rem  サブルーチン。読み込めないものは構成エラーになっている (多くは同じ名前のヘッダーの二重登録)。
rem    結果: 変数 BrokenCount に、構成を読み込めなかった数が入る。
rem    変数 ValidationPhase が before のときは、変更の前の確認として表示する。
rem ----------------------------------------------------------------------------
:CountBrokenLocations
set "BrokenCount=0"
for /f "usebackq delims=" %%S in (`""%AppCmd%" list sites /text:name"`) do call :ValidateOneLocation "%%S"
for /f "usebackq delims=" %%S in (`""%AppCmd%" list apps /text:APP.NAME"`) do call :ValidateOneApplication "%%S"
exit /b 0

:ValidateOneApplication
rem      サイトの直下のアプリケーション (名前が / で終わるもの) は、サイトとして確認済みなので飛ばす
set "LocationName=%~1"
if "%LocationName:~-1%"=="/" exit /b 0
call :ValidateOneLocation "%~1"
exit /b 0

:ValidateOneLocation
"%AppCmd%" list config "%~1" %HeaderSection% >nul 2>&1
if not errorlevel 1 exit /b 0
set /a BrokenCount+=1
if "%ValidationPhase%"=="before" echo [INFO]  「%~1」は、変更の前から構成を読み込めない状態です（今回の変更が原因ではありません）。
if not "%ValidationPhase%"=="before" echo [WARN]  「%~1」が構成エラーになっています。
exit /b 0

rem ----------------------------------------------------------------------------
rem  IIS の構成のバックアップを作るサブルーチン。
rem    戻り値 (errorlevel): 0 = 成功 / 1 = 失敗
rem ----------------------------------------------------------------------------
:CreateBackup
set "Stamp="
if exist "%Tool%" for /f "usebackq delims=" %%T in (`""%Tool%" timestamp"`) do set "Stamp=%%T"
if "%Stamp%"=="" set "Stamp=%RANDOM%%RANDOM%"
set "BackupName=NemesIISGuard-ResponseHeaders-%Stamp%"
echo.
echo IIS の構成のバックアップを作成します: %BackupName%
"%AppCmd%" add backup "%BackupName%"
if not errorlevel 1 exit /b 0
echo [ERROR] バックアップを作成できなかったため、中止しました。何も変更していません。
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
echo         (設定の表示だけの場合も、IIS の構成を読み取るために管理者の権限が必要です。)
echo         スタート メニューで「cmd」を検索し、右クリックして「管理者として実行」を選んで
echo         開いたコマンド プロンプトから、もう一度実行してください。
exit /b 1

:ToolNotFound
echo.
echo [ERROR] 管理ツールが見つかりません: "%PatchDirectory%out"
echo         先に Build.cmd (または Install.cmd) を実行してください。何も変更していません。
exit /b 1

:AppCmdNotFound
echo.
echo [ERROR] appcmd.exe が見つかりません: %AppCmd%
echo         IIS が入っていない可能性があります。
exit /b 1

:Usage
echo.
echo 使い方: ResponseHeaders.cmd 動作
echo   動作:
echo     status   現在の設定を表示する (何も変更しません)
echo     apply    X-Powered-By / X-AspNet-Version / Server の各ヘッダーを出さない設定にする
echo     remove   上記の設定を元 (既定) に戻す
exit /b 2

:CodePageUnavailable
echo ERROR: Could not switch this console to code page 932 (Japanese, Shift_JIS).
echo        The messages of this script are written in Japanese and need code page 932.
echo        Use the PowerShell scripts (*.ps1) in this folder instead, or see README.
exit /b 1
