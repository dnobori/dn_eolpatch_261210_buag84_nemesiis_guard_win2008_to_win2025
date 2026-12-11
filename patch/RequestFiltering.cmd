@echo off
chcp 932 >nul 2>&1
chcp | findstr /c:"932" >nul 2>&1
if errorlevel 1 goto :CodePageUnavailable
rem ============================================================================
rem  NemesIIS Guard - RequestFiltering.cmd  (追加の防御: IIS の「要求フィルター」の設定)
rem  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
rem
rem  IIS に標準で備わっている「要求フィルター」(Request Filtering) に、CVE-2026-142748 の攻撃で
rem  使われる形の URL を拒否する設定を追加します。NemesIIS Guard 本体 (Install.cmd) とは独立した、
rem  もう 1 枚の防御です (.NET に入る前の、IIS 自身の機能で拒否します)。実施は任意です。
rem
rem  設定の内容:
rem    (A) URL のパスに「..」を含む要求を拒否する            (拒否されると HTTP 404.5)
rem    (B) クエリ文字列に「..」を含む要求を拒否する          (拒否されると HTTP 404.18)
rem    (C) URL に非 ASCII 文字を含む要求を拒否する           (拒否されると HTTP 404.12)
rem        ※ (C) を設定すると、日本語のファイル名やフォルダー名を含む URL がすべて使えなくなります。
rem           日本語などを URL に使っていないサーバーでだけ設定してください。
rem
rem  使い方: 「管理者として実行」したコマンド プロンプトで、このフォルダーへ移動して実行します。
rem    RequestFiltering.cmd status                    現在の設定を表示する (何も変更しません)
rem    RequestFiltering.cmd apply                     (A) と (B) を設定する
rem    RequestFiltering.cmd apply-highbit             (C) を設定する
rem    RequestFiltering.cmd remove                    (A) と (B) を取り除く
rem    RequestFiltering.cmd remove-highbit            (C) を既定 (許可) に戻す
rem  最後にサイト名を付けると、そのサイトだけが対象になります。
rem    例: RequestFiltering.cmd apply "Default Web Site"
rem  サイト名を付けなければサーバー全体が対象で、すべてのサイトに引き継がれます (通常はこちら)。
rem
rem  注意:
rem    - (A) と (B) は、サーバー全体とサイト (またはアプリケーションの web.config) の両方に
rem      重ねて設定すると、同じ項目が二重になり、そのサイトが HTTP 500.19 (構成エラー) で
rem      止まります。このファイルの apply は、設定の前後で各サイトと各アプリケーションの構成を
rem      確認し、構成エラーが新しく起きた場合は、追加した設定を自動で取り消します。
rem    - (B) は IIS 7.5 以降の機能です (IIS 7.0 = Windows Server 2008 では更新プログラム KB957508 が必要)。
rem    - 変更の前に、IIS の構成のバックアップを自動で作ります
rem      (元に戻すには: %windir%\System32\inetsrv\appcmd.exe restore backup "バックアップ名")。
rem
rem  終了コード: 0 = 終了 (設定の結果は、最後に表示される「現在の設定」で確認してください)
rem              1 = 中止または取り消し (管理者ではない、バックアップを作成できない、
rem                  構成エラーが起きたため自動で取り消した、など)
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
set "Section=-section:system.webServer/security/requestFiltering"

rem ---- 引数: 1 番目 = 動作、2 番目 = サイト名 (省略時はサーバー全体) ----
set "Action=%~1"
set "SiteName=%~2"
set Target=
if not "%SiteName%"=="" set Target="%SiteName%"
set "TargetLabel=サーバー全体"
if not "%SiteName%"=="" set "TargetLabel=サイト「%SiteName%」"

if /i "%Action%"=="status" goto :ShowStatus
if /i "%Action%"=="apply" goto :Apply
if /i "%Action%"=="apply-highbit" goto :ApplyHighBit
if /i "%Action%"=="remove" goto :Remove
if /i "%Action%"=="remove-highbit" goto :RemoveHighBit
goto :Usage

rem ----------------------------------------------------------------------------
:Apply
call :RequireAdministrator
if errorlevel 1 exit /b 1
call :CreateBackup
if errorlevel 1 exit /b 1
rem      変更の前の状態を調べておく (変更の後の状態と比べるため)
echo.
echo 変更の前に、各サイトと各アプリケーションが構成を読み込めているかを確認しています...
echo (サイトの数が多いサーバーでは、少し時間がかかります。)
set "ValidationPhase=before"
call :CountBrokenLocations
set "BrokenBefore=%BrokenCount%"
set "AddedUrlRule=0"
set "AddedQueryRule=0"
echo.
echo [1/2] (A) URL のパスに「..」を含む要求を拒否する設定を追加します (%TargetLabel%)
"%AppCmd%" set config %Target% %Section% /+"denyUrlSequences.[sequence='..']" /commit:apphost
if not errorlevel 1 set "AddedUrlRule=1"
if "%AddedUrlRule%"=="0" echo [INFO]  エラーが表示された場合: 「重複」という内容であれば、既に設定済みです（問題ありません）。
echo.
echo [2/2] (B) クエリ文字列に「..」を含む要求を拒否する設定を追加します (%TargetLabel%)
"%AppCmd%" set config %Target% %Section% /+"denyQueryStringSequences.[sequence='..']" /commit:apphost
if not errorlevel 1 set "AddedQueryRule=1"
if "%AddedQueryRule%"=="0" echo [INFO]  エラーが表示された場合: 「重複」という内容であれば、既に設定済みです（問題ありません）。
if "%AddedQueryRule%"=="0" echo         IIS 7.0（Windows Server 2008）では、この設定には更新プログラム KB957508 が必要です。
echo.
echo 変更の後で、各サイトと各アプリケーションが構成を読み込めるかを確認しています...
set "ValidationPhase=after"
call :CountBrokenLocations
if %BrokenCount% GTR %BrokenBefore% goto :RollbackApply
echo [OK]    今回の変更で構成エラーになったサイトやアプリケーションは、ありません。
goto :ShowStatus

rem ---- 今回の変更で構成エラーが起きた場合: 追加した設定を取り消す ----
:RollbackApply
echo.
echo [ERROR] 今回の変更によって、構成エラーになったサイトまたはアプリケーションがあります (上の [WARN])。
echo         そのサイトまたはアプリケーション自身の設定 (web.config など) に、同じ「..」の拒否が
echo         既に入っているためです (同じ項目が二重になると、IIS は HTTP 500.19 を返します)。
echo         Web サイトを止めないために、今回追加した設定を自動で取り消します。
if "%AddedUrlRule%"=="1" "%AppCmd%" set config %Target% %Section% /-"denyUrlSequences.[sequence='..']" /commit:apphost
if "%AddedQueryRule%"=="1" "%AppCmd%" set config %Target% %Section% /-"denyQueryStringSequences.[sequence='..']" /commit:apphost
echo.
echo 取り消しの後の状態を確認しています...
set "ValidationPhase=after"
call :CountBrokenLocations
if %BrokenCount% GTR %BrokenBefore% goto :RollbackIncomplete
echo [OK]    取り消しました。構成は、変更の前の状態に戻っています。
echo.
echo  対処の方法 (どちらか一方を行ってください):
echo    - 上の [WARN] に表示されたサイトまたはアプリケーションの設定 (web.config など) から、
echo      denyUrlSequences と denyQueryStringSequences の「..」の行を取り除いた後で、
echo      もう一度 RequestFiltering.cmd apply を実行する。
echo    - サーバー全体には設定せず、まだ設定の無いサイトにだけ、サイト名を付けて実行する。
echo      例: RequestFiltering.cmd apply "Default Web Site"
exit /b 1

:RollbackIncomplete
echo [ERROR] 取り消した後も、構成エラーが残っています。
echo         次のコマンドで、変更の前に作成したバックアップから IIS の構成を戻してください。
echo           "%AppCmd%" restore backup "%BackupName%"
exit /b 1

rem ----------------------------------------------------------------------------
:ApplyHighBit
call :RequireAdministrator
if errorlevel 1 exit /b 1
call :CreateBackup
if errorlevel 1 exit /b 1
echo.
echo [1/1] (C) URL に非 ASCII 文字を含む要求を拒否する設定にします (%TargetLabel%)
echo       ※ 日本語のファイル名やフォルダー名を含む URL は、すべて HTTP 404.12 になります。
"%AppCmd%" set config %Target% %Section% /allowHighBitCharacters:"False" /commit:apphost
if errorlevel 1 echo [WARN]  設定できませんでした。上のメッセージを確認してください。
goto :ShowStatus

rem ----------------------------------------------------------------------------
:Remove
call :RequireAdministrator
if errorlevel 1 exit /b 1
call :CreateBackup
if errorlevel 1 exit /b 1
echo.
echo [1/2] (A) URL のパスの「..」を拒否する設定を取り除きます (%TargetLabel%)
"%AppCmd%" set config %Target% %Section% /-"denyUrlSequences.[sequence='..']" /commit:apphost
if errorlevel 1 echo [INFO]  エラーが表示された場合: この場所には設定されていなかった可能性があります（問題ありません）。
echo.
echo [2/2] (B) クエリ文字列の「..」を拒否する設定を取り除きます (%TargetLabel%)
"%AppCmd%" set config %Target% %Section% /-"denyQueryStringSequences.[sequence='..']" /commit:apphost
if errorlevel 1 echo [INFO]  エラーが表示された場合: この場所には設定されていなかった可能性があります（問題ありません）。
goto :ShowStatus

rem ----------------------------------------------------------------------------
:RemoveHighBit
call :RequireAdministrator
if errorlevel 1 exit /b 1
call :CreateBackup
if errorlevel 1 exit /b 1
echo.
echo [1/1] (C) URL の非 ASCII 文字を、既定どおり許可する設定に戻します (%TargetLabel%)
"%AppCmd%" set config %Target% %Section% /allowHighBitCharacters:"True" /commit:apphost
if errorlevel 1 echo [WARN]  設定できませんでした。上のメッセージを確認してください。
goto :ShowStatus

rem ----------------------------------------------------------------------------
:ShowStatus
rem      (appcmd.exe は、管理者でないと IIS の構成を読み取れない)
call :RequireAdministrator
if errorlevel 1 exit /b 1
echo.
echo ============================================================
echo  要求フィルターの現在の設定 (%TargetLabel% に実際に効いている設定)
echo ============================================================
"%AppCmd%" list config %Target% %Section% | findstr /i /c:"<requestFiltering" /c:"denyUrlSequences" /c:"denyQueryStringSequences" /c:"sequence="
if errorlevel 1 echo [WARN]  設定を読み取れませんでした。「要求フィルター」が IIS に入っているか確認してください。
echo.
echo  読み方:
echo    (A) denyUrlSequences の中に add sequence=".." がある         = URL のパスの「..」を拒否
echo    (B) denyQueryStringSequences の中に add sequence=".." がある = クエリ文字列の「..」を拒否
echo    (C) requestFiltering の行に allowHighBitCharacters="false" がある = URL の非 ASCII 文字を拒否
echo        (allowHighBitCharacters が表示されていなければ、既定 = 許可 です)
echo ============================================================
exit /b 0

rem ----------------------------------------------------------------------------
rem  すべてのサイトとアプリケーションについて、要求フィルターの構成を読み込めるかを確かめる
rem  サブルーチン。読み込めないものは構成エラーになっている (多くは「..」の二重登録)。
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
"%AppCmd%" list config "%~1" %Section% >nul 2>&1
if not errorlevel 1 exit /b 0
set /a BrokenCount+=1
if "%ValidationPhase%"=="before" echo [INFO]  「%~1」は、変更の前から構成を読み込めない状態です（今回の変更が原因ではありません）。
if not "%ValidationPhase%"=="before" echo [WARN]  「%~1」が構成エラーになっています。
exit /b 0

rem ----------------------------------------------------------------------------
rem  IIS の構成のバックアップを作るサブルーチン。
rem    戻り値 (errorlevel): 0 = 成功 / 1 = 失敗
rem  バックアップの名前には日時を付ける (管理ツールがあれば管理ツールから日時を得る)。
rem ----------------------------------------------------------------------------
:CreateBackup
set "Stamp="
if exist "%Tool%" for /f "usebackq delims=" %%T in (`""%Tool%" timestamp"`) do set "Stamp=%%T"
if "%Stamp%"=="" set "Stamp=%RANDOM%%RANDOM%"
set "BackupName=NemesIISGuard-RequestFiltering-%Stamp%"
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

:AppCmdNotFound
echo.
echo [ERROR] appcmd.exe が見つかりません: %AppCmd%
echo         IIS が入っていない可能性があります。
exit /b 1

:Usage
echo.
echo 使い方: RequestFiltering.cmd 動作 ["サイト名"]
echo   動作:
echo     status          現在の設定を表示する (何も変更しません)
echo     apply           (A) URL のパスの「..」と (B) クエリ文字列の「..」を拒否する
echo     apply-highbit   (C) URL の非 ASCII 文字を拒否する (日本語の URL が使えなくなります)
echo     remove          (A) と (B) を取り除く
echo     remove-highbit  (C) を既定 (許可) に戻す
echo   サイト名を付けなければ、サーバー全体が対象です。
echo   例:
echo     RequestFiltering.cmd status
echo     RequestFiltering.cmd apply
echo     RequestFiltering.cmd apply "Default Web Site"
exit /b 2

:CodePageUnavailable
echo ERROR: Could not switch this console to code page 932 (Japanese, Shift_JIS).
echo        The messages of this script are written in Japanese and need code page 932.
echo        Use the PowerShell scripts (*.ps1) in this folder instead, or see README.
exit /b 1
