<#
.SYNOPSIS
    NemesIIS Guard をコンパイルして導入します (Build.cmd と Install.cmd の PowerShell 版)。

.DESCRIPTION
    パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025

    NemesIIS Guard (CVE-2026-142748 "NemesIIS" の攻撃を緩和するパッチ) を、このサーバーに入っている
    .NET Framework 付属の C# コンパイラ (csc.exe) でコンパイルし、IIS 全体 (すべてのサイト・
    すべてのアプリケーション プール) に導入します。

    Build.cmd と Install.cmd を続けて実行した場合と同じ結果になります。
    どちらか一方の方法だけを実行してください (両方を実行する必要はありません)。

    行う内容 (このサーバーに入っている CLR 4 / CLR 2.0 のそれぞれについて):
      1. 管理ツールとパッチ本体をコンパイルする (out フォルダーに作られます)
      2. パッチ本体の DLL を GAC (グローバル アセンブリ キャッシュ) に登録する
      3. applicationHost.config の modules に登録する     (統合パイプライン用)
      4. ルート web.config の httpModules に登録する       (クラシック パイプライン用。
         64 ビット用と 32 ビット用の両方のファイル)
      5. イベント ログのソース NemesIISGuard を登録する
    設定ファイルを書き換える前に、必ず同じフォルダーへバックアップを作ります。

    Windows PowerShell 2.0 以降で動作します。
    このファイルの文字コードは UTF-8 (BOM 付き)、改行は CRLF です。

.PARAMETER BuildOnly
    コンパイルだけを行い、導入は行いません (Build.cmd と同じ)。

.PARAMETER DryRun
    コンパイルの後、導入で行う内容を表示するだけで、設定は何も変更しません。

.PARAMETER SkipBuild
    コンパイルを行わず、out フォルダーに既にあるファイルを使って導入します。

.PARAMETER NoLock
    applicationHost.config の登録をロックしません。

.PARAMETER LockClassic
    ルート web.config の登録もロックします。

.PARAMETER AllRequests
    統合パイプラインで、静的ファイルなども含むすべての要求を検査します。

.PARAMETER NoIntegrated
    applicationHost.config へ登録しません。

.PARAMETER NoClassic
    ルート web.config へ登録しません。

.PARAMETER AllowSharedConfiguration
    共有構成 (Web ファーム) の IIS でも applicationHost.config を変更します。

.PARAMETER Force
    事前確認で問題が見つかっても続行します。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Install-NemesIISGuard.ps1 -DryRun

    コンパイルを行い、導入で行う内容を表示します (設定は変更しません)。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Install-NemesIISGuard.ps1

    コンパイルして導入します。導入の後は iisreset を実行してください。
#>
[CmdletBinding()]
param(
    [switch]$BuildOnly,
    [switch]$DryRun,
    [switch]$SkipBuild,
    [switch]$NoLock,
    [switch]$LockClassic,
    [switch]$AllRequests,
    [switch]$NoIntegrated,
    [switch]$NoClassic,
    [switch]$AllowSharedConfiguration,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

# このスクリプト自身のパス (関数の中では取得できないので、最初に控えておく)
$scriptPath = $MyInvocation.MyCommand.Path

# ----------------------------------------------------------------------------
# 32 ビットの PowerShell から起動された場合は、64 ビットの PowerShell で実行し直す。
# (32 ビット側からは System32 や 64 ビット用の .NET Framework のフォルダーが正しく見えないため)
# ----------------------------------------------------------------------------
if ($env:PROCESSOR_ARCHITEW6432) {
    $nativePowerShell = Join-Path $env:windir 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path $nativePowerShell) {
        $forwardArguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $scriptPath)
        # このスクリプト自身のスイッチだけを、そのまま引き継ぐ
        foreach ($parameterName in @('BuildOnly', 'DryRun', 'SkipBuild', 'NoLock', 'LockClassic', 'AllRequests', 'NoIntegrated', 'NoClassic', 'AllowSharedConfiguration', 'Force')) {
            if ($PSBoundParameters.ContainsKey($parameterName) -and $PSBoundParameters[$parameterName]) {
                $forwardArguments += ('-' + $parameterName)
            }
        }
        & $nativePowerShell $forwardArguments
        exit $LASTEXITCODE
    }
    Write-Host '[ERROR] 32 ビットの PowerShell から実行されています。64 ビットの「Windows PowerShell」("(x86)" と付いていないほう) から実行してください。'
    exit 1
}

# ----------------------------------------------------------------------------
# 管理ツール (コンソール アプリケーション) の日本語メッセージが正しく表示されるように、
# コンソールのコード ページを 932 (日本語) にする。日本語版 Windows では元から 932。
# (ISE など、コンソールを持たない環境では変更できないが、そのまま続行する)
# ----------------------------------------------------------------------------
try {
    if ([Console]::OutputEncoding.CodePage -ne 932) {
        [Console]::OutputEncoding = [System.Text.Encoding]::GetEncoding(932)
    }
}
catch {
    # コード ページを変更できなくても、導入の動作には影響しない
}

# ----------------------------------------------------------------------------
# フォルダーとファイルの場所
# ----------------------------------------------------------------------------
$patchDirectory = Split-Path -Parent $scriptPath
$sourceDirectory = Join-Path $patchDirectory 'src'
$outputDirectory = Join-Path $patchDirectory 'out'
$keyDirectory = Join-Path $patchDirectory 'key'
$keyFile = Join-Path $keyDirectory 'NemesIISGuard.snk'

$toolClr4 = Join-Path $outputDirectory 'NemesIISGuardToolClr4.exe'
$toolClr2 = Join-Path $outputDirectory 'NemesIISGuardToolClr2.exe'
$moduleClr4 = Join-Path $outputDirectory 'NemesIISGuardClr4.dll'
$moduleClr2 = Join-Path $outputDirectory 'NemesIISGuardClr2.dll'

# C# コンパイラ (csc.exe)。64 ビット用のフォルダー (Framework64) のものを使う。
# 作られる DLL と EXE は「CPU に依存しない形式 (AnyCPU)」なので、同じ 1 つの DLL が
# 64 ビットと 32 ビットの両方のアプリケーション プールで使える。
$frameworkDirectory = Join-Path $env:windir 'Microsoft.NET\Framework64'
$compilerClr4 = Join-Path $frameworkDirectory 'v4.0.30319\csc.exe'
$compilerClr2 = Join-Path $frameworkDirectory 'v2.0.50727\csc.exe'
$hasClr4 = Test-Path $compilerClr4
$hasClr2 = Test-Path $compilerClr2

# IIS の管理用ライブラリ (管理ツールが applicationHost.config へ登録するときに使う)
$managementLibrary = Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'

# ----------------------------------------------------------------------------
# 関数
# ----------------------------------------------------------------------------

# 現在の PowerShell が管理者として実行されているかを調べる。
#   戻り値: 管理者なら $true、そうでなければ $false
function Test-Administrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

# 外部のプログラムを実行し、終了コードを返す。
#   FilePath     : 実行するプログラムのパス
#   ArgumentList : 引数の配列
#   戻り値       : 終了コード (0 = 成功)
function Invoke-External {
    param([string]$FilePath, [string[]]$ArgumentList)
    # 外部のプログラムが標準エラーへ何か出力しても、このスクリプトを途中で止めない
    # (成功か失敗かは、終了コードで判断する)。この変更は、この関数の中だけで有効。
    $ErrorActionPreference = 'Continue'
    & $FilePath $ArgumentList | Out-Host
    return $LASTEXITCODE
}

# 外部のプログラムを実行し、失敗 (終了コードが 0 以外) なら例外を出す。
#   FilePath     : 実行するプログラムのパス
#   ArgumentList : 引数の配列
function Invoke-ExternalChecked {
    param([string]$FilePath, [string[]]$ArgumentList)
    $exitCode = Invoke-External -FilePath $FilePath -ArgumentList $ArgumentList
    if ($exitCode -ne 0) {
        throw ('コマンドが失敗しました (終了コード ' + $exitCode + '): ' + $FilePath)
    }
}

# 管理ツールをコンパイルする。
#   Compiler   : csc.exe のパス
#   OutputFile : 出力する EXE のパス
function Invoke-ToolCompile {
    param([string]$Compiler, [string]$OutputFile)
    Write-Host ('  ' + (Split-Path -Leaf $OutputFile))
    $arguments = @('/nologo', '/noconfig', '/codepage:65001', '/target:exe', '/platform:anycpu', '/optimize+')
    if (Test-Path $managementLibrary) {
        $arguments += ('/r:' + $managementLibrary)
    }
    else {
        $arguments += '/define:NO_IIS'
    }
    $arguments += ('/out:' + $OutputFile)
    $arguments += '/r:System.dll'
    $arguments += '/r:System.Xml.dll'
    $arguments += '/r:System.EnterpriseServices.dll'
    $arguments += (Join-Path $sourceDirectory 'Shared\ProductInfo.cs')
    $arguments += (Join-Path $sourceDirectory 'Shared\SelfTest.cs')
    $arguments += (Join-Path $sourceDirectory 'NemesIISGuard\PathInspector.cs')
    $arguments += (Join-Path $sourceDirectory 'NemesIISGuardTool\*.cs')
    Invoke-ExternalChecked -FilePath $Compiler -ArgumentList $arguments
}

# パッチ本体 (ASP.NET の HttpModule) をコンパイルする。
#   Compiler   : csc.exe のパス
#   OutputFile : 出力する DLL のパス
function Invoke-ModuleCompile {
    param([string]$Compiler, [string]$OutputFile)
    Write-Host ('  ' + (Split-Path -Leaf $OutputFile))
    $arguments = @('/nologo', '/noconfig', '/codepage:65001', '/target:library', '/platform:anycpu', '/optimize+')
    $arguments += ('/keyfile:' + $keyFile)
    $arguments += ('/out:' + $OutputFile)
    $arguments += '/r:System.dll'
    $arguments += '/r:System.Web.dll'
    $arguments += '/r:System.Configuration.dll'
    $arguments += (Join-Path $sourceDirectory 'Shared\ProductInfo.cs')
    $arguments += (Join-Path $sourceDirectory 'NemesIISGuard\PathInspector.cs')
    $arguments += (Join-Path $sourceDirectory 'NemesIISGuard\GuardModule.cs')
    $arguments += (Join-Path $sourceDirectory 'NemesIISGuard\AssemblyInfo.cs')
    Invoke-ExternalChecked -FilePath $Compiler -ArgumentList $arguments
}

# コンパイル (Build.cmd と同じ内容) を行う。
function Invoke-Build {
    if (-not (Test-Path (Join-Path $sourceDirectory 'NemesIISGuard\GuardModule.cs'))) {
        throw ('ソース ファイルが見つかりません: ' + $sourceDirectory + ' (配布物の中身を、フォルダー構成を保ったまま展開し直してください)')
    }

    Write-Host ''
    Write-Host '============================================================'
    Write-Host ' NemesIIS Guard のコンパイル'
    Write-Host '============================================================'
    if ($hasClr4) { Write-Host '  CLR 4   (.NET Framework 4.x)             : コンパイルします' }
    else { Write-Host '  CLR 4   (.NET Framework 4.x)             : 対象外 (このサーバーには入っていません)' }
    if ($hasClr2) { Write-Host '  CLR 2.0 (.NET Framework 2.0 / 3.0 / 3.5) : コンパイルします' }
    else {
        Write-Host '  CLR 2.0 (.NET Framework 2.0 / 3.0 / 3.5) : 対象外 (このサーバーには入っていません)'
        Write-Host '      ※ CLR 2.0 が入っていないサーバーでは、CLR 2.0 用のパッチは不要です。'
        Write-Host '         後から .NET Framework 3.5 を追加した場合は、もう一度このスクリプトを実行してください。'
    }
    if (-not (Test-Path $managementLibrary)) {
        Write-Host ''
        Write-Host '[WARN]  IIS の管理用ライブラリ (Microsoft.Web.Administration.dll) が見つかりません。'
        Write-Host '        管理ツールは、applicationHost.config を書き換える機能なしで作られます。'
    }

    if (-not (Test-Path $outputDirectory)) { New-Item -ItemType Directory -Path $outputDirectory | Out-Null }
    if (-not (Test-Path $keyDirectory)) { New-Item -ItemType Directory -Path $keyDirectory | Out-Null }

    Write-Host ''
    Write-Host '[1/4] 管理ツールをコンパイルしています...'
    if ($hasClr4) { Invoke-ToolCompile -Compiler $compilerClr4 -OutputFile $toolClr4 }
    if ($hasClr2) { Invoke-ToolCompile -Compiler $compilerClr2 -OutputFile $toolClr2 }

    # 以降の共通作業 (鍵の生成など) に使う管理ツール (CLR 4 用があればそれを使う)
    $anyTool = $toolClr4
    if (-not $hasClr4) { $anyTool = $toolClr2 }

    Write-Host ''
    Write-Host '[2/4] 厳密名の鍵を用意しています...'
    Invoke-ExternalChecked -FilePath $anyTool -ArgumentList @('keygen', $keyFile)

    Write-Host ''
    Write-Host '[3/4] パッチ本体をコンパイルしています...'
    if ($hasClr4) { Invoke-ModuleCompile -Compiler $compilerClr4 -OutputFile $moduleClr4 }
    if ($hasClr2) { Invoke-ModuleCompile -Compiler $compilerClr2 -OutputFile $moduleClr2 }

    Write-Host ''
    Write-Host '[4/4] 自己診断を実行しています...'
    if ($hasClr4) { Invoke-ExternalChecked -FilePath $toolClr4 -ArgumentList @('selftest') }
    if ($hasClr2) { Invoke-ExternalChecked -FilePath $toolClr2 -ArgumentList @('selftest') }

    Write-Host ''
    Write-Host ('[OK]    コンパイルに成功しました。出力先: ' + $outputDirectory)
}

# ----------------------------------------------------------------------------
# 本体
# ----------------------------------------------------------------------------
try {
    if ($env:PROCESSOR_ARCHITECTURE -eq 'x86') {
        throw '本パッチは 64 ビット版 (x64) の Windows Server 専用です。32 ビット版の Windows では使用できません。'
    }
    if ((-not $hasClr4) -and (-not $hasClr2)) {
        throw ('.NET Framework (CLR 4 / CLR 2.0) の C# コンパイラが見つかりません: ' + $frameworkDirectory + ' (.NET Framework が入っていないサーバーでは ASP.NET は動かないため、本パッチは不要です)')
    }

    # ---- 管理者の確認 (コンパイルだけ、または確認だけの場合は不要) ----
    if ((-not $BuildOnly) -and (-not $DryRun) -and (-not (Test-Administrator))) {
        throw '管理者として実行されていません。「管理者として実行」した PowerShell から、もう一度実行してください。何も変更していません。'
    }

    # ---- コンパイル ----
    if (-not $SkipBuild) {
        Invoke-Build
    }
    if ($BuildOnly) {
        Write-Host '        (-BuildOnly が指定されたため、導入は行っていません。)'
        exit 0
    }

    # ---- 導入 (管理ツールへ渡すオプションを組み立てる) ----
    $installOptions = @()
    if ($DryRun) { $installOptions += '--dry-run' }
    if ($NoLock) { $installOptions += '--no-lock' }
    if ($LockClassic) { $installOptions += '--lock-classic' }
    if ($AllRequests) { $installOptions += '--all-requests' }
    if ($NoIntegrated) { $installOptions += '--no-integrated' }
    if ($NoClassic) { $installOptions += '--no-classic' }
    if ($AllowSharedConfiguration) { $installOptions += '--allow-shared-config' }
    if ($Force) { $installOptions += '--force' }

    Write-Host ''
    Write-Host '============================================================'
    if ($DryRun) { Write-Host ' NemesIIS Guard の導入内容の確認 (-DryRun: 何も変更しません)' }
    else { Write-Host ' NemesIIS Guard の導入' }
    Write-Host '============================================================'

    $installedAny = $false
    $hasFailure = $false

    # CLR 4 (.NET Framework 4.x) 用
    if ($hasClr4) {
        if ((Test-Path $toolClr4) -and (Test-Path $moduleClr4)) {
            $exitCode = Invoke-External -FilePath $toolClr4 -ArgumentList (@('install', $moduleClr4) + $installOptions)
            if ($exitCode -ne 0) { $hasFailure = $true }
            $installedAny = $true
        }
        else {
            throw ('CLR 4 用のコンパイル済みファイルが見つかりません: ' + $outputDirectory + ' (-SkipBuild を付けずに実行してください)')
        }
    }
    else {
        Write-Host ''
        Write-Host '[INFO]  CLR 4 (.NET Framework 4.x) は、このサーバーに入っていないため対象外です。'
    }

    # CLR 2.0 (.NET Framework 2.0 / 3.0 / 3.5) 用
    if ((-not $hasFailure) -and $hasClr2) {
        if ((Test-Path $toolClr2) -and (Test-Path $moduleClr2)) {
            $exitCode = Invoke-External -FilePath $toolClr2 -ArgumentList (@('install', $moduleClr2) + $installOptions)
            if ($exitCode -ne 0) { $hasFailure = $true }
            $installedAny = $true
        }
        else {
            throw ('CLR 2.0 用のコンパイル済みファイルが見つかりません: ' + $outputDirectory + ' (-SkipBuild を付けずに実行してください)')
        }
    }
    elseif (-not $hasClr2) {
        Write-Host ''
        Write-Host '[INFO]  CLR 2.0 (.NET Framework 2.0 / 3.0 / 3.5) は、このサーバーに入っていないため対象外です。'
        Write-Host '        CLR 2.0 が入っていないサーバーでは、CLR 2.0 用のパッチは不要です。'
        Write-Host '        後から .NET Framework 3.5 を追加した場合は、もう一度このスクリプトを実行してください。'
    }

    Write-Host ''
    Write-Host '============================================================'
    if ($hasFailure) {
        if ($DryRun) {
            Write-Host '[WARN]  確認の結果、このままでは導入できない点が見つかりました。上に表示されたメッセージを確認してください。'
            Write-Host '        (-DryRun のため、何も変更していません。)'
        }
        else {
            Write-Host '[ERROR] 導入は完了していません。上に表示されたメッセージを確認してください。'
            Write-Host '        - 設定ファイルを変更した場合は、変更前のバックアップが同じフォルダーに残っています'
            Write-Host '          (ファイル名の末尾が .NemesIISGuard-backup-日時 のファイル)。'
            Write-Host '        - 途中まで行われた登録を取り消したい場合は、Uninstall-NemesIISGuard.ps1 を実行してください。'
        }
        Write-Host '============================================================'
        exit 1
    }
    if ($DryRun) {
        Write-Host '[OK]    確認が終わりました (-DryRun のため、何も変更していません)。'
        Write-Host '        実際に導入するには、-DryRun を付けずに実行してください。'
    }
    else {
        Write-Host '[OK]    導入が終わりました。'
        Write-Host ''
        Write-Host ' 次の手順:'
        Write-Host '   1) iisreset           稼働中のアプリケーションへ確実に反映します。'
        Write-Host '                         (すべてのサイトが数秒から数十秒のあいだ停止します。実行する時刻に注意してください。)'
        Write-Host '   2) .\CheckInstall.cmd 導入できたかどうかを確認します。'
    }
    Write-Host '============================================================'
    exit 0
}
catch {
    Write-Host ''
    Write-Host ('[ERROR] ' + $_.Exception.Message)
    exit 1
}
