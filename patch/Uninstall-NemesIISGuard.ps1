<#
.SYNOPSIS
    NemesIIS Guard を解除 (アンインストール) します (Uninstall.cmd の PowerShell 版)。

.DESCRIPTION
    パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025

    Install.cmd または Install-NemesIISGuard.ps1 で導入した NemesIIS Guard を、このサーバーから
    取り除きます。Uninstall.cmd を実行した場合と同じ結果になります。
    どちらか一方の方法だけを実行してください (両方を実行する必要はありません)。

    行う内容 (CLR 4 用と CLR 2.0 用のそれぞれについて):
      1. applicationHost.config の modules から登録を取り除く      (統合パイプライン用)
      2. 4 つのルート web.config の httpModules から登録を取り除く  (クラシック パイプライン用)
      3. GAC (グローバル アセンブリ キャッシュ) から DLL を削除する
      4. イベント ログのソース NemesIISGuard を削除する
    先に設定ファイルの登録を外し、その後で DLL を削除します (順序を逆にすると
    ASP.NET アプリケーションがエラーになるためです)。

    モジュールの名前 (NemesIISGuardClr4 / NemesIISGuardClr2) を指定して解除するので、
    導入時の out フォルダーや key フォルダーを無くしていても解除できます
    (管理ツールが無い場合は、その場でコンパイルして作り直します)。

    RequestFiltering.cmd / ResponseHeaders.cmd / LegacyPathHandling.cmd / CookielessFilter.cmd で
    行った追加の設定は、このスクリプトでは元に戻しません。それぞれのファイルに remove を
    指定して実行してください (例: RequestFiltering.cmd remove)。

    Windows PowerShell 2.0 以降で動作します。
    このファイルの文字コードは UTF-8 (BOM 付き)、改行は CRLF です。

.PARAMETER KeepGac
    GAC の DLL は残し、設定ファイルの登録だけを外します (緊急解除用)。

.PARAMETER NoIntegrated
    applicationHost.config は変更しません。

.PARAMETER AllowSharedConfiguration
    共有構成 (Web ファーム) の IIS でも applicationHost.config を変更します。

.PARAMETER Force
    事前確認で問題が見つかっても続行します。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Uninstall-NemesIISGuard.ps1

    解除します。解除の後は iisreset を実行してください。
    「GAC にまだ残っています」と表示された場合は、iisreset の後で、もう一度実行してください。
#>
[CmdletBinding()]
param(
    [switch]$KeepGac,
    [switch]$NoIntegrated,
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
        foreach ($parameterName in @('KeepGac', 'NoIntegrated', 'AllowSharedConfiguration', 'Force')) {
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
    # コード ページを変更できなくても、解除の動作には影響しない
}

# ----------------------------------------------------------------------------
# フォルダーとファイルの場所
# ----------------------------------------------------------------------------
$patchDirectory = Split-Path -Parent $scriptPath
$sourceDirectory = Join-Path $patchDirectory 'src'
$outputDirectory = Join-Path $patchDirectory 'out'

$toolClr4 = Join-Path $outputDirectory 'NemesIISGuardToolClr4.exe'
$toolClr2 = Join-Path $outputDirectory 'NemesIISGuardToolClr2.exe'

# C# コンパイラ (csc.exe)。管理ツールが無い場合に、作り直すために使う。
$frameworkDirectory = Join-Path $env:windir 'Microsoft.NET\Framework64'
$compilerClr4 = Join-Path $frameworkDirectory 'v4.0.30319\csc.exe'
$compilerClr2 = Join-Path $frameworkDirectory 'v2.0.50727\csc.exe'

# IIS の管理用ライブラリ (管理ツールが applicationHost.config を書き換えるときに使う)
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

# 管理ツールをコンパイルする (解除に使う管理ツールが無い場合だけ呼ばれる)。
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
    $exitCode = Invoke-External -FilePath $Compiler -ArgumentList $arguments
    if ($exitCode -ne 0) {
        throw ('管理ツールをコンパイルできませんでした (終了コード ' + $exitCode + ')。手作業で解除する方法は、README の「手作業で解除する」を参照してください。')
    }
}

# ----------------------------------------------------------------------------
# 本体
# ----------------------------------------------------------------------------
try {
    if ($env:PROCESSOR_ARCHITECTURE -eq 'x86') {
        throw '本パッチは 64 ビット版 (x64) の Windows Server 専用です。32 ビット版の Windows では使用できません。'
    }
    if (-not (Test-Administrator)) {
        throw '管理者として実行されていません。「管理者として実行」した PowerShell から、もう一度実行してください。何も変更していません。'
    }

    # ---- 管理ツールが 1 つも無ければ、その場で作る ----
    if ((-not (Test-Path $toolClr4)) -and (-not (Test-Path $toolClr2))) {
        Write-Host ''
        Write-Host '管理ツールが見つからないため、先に管理ツールをコンパイルします。'
        if (-not (Test-Path (Join-Path $sourceDirectory 'NemesIISGuardTool\Program.cs'))) {
            throw ('ソース ファイルが見つかりません: ' + $sourceDirectory + ' (配布物の中身を、フォルダー構成を保ったまま展開し直してください)')
        }
        if (-not (Test-Path $outputDirectory)) { New-Item -ItemType Directory -Path $outputDirectory | Out-Null }
        $compiledAny = $false
        if (Test-Path $compilerClr4) { Invoke-ToolCompile -Compiler $compilerClr4 -OutputFile $toolClr4; $compiledAny = $true }
        if (Test-Path $compilerClr2) { Invoke-ToolCompile -Compiler $compilerClr2 -OutputFile $toolClr2; $compiledAny = $true }
        if (-not $compiledAny) {
            throw ('.NET Framework の C# コンパイラが見つかりません: ' + $frameworkDirectory + ' (手作業で解除する方法は、README の「手作業で解除する」を参照してください)')
        }
    }

    # ---- どの管理ツールで解除するかを決める ----
    # CLR 4 用のモジュールは CLR 4 用のツールで、CLR 2.0 用のモジュールは CLR 2.0 用のツールで解除する。
    # 片方のツールしか無い場合は、あるほうのツールで両方の登録を取り除く。
    $toolForClr4 = $toolClr4
    if (-not (Test-Path $toolForClr4)) { $toolForClr4 = $toolClr2 }
    $toolForClr2 = $toolClr2
    if (-not (Test-Path $toolForClr2)) { $toolForClr2 = $toolClr4 }

    # ---- 管理ツールへ渡すオプションを組み立てる ----
    $uninstallOptions = @()
    if ($KeepGac) { $uninstallOptions += '--keep-gac' }
    if ($NoIntegrated) { $uninstallOptions += '--no-integrated' }
    if ($AllowSharedConfiguration) { $uninstallOptions += '--allow-shared-config' }
    if ($Force) { $uninstallOptions += '--force' }

    Write-Host ''
    Write-Host '============================================================'
    Write-Host ' NemesIIS Guard の解除'
    Write-Host '============================================================'

    $hasFailure = $false

    # CLR 4 (.NET Framework 4.x) 用
    $exitCode = Invoke-External -FilePath $toolForClr4 -ArgumentList (@('uninstall', 'NemesIISGuardClr4') + $uninstallOptions)
    if ($exitCode -ne 0) { $hasFailure = $true }

    # CLR 2.0 (.NET Framework 2.0 / 3.0 / 3.5) 用
    $exitCode = Invoke-External -FilePath $toolForClr2 -ArgumentList (@('uninstall', 'NemesIISGuardClr2') + $uninstallOptions)
    if ($exitCode -ne 0) { $hasFailure = $true }

    Write-Host ''
    Write-Host '============================================================'
    if ($hasFailure) {
        Write-Host '[WARN]  解除は完了していません。上に表示されたメッセージを確認してください。'
        Write-Host '        - 「GAC にまだ残っています」と表示された場合:'
        Write-Host '            iisreset を実行した後で、もう一度このスクリプトを実行してください。'
        Write-Host '            (設定ファイルの登録は既に外れているので、Web サイトの動作には影響ありません。)'
        Write-Host '        - 「共有構成」と表示された場合:'
        Write-Host '            README の「Web ファーム (共有構成) の場合」を参照してください。'
        Write-Host '============================================================'
        exit 1
    }
    Write-Host '[OK]    解除が終わりました。'
    Write-Host '        稼働中のアプリケーションへ確実に反映するには、iisreset を実行してください。'
    Write-Host '============================================================'
    exit 0
}
catch {
    Write-Host ''
    Write-Host ('[ERROR] ' + $_.Exception.Message)
    exit 1
}
