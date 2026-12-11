// ============================================================================
//  NemesIIS Guard - AssemblyInfo.cs (HttpModule 用)
//  パッチ ID : dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025
//
//  HttpModule のアセンブリの識別情報。
//  アセンブリ名 (NemesIISGuardClr4 / NemesIISGuardClr2) はコンパイル時の /out で決まる。
//  厳密名の鍵は csc の /keyfile オプションで与える (ソースには書かない)。
//
//  注意: AllowPartiallyTrustedCallers 属性は付けない。
//        ASP.NET は HttpModule の型については、この属性が無くても部分信頼
//        (Medium trust 等) のアプリケーションへ読み込む。属性を付けないことで、
//        このアセンブリのコードは常に完全信頼として扱われる。
// ============================================================================
using System;
using System.Reflection;
using System.Runtime.InteropServices;

[assembly: AssemblyTitle("NemesIIS Guard")]
[assembly: AssemblyDescription("NemesIIS (CVE-2026-142748) mitigation patch: an ASP.NET HttpModule that rejects dangerous request paths before ASP.NET compiles a page. Patch ID: dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025")]
[assembly: AssemblyProduct("NemesIIS Guard (dn_eolpatch_20261210_buag84_nemesiis_guard_win2008_to_win2025)")]
[assembly: AssemblyCompany("Daiyuu Nobori")]
[assembly: AssemblyCopyright("Copyright (c) 2026 Daiyuu Nobori")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]
[assembly: ComVisible(false)]
[assembly: CLSCompliant(true)]
