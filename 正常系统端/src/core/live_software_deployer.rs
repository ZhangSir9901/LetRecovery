//! 本文件核心作用：在当前运行的 Windows 系统中即时部署安装器/压缩包/单文件/免安装目录软件（复用核心 C/D/自定义盘与智能判别引擎）。

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Serialize;

use lr_core::custom_software_deploy::{
    powershell_custom_deploy_functions, CustomDeployKind, CustomPackageSpec,
    SoftwareInstallLocationConfig,
};
use lr_core::scoped_temp_file::ScopedTempDir;
use lr_core::software_install::{
    parse_silent_install_template_with_dir, FirstLogonSoftwarePlanEntry, SelectedSoftwarePackage,
    SilentInstallerProgram, FIRST_LOGON_INSTALLER_ARGUMENT_PLACEHOLDER,
    FIRST_LOGON_INSTALL_DIR_ARGUMENT_PLACEHOLDER, PORTABLE_SENTINEL_COMMAND,
};

use crate::utils::cmd::create_command;
use crate::utils::path::get_bin_dir;

#[derive(Serialize)]
struct LiveDeployJob<'a> {
    payload_file: String,
    scripts_directory: String,
    system_volume_root: String,
    log_path: String,
    entry: &'a FirstLogonSoftwarePlanEntry,
}

/// 将用户勾选的软件及配置位置转换为一条可在当前系统直接执行的部署条目，并生成纯 ASCII PowerShell 脚本。
pub fn build_live_deploy_script(
    payload_path: &Path,
    package: &SelectedSoftwarePackage,
    location: &SoftwareInstallLocationConfig,
    work_dir: &Path,
) -> Result<(String, PathBuf)> {
    let mut stamped = package.clone();
    let mut spec = stamped.custom_spec.unwrap_or_default();
    spec.location_policy = location.clone();
    stamped.custom_spec = Some(spec.clone());

    let entry = build_plan_entry(&stamped, payload_path)?;
    let system_volume_root = resolve_system_volume_root();
    let log_path = work_dir.join("live-deploy.log");
    let job = LiveDeployJob {
        payload_file: payload_path.to_string_lossy().into_owned(),
        scripts_directory: work_dir.to_string_lossy().into_owned(),
        system_volume_root,
        log_path: log_path.to_string_lossy().into_owned(),
        entry: &entry,
    };

    let job_json_path = work_dir.join("job.json");
    let job_json_bytes = serde_json::to_vec(&job).context("序列化即时部署任务失败")?;
    fs::write(&job_json_path, job_json_bytes).context("写入即时部署任务文件失败")?;

    let job_path_escaped = job_json_path.to_string_lossy().replace('\'', "''");
    let functions = powershell_custom_deploy_functions();

    let script = format!(
        r#"$ErrorActionPreference = 'Stop'
$jobFile = '{job_path_escaped}'
$jobJson = [System.IO.File]::ReadAllText($jobFile, [System.Text.Encoding]::UTF8)
$job = ConvertFrom-Json -InputObject $jobJson
$logPath = [string]$job.log_path
$entry = $job.entry
$installer = [string]$job.payload_file
$systemVolumeRoot = [string]$job.system_volume_root
$directory = [string]$job.scripts_directory
function Invoke-LrBoundedProcess([string]$FilePath, [string[]]$ArgumentList, [int]$TimeoutMilliseconds, [string]$Label) {{
  $boundedProcess = Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -WindowStyle Hidden -PassThru
  try {{ $null = $boundedProcess.Handle }} catch {{}}
  if (-not $boundedProcess.WaitForExit($TimeoutMilliseconds)) {{
    try {{ $boundedProcess.Kill() }} catch {{}}
    try {{ [void]$boundedProcess.WaitForExit(5000) }} catch {{}}
    [System.IO.File]::AppendAllText($logPath, ("{{0}}: warning timeout={{1}}ms`r`n" -f $Label, $TimeoutMilliseconds))
    return 1460
  }}
  try {{ $boundedProcess.WaitForExit() }} catch {{}}
  $boundedExitCode = $boundedProcess.ExitCode
  if ($null -eq $boundedExitCode) {{ return 0 }}
  return [int]$boundedExitCode
}}
{functions}
if (-not [System.IO.File]::Exists($installer)) {{ throw ('payload file missing: ' + $installer) }}
if ([string]$entry.program -eq 'portable') {{
  Deploy-LrPortableEntry $entry $installer $directory $systemVolumeRoot $logPath
  exit 0
}}
$resolvedAppDir = Resolve-LrTargetAppDirectory $entry $systemVolumeRoot $logPath
if ([string]$entry.program -eq 'msiexec') {{
  $program = [System.IO.Path]::Combine($env:SystemRoot, 'System32', 'msiexec.exe')
}} else {{
  $program = $installer
}}
$dirPlaceholderReplaced = $false
$arguments = @($entry.arguments | ForEach-Object {{
  $argument = [string]$_
  if ($argument -eq '{installer_ph}') {{ $installer }} elseif ($argument.Contains('{dir_ph}')) {{
    $dirPlaceholderReplaced = $true
    if ($argument -eq '{dir_ph}') {{
      if ($resolvedAppDir.Contains(' ')) {{ ('"' + $resolvedAppDir + '"') }} else {{ $resolvedAppDir }}
    }} elseif ($argument.StartsWith('/D=', [System.StringComparison]::OrdinalIgnoreCase)) {{
      $argument.Replace('{dir_ph}', $resolvedAppDir)
    }} else {{
      $quotedDir = if ($resolvedAppDir.Contains(' ') -and -not $argument.Contains('"')) {{ ('"' + $resolvedAppDir + '"') }} else {{ $resolvedAppDir }}
      $argument.Replace('{dir_ph}', $quotedDir)
    }}
  }} else {{
    if ($argument.Contains(' ') -and -not $argument.Contains('"')) {{ ('"' + $argument + '"') }} else {{ $argument }}
  }}
}})
if (-not $dirPlaceholderReplaced -and -not [string]::IsNullOrWhiteSpace($resolvedAppDir) -and $null -ne $entry.custom_spec) {{
  $fw = [string]$entry.custom_spec.installer_framework
  $hasExplicitDir = ($arguments | Where-Object {{ $_ -match '(?i)^(/DIR=|INSTALLDIR=|/D=)' }}).Count -gt 0
  if (-not $hasExplicitDir) {{
    if ($fw -eq 'inno_setup') {{
      $arguments += ('/DIR="' + $resolvedAppDir + '"')
    }} elseif ($fw -eq 'msi' -and [string]$entry.program -eq 'msiexec') {{
      $arguments += ('INSTALLDIR="' + $resolvedAppDir + '"')
    }} elseif ($fw -eq 'nsis') {{
      $arguments += ('/D=' + $resolvedAppDir)
    }}
  }}
}}
$ec = Invoke-LrBoundedProcess $program $arguments 1800000 ('Live installer ' + [string]$entry.id)
if (@(0, 1641, 3010) -notcontains $ec) {{
  throw ('installer exited with code ' + $ec)
}}
"#,
        installer_ph = FIRST_LOGON_INSTALLER_ARGUMENT_PLACEHOLDER,
        dir_ph = FIRST_LOGON_INSTALL_DIR_ARGUMENT_PLACEHOLDER,
    );

    if !script.is_ascii() {
        bail!("generated live deploy PowerShell script contains non-ASCII characters");
    }
    Ok((script, log_path))
}

fn build_plan_entry(
    package: &SelectedSoftwarePackage,
    payload_path: &Path,
) -> Result<FirstLogonSoftwarePlanEntry> {
    let spec: CustomPackageSpec = package.custom_spec.clone().unwrap_or_default();
    if spec.deploy_kind != CustomDeployKind::Installer
        || package.silent_command.trim() == PORTABLE_SENTINEL_COMMAND
    {
        return Ok(FirstLogonSoftwarePlanEntry {
            id: package.id.clone(),
            name: package.name.clone(),
            filename: package.filename.clone(),
            program: "portable".to_owned(),
            arguments: Vec::new(),
            custom_spec: Some(spec),
        });
    }

    let install_dir = PathBuf::from(r"C:\Program Files").join(&package.id);
    let install_dir_text = install_dir.to_string_lossy().into_owned();
    let payload_text = payload_path.to_string_lossy().into_owned();
    let mut parsed = parse_silent_install_template_with_dir(
        &package.silent_command,
        payload_path,
        Some(&install_dir),
    )?;
    for arg in &mut parsed.arguments {
        if arg.eq_ignore_ascii_case(&payload_text) {
            *arg = FIRST_LOGON_INSTALLER_ARGUMENT_PLACEHOLDER.to_owned();
        } else if arg.contains(&install_dir_text) {
            *arg = arg.replace(
                &install_dir_text,
                FIRST_LOGON_INSTALL_DIR_ARGUMENT_PLACEHOLDER,
            );
        }
    }
    let program = match parsed.program {
        SilentInstallerProgram::DownloadedInstaller(_) => "installer",
        SilentInstallerProgram::WindowsInstaller => "msiexec",
    };
    Ok(FirstLogonSoftwarePlanEntry {
        id: package.id.clone(),
        name: package.name.clone(),
        filename: package.filename.clone(),
        program: program.to_owned(),
        arguments: parsed.arguments,
        custom_spec: Some(spec),
    })
}

fn resolve_system_volume_root() -> String {
    if let Some(root) = std::env::var_os("SystemRoot") {
        let path = PathBuf::from(root);
        if let Some(anchor) = path.ancestors().last() {
            let text = anchor.to_string_lossy().into_owned();
            if text.ends_with('\\') {
                return text;
            }
            return format!("{text}\\");
        }
    }
    r"C:\".to_owned()
}

fn stage_7z_cli_into_work_dir(work_dir: &Path) {
    let bin_dir = get_bin_dir();
    let candidates = [bin_dir.join("7z_cli"), bin_dir];
    let Some(src_dir) = candidates
        .into_iter()
        .find(|dir| dir.join("7z.exe").is_file() && dir.join("7z.dll").is_file())
    else {
        return;
    };
    let dst_dir = work_dir.join("Tools").join("7z");
    if fs::create_dir_all(&dst_dir).is_err() {
        return;
    }
    for name in ["7z.exe", "7z.dll"] {
        let _ = fs::copy(src_dir.join(name), dst_dir.join(name));
    }
}

/// 在当前系统上执行下载/暂存后的一键自动部署。
pub fn deploy_software_on_current_system(
    payload_path: &Path,
    package: &SelectedSoftwarePackage,
    location: &SoftwareInstallLocationConfig,
) -> Result<String> {
    if !payload_path.is_file() {
        bail!("待安装文件不存在: {}", payload_path.display());
    }
    let temp_dir = ScopedTempDir::create_in(&std::env::temp_dir(), "LetRecovery_LiveDeploy")
        .context("创建即时软件部署临时目录失败")?;
    stage_7z_cli_into_work_dir(temp_dir.path());

    let (script, log_path) =
        build_live_deploy_script(payload_path, package, location, temp_dir.path())?;
    let script_path = temp_dir.path().join("deploy.ps1");
    fs::write(&script_path, script.as_bytes()).context("写入即时部署脚本失败")?;

    let ps_exe = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");

    let output = create_command(&ps_exe)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&script_path)
        .output()
        .with_context(|| format!("启动 PowerShell 部署 {} 失败", package.name))?;

    let deploy_log = fs::read_to_string(&log_path).unwrap_or_default();
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !deploy_log.trim().is_empty() {
            deploy_log.trim().to_owned()
        } else {
            format!("退出码 {:?}", output.status.code())
        };
        bail!("部署 {} 失败: {}", package.name, detail);
    }

    log::info!(
        "[LIVE DEPLOY] deployed software={} payload={}\n{}",
        package.name,
        payload_path.display(),
        deploy_log.trim()
    );
    Ok(deploy_log)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lr_core::custom_software_deploy::{CustomSourceKind, InstallDrivePreference};

    #[test]
    fn generates_pure_ascii_live_deploy_script_for_smart_auto_and_custom_drive() {
        let temp = ScopedTempDir::create_in(&std::env::temp_dir(), "lr-live-script").unwrap();
        let payload = temp.path().join("中文工具.7z");
        fs::write(&payload, b"7z").unwrap();

        let pkg = SelectedSoftwarePackage {
            id: "tool-cn".to_owned(),
            name: "中文工具测试".to_owned(),
            download_url: "https://wwp.lanzouv.com/iTest".to_owned(),
            filename: "中文工具.7z".to_owned(),
            silent_command: PORTABLE_SENTINEL_COMMAND.to_owned(),
            requires_admin: true,
            custom_spec: Some(CustomPackageSpec {
                source_kind: CustomSourceKind::Lanzou,
                deploy_kind: CustomDeployKind::SmartAuto,
                ..CustomPackageSpec::default()
            }),
        };
        let location = SoftwareInstallLocationConfig {
            preference: InstallDrivePreference::PreferDDrive,
            custom_directory: String::new(),
        };
        let (script, _) = build_live_deploy_script(&payload, &pkg, &location, temp.path()).unwrap();
        assert!(script.is_ascii());
        assert!(script.contains("Deploy-LrPortableEntry"));
        assert!(script.contains("Get-LrExeInstallerFramework"));
    }
}
