use artiferris_domain::artifact_scan::{ScanError, ScanFailure};
use artiferris_domain::docker_scan::{DockerImageScannerPort, DockerScanReport, DockerVulnerability};
use artiferris_domain::error::DomainError;
use async_trait::async_trait;
use serde::Deserialize;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::process::Command;
use tokio::sync::{RwLock, RwLockReadGuard};

/// Wall-clock budget for one `trivy` run; past it the process is killed.
const SCAN_TIMEOUT: Duration = Duration::from_secs(300);

/// How long the vulnerability database is used before asking Trivy to refresh it. Trivy downloads nothing if there is
/// nothing newer.
const DATABASE_CHECK_INTERVAL: Duration = Duration::from_secs(3600);

/// Shells out to `trivy`, pointed at this deployment's own registry over loopback, authenticated with an internally-minted token (`--insecure` since it speaks plain HTTP internally).
pub struct TrivyDockerImageScanner {
    program: OsString,
    /// e.g. `127.0.0.1:8080` — not derived from the host external clients use.
    registry_host: String,
    /// Written while the database is refreshed, read while a scan uses it: a scan never sees a file being replaced, and
    /// two scans never download it at once.
    database: RwLock<Option<Database>>,
}

struct Database {
    checked_at: Instant,
    updated_at: Option<OffsetDateTime>,
}

impl TrivyDockerImageScanner {
    pub fn new(registry_host: String) -> Self {
        Self::with_program("trivy".into(), registry_host)
    }

    fn with_program(program: OsString, registry_host: String) -> Self {
        Self { program, registry_host, database: RwLock::new(None) }
    }

    /// The refreshed database, which stays as it is as long as the guard is held.
    async fn database(&self) -> Result<RwLockReadGuard<'_, Option<Database>>, ScanError> {
        let is_fresh = |database: &Option<Database>| database.as_ref().is_some_and(|d| d.checked_at.elapsed() < DATABASE_CHECK_INTERVAL);
        let current = self.database.read().await;
        if is_fresh(&current) {
            return Ok(current);
        }
        drop(current);
        let mut database = self.database.write().await;
        // Another scan may have refreshed it in the meantime.
        if !is_fresh(&database) {
            let workspace = workspace()?;
            let mut download = trivy_command(&self.program, workspace.path(), std::env::vars());
            download.args(["image", "--download-db-only", "--quiet"]);
            run(download, "refreshing the vulnerability database").await.map_err(|e| match e.failure {
                ScanFailure::TimedOut => e,
                _ => ScanError::new(ScanFailure::DatabaseUnavailable, e.detail),
            })?;
            let mut version = trivy_command(&self.program, workspace.path(), std::env::vars());
            version.args(["version", "--format", "json"]);
            let updated_at = run(version, "reading the vulnerability database version").await.ok().and_then(|output| parse_database_date(&output));
            *database = Some(Database { checked_at: Instant::now(), updated_at });
        }
        Ok(database.downgrade())
    }
}

/// Runs a prepared `Command` and returns its output, killing it past the timeout or when the scan is given up.
async fn run(command: Command, doing: &str) -> Result<Vec<u8>, ScanError> {
    let output = output_within(command, SCAN_TIMEOUT, doing).await?;
    if !output.status.success() {
        return Err(ScanError::new(ScanFailure::ScannerError, format!("{doing}: {}", String::from_utf8_lossy(&output.stderr).trim())));
    }
    Ok(output.stdout)
}

async fn output_within(mut command: Command, timeout: Duration, doing: &str) -> Result<std::process::Output, ScanError> {
    command.kill_on_drop(true);
    tokio::time::timeout(timeout, command.output())
        .await
        .map_err(|_| ScanError::new(ScanFailure::TimedOut, format!("{doing}: trivy ran for too long")))?
        .map_err(|e| ScanError::new(ScanFailure::ScannerError, format!("{doing}: running trivy: {e}")))
}

#[async_trait]
impl DockerImageScannerPort for TrivyDockerImageScanner {
    async fn scan(
        &self,
        repository_name: &str,
        image_name: &str,
        reference: &str,
        platform: Option<&str>,
        mint_registry_token: &(dyn Fn() -> Result<String, DomainError> + Send + Sync),
    ) -> Result<DockerScanReport, ScanError> {
        let database = self.database().await?;
        let image_ref = build_image_ref(&self.registry_host, repository_name, image_name, reference);

        // Only now: a token minted before the database was ready could be spent by the time it is.
        let registry_token = mint_registry_token()?;

        // Kept alive until the scan ends; dropping it deletes the token from disk, with whatever Trivy left behind.
        let workspace = workspace()?;
        write_registry_credentials(workspace.path(), &self.registry_host, &registry_token)?;
        let command = scan_command(&self.program, &image_ref, platform, workspace.path(), std::env::vars());

        let output = run(command, &format!("scanning {image_ref}")).await?;
        Ok(DockerScanReport { vulnerabilities: parse_trivy_output(&output)?, database_updated_at: database.as_ref().and_then(|d| d.updated_at) })
    }
}

/// A Docker config is matched per registry host, so the token only reaches ours. `TRIVY_REGISTRY_TOKEN`
/// would also be sent to mirror.gcr.io when Trivy downloads its vulnerability DB, which rejects it.
fn docker_config_json(registry_host: &str, registry_token: &str) -> String {
    serde_json::json!({ "auths": { registry_host: { "registrytoken": registry_token } } }).to_string()
}

/// A 0700 directory for one Trivy process: its Docker config and its temporary files, removed on drop. A killed Trivy
/// does not clean up after itself, and what it was downloading is large.
fn workspace() -> Result<tempfile::TempDir, DomainError> {
    let io_error = |e: std::io::Error| DomainError::Infrastructure(format!("creating trivy's temporary directory: {e}"));
    let dir = tempfile::Builder::new().prefix("artiferris-trivy-").tempdir().map_err(io_error)?;
    std::fs::set_permissions(dir.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).map_err(io_error)?;
    Ok(dir)
}

/// A 0600 file, not a CLI arg, which any co-located process could read.
fn write_registry_credentials(workspace: &Path, registry_host: &str, registry_token: &str) -> Result<(), DomainError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let io_error = |e: std::io::Error| DomainError::Infrastructure(format!("writing trivy registry credentials: {e}"));
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(workspace.join("config.json")).map_err(io_error)?;
    file.write_all(docker_config_json(registry_host, registry_token).as_bytes()).map_err(io_error)
}

/// The only parent variables Trivy gets: enough to find its cache and reach its DB mirror, never the server's own secrets.
const TRIVY_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "XDG_CACHE_HOME",
    "TRIVY_CACHE_DIR",
    "TRIVY_DB_REPOSITORY",
    "TRIVY_JAVA_DB_REPOSITORY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// Trivy parses attacker-supplied image layers, so it starts from an empty environment.
fn trivy_command(program: &OsStr, workspace: &Path, parent_env: impl Iterator<Item = (String, String)>) -> Command {
    let mut command = Command::new(program);
    command.env_clear();
    command.envs(parent_env.filter(|(name, _)| TRIVY_ENV_ALLOWLIST.contains(&name.as_str())));
    command.env("DOCKER_CONFIG", workspace).env("TMPDIR", workspace);
    command
}

fn scan_command(program: &OsStr, image_ref: &str, platform: Option<&str>, workspace: &Path, parent_env: impl Iterator<Item = (String, String)>) -> Command {
    let mut command = trivy_command(program, workspace, parent_env);
    command.args(["image", "--format", "json", "--quiet", "--insecure", "--skip-db-update"]);
    // The default cache is one file that a single Trivy process may open: the scans running next to it would fail.
    command.args(["--cache-backend", "memory"]);
    if let Some(platform) = platform {
        command.arg("--platform").arg(platform);
    }
    command.arg(image_ref);
    command
}

/// A tag uses `:`, a digest uses `@` — conflating the two produces a reference `trivy`/`go-containerregistry` reject outright.
fn build_image_ref(registry_host: &str, repository_name: &str, image_name: &str, reference: &str) -> String {
    let separator = if reference.starts_with("sha256:") { "@" } else { ":" };
    format!("{registry_host}/{repository_name}/{image_name}{separator}{reference}")
}

#[derive(Debug, Deserialize)]
struct TrivyReport {
    #[serde(rename = "Results", default)]
    results: Vec<TrivyResult>,
}

#[derive(Debug, Deserialize)]
struct TrivyResult {
    #[serde(rename = "Vulnerabilities", default)]
    vulnerabilities: Vec<TrivyVulnerability>,
}

#[derive(Debug, Deserialize)]
struct TrivyVulnerability {
    #[serde(rename = "VulnerabilityID")]
    vulnerability_id: String,
    #[serde(rename = "PkgName")]
    pkg_name: String,
    #[serde(rename = "InstalledVersion")]
    installed_version: String,
    #[serde(rename = "FixedVersion", default)]
    fixed_version: Option<String>,
    #[serde(rename = "Severity", default)]
    severity: Option<String>,
    #[serde(rename = "Title", default)]
    title: Option<String>,
    #[serde(rename = "PrimaryURL", default)]
    primary_url: Option<String>,
}

fn parse_database_date(version_output: &[u8]) -> Option<OffsetDateTime> {
    let version: serde_json::Value = serde_json::from_slice(version_output).ok()?;
    artiferris_domain::rfc3339::parse(version.get("VulnerabilityDB")?.get("UpdatedAt")?.as_str()?).ok()
}

fn parse_trivy_output(bytes: &[u8]) -> Result<Vec<DockerVulnerability>, DomainError> {
    let report: TrivyReport = serde_json::from_slice(bytes).map_err(|e| DomainError::Infrastructure(format!("parsing trivy output: {e}")))?;
    Ok(report
        .results
        .into_iter()
        .flat_map(|r| r.vulnerabilities)
        .map(|v| DockerVulnerability {
            id: v.vulnerability_id,
            package_name: v.pkg_name,
            installed_version: v.installed_version,
            fixed_version: v.fixed_version,
            severity: v.severity.unwrap_or_else(|| "UNKNOWN".to_string()),
            title: v.title,
            primary_url: v.primary_url,
            discovered_at: None,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_docker_config_scopes_the_token_to_the_registry_host_only() {
        let config: serde_json::Value = serde_json::from_str(&docker_config_json("127.0.0.1:8080", "the-token")).unwrap();
        let auths = config["auths"].as_object().unwrap();
        assert_eq!(auths.len(), 1);
        assert_eq!(auths["127.0.0.1:8080"]["registrytoken"], "the-token");
    }

    #[test]
    fn a_token_with_json_special_characters_is_escaped_not_injected() {
        let config: serde_json::Value = serde_json::from_str(&docker_config_json("127.0.0.1:8080", r#"a"b\c"#)).unwrap();
        assert_eq!(config["auths"]["127.0.0.1:8080"]["registrytoken"], r#"a"b\c"#);
    }

    #[test]
    fn the_credentials_are_written_owner_only_and_removed_on_drop() {
        use std::os::unix::fs::PermissionsExt;

        let dir = workspace().unwrap();
        write_registry_credentials(dir.path(), "127.0.0.1:8080", "the-token").unwrap();
        let file = dir.path().join("config.json");
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(std::fs::read_to_string(&file).unwrap().contains("the-token"));

        let path = dir.path().to_path_buf();
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn the_scan_command_gets_a_scoped_docker_config_and_never_the_global_registry_token() {
        let command = scan_command("trivy".as_ref(), "127.0.0.1:8080/r/i:t", None, Path::new("/tmp/cfg"), std::env::vars());
        let envs: Vec<_> = command.as_std().get_envs().collect();
        assert!(envs.iter().any(|(k, v)| *k == "DOCKER_CONFIG" && *v == Some(std::ffi::OsStr::new("/tmp/cfg"))));
        assert!(envs.iter().all(|(k, _)| *k != "TRIVY_REGISTRY_TOKEN"));
    }

    #[tokio::test]
    async fn trivy_never_sees_the_servers_secrets() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let fake_trivy = dir.path().join("trivy");
        std::fs::write(&fake_trivy, "#!/bin/sh\nenv\n").unwrap();
        std::fs::set_permissions(&fake_trivy, std::fs::Permissions::from_mode(0o755)).unwrap();

        unsafe { std::env::set_var("ARTIFERRIS_TEST_CANARY_SECRET", "canary-secret-value") };
        let command = scan_command(fake_trivy.as_os_str(), "127.0.0.1:8080/r/i:t", None, Path::new("/tmp/cfg"), std::env::vars());

        let output = output_within(command, Duration::from_secs(10), "test").await.unwrap();
        let seen = String::from_utf8(output.stdout).unwrap();

        assert!(seen.contains("DOCKER_CONFIG=/tmp/cfg"), "got: {seen}");
        assert!(seen.contains("PATH="), "got: {seen}");
        assert!(!seen.contains("canary-secret-value") && !seen.contains("ARTIFERRIS_TEST_CANARY_SECRET"), "trivy inherited the parent environment: {seen}");
    }

    #[test]
    fn only_allow_listed_variables_are_forwarded_to_trivy() {
        let parent_env = [("PATH", "/usr/bin"), ("HTTPS_PROXY", "http://proxy:3128"), ("JWT_SECRET", "x"), ("SECRETS_ENCRYPTION_KEY", "y"), ("DATABASE_URL", "z")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()));
        let command = scan_command("trivy".as_ref(), "img", None, Path::new("/tmp/cfg"), parent_env);
        let names: Vec<String> = command.as_std().get_envs().filter_map(|(k, v)| v.map(|_| k.to_string_lossy().into_owned())).collect();

        assert!(names.contains(&"PATH".to_string()) && names.contains(&"HTTPS_PROXY".to_string()) && names.contains(&"DOCKER_CONFIG".to_string()));
        for secret in ["JWT_SECRET", "SECRETS_ENCRYPTION_KEY", "DATABASE_URL"] {
            assert!(!names.contains(&secret.to_string()), "{secret} was forwarded");
        }
    }

    #[test]
    fn builds_a_tag_reference_with_a_colon() {
        assert_eq!(build_image_ref("127.0.0.1:8080", "myrepo", "myimage", "latest"), "127.0.0.1:8080/myrepo/myimage:latest");
    }

    #[test]
    fn builds_a_digest_reference_with_an_at_sign() {
        let digest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(build_image_ref("127.0.0.1:8080", "myrepo", "myimage", digest), format!("127.0.0.1:8080/myrepo/myimage@{digest}"));
    }

    #[test]
    fn parses_real_trivy_json_output_into_flat_vulnerabilities() {
        let fixture = serde_json::json!({
            "Results": [
                {
                    "Target": "myimage (alpine 3.15.4)",
                    "Class": "os-pkgs",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2022-4450",
                            "PkgName": "libcrypto1.1",
                            "InstalledVersion": "1.1.1n-r0",
                            "FixedVersion": "1.1.1t-r0",
                            "Severity": "HIGH",
                            "Title": "openssl: double free after calling PEM_read_bio_ex",
                            "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2022-4450"
                        }
                    ]
                },
                {
                    "Target": "myimage (clean layer)",
                    "Class": "os-pkgs"
                }
            ]
        });
        let vulnerabilities = parse_trivy_output(fixture.to_string().as_bytes()).unwrap();

        assert_eq!(vulnerabilities.len(), 1);
        assert_eq!(vulnerabilities[0].id, "CVE-2022-4450");
        assert_eq!(vulnerabilities[0].package_name, "libcrypto1.1");
        assert_eq!(vulnerabilities[0].fixed_version, Some("1.1.1t-r0".to_string()));
        assert_eq!(vulnerabilities[0].severity, "HIGH");
    }

    #[test]
    fn a_report_with_no_results_at_all_parses_to_an_empty_list() {
        let vulnerabilities = parse_trivy_output(b"{}").unwrap();
        assert!(vulnerabilities.is_empty());
    }

    #[test]
    fn a_vulnerability_missing_a_severity_defaults_to_unknown() {
        let fixture = serde_json::json!({
            "Results": [{
                "Vulnerabilities": [{
                    "VulnerabilityID": "CVE-0000-0000",
                    "PkgName": "somepkg",
                    "InstalledVersion": "1.0.0"
                }]
            }]
        });
        let vulnerabilities = parse_trivy_output(fixture.to_string().as_bytes()).unwrap();
        assert_eq!(vulnerabilities[0].severity, "UNKNOWN");
        assert_eq!(vulnerabilities[0].fixed_version, None);
    }

    #[tokio::test]
    async fn a_scan_that_runs_too_long_is_killed_and_times_out() {
        let mut command = Command::new("sleep");
        command.arg("2");
        let started = Instant::now();
        let error = output_within(command, Duration::from_millis(200), "test").await.unwrap_err();
        assert_eq!(error.failure, ScanFailure::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(1), "must not wait for the full subprocess duration");
    }

    #[test]
    fn the_database_date_is_read_from_trivys_version() {
        let output = br#"{"Version":"0.74.0","VulnerabilityDB":{"Version":2,"NextUpdate":"2026-12-25T06:49:19.123456789Z","UpdatedAt":"2026-12-24T06:49:19.123456789Z"}}"#;
        assert_eq!(parse_database_date(output).unwrap().date(), time::macros::date!(2026-12-24));
        assert_eq!(parse_database_date(br#"{"Version":"0.74.0"}"#), None);
    }

    /// A stand-in for Trivy that logs its arguments and runs `script` for each scan.
    fn fake_trivy(script: &str) -> (tempfile::TempDir, TrivyDockerImageScanner) {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("trivy");
        let log = dir.path().join("log");
        std::fs::write(
            &program,
            format!("#!/bin/sh\necho \"$@\" >> {}\ncase \"$*\" in\n*--download-db-only*) [ ! -e {}/offline ] ;;\nversion*) echo '{{\"VulnerabilityDB\":{{\"UpdatedAt\":\"2026-12-24T06:00:00Z\"}}}}' ;;\n*) {script} ;;\nesac\n", log.display(), dir.path().display()),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let scanner = TrivyDockerImageScanner::with_program(program.into_os_string(), "127.0.0.1:1".to_string());
        (dir, scanner)
    }

    async fn scan(scanner: &TrivyDockerImageScanner) -> Result<DockerScanReport, ScanError> {
        scanner.scan("r", "i", "latest", None, &|| Ok("token".to_string())).await
    }

    #[tokio::test]
    async fn scans_share_one_database_refresh_and_report_its_date() {
        let (dir, scanner) = fake_trivy("echo '{}'");

        let (first, second) = tokio::join!(scan(&scanner), scan(&scanner));

        assert_eq!(first.unwrap().database_updated_at, Some(time::macros::datetime!(2026-12-24 06:00 UTC)));
        assert!(second.is_ok());
        let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
        assert_eq!(log.lines().filter(|line| line.contains("--download-db-only")).count(), 1, "{log}");
        assert_eq!(log.lines().filter(|line| line.contains("--skip-db-update") && line.contains("--cache-backend memory")).count(), 2, "{log}");
    }

    #[tokio::test]
    async fn a_database_that_cannot_be_downloaded_fails_the_scan_and_is_tried_again_by_the_next_one() {
        let (dir, scanner) = fake_trivy("echo '{}'");
        std::fs::write(dir.path().join("offline"), "").unwrap();
        assert_eq!(scan(&scanner).await.unwrap_err().failure, ScanFailure::DatabaseUnavailable);

        std::fs::remove_file(dir.path().join("offline")).unwrap();
        assert!(scan(&scanner).await.is_ok());
    }

    #[tokio::test]
    async fn a_failing_scan_is_an_error_not_an_empty_report() {
        let (_dir, scanner) = fake_trivy("echo boom >&2; exit 1");
        let error = scan(&scanner).await.unwrap_err();
        assert_eq!(error.failure, ScanFailure::ScannerError);
        assert!(error.detail.contains("boom"), "{error}");
    }
}
