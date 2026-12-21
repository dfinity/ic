use anyhow::Result;
use ic_system_test_driver::driver::constants::COLOCATE_CONTAINER_NAME;
use ic_system_test_driver::driver::constants::SSH_USERNAME;
use ic_system_test_driver::driver::driver_setup::{
    SSH_AUTHORIZED_PRIV_KEYS_DIR, SSH_AUTHORIZED_PUB_KEYS_DIR,
};
use ic_system_test_driver::driver::farm::HostFeature;
use ic_system_test_driver::driver::group::{CliArguments, SystemTestGroup};
use ic_system_test_driver::driver::ic::VmResourceOverrides;
use ic_system_test_driver::driver::test_env::RequiredHostFeaturesFromCmdLine;
use ic_system_test_driver::driver::test_env::{TestEnv, TestEnvAttribute};
use ic_system_test_driver::driver::test_env_api::{
    FarmBaseUrl, SshSession, scp_recv_from, scp_send_to,
};
use ic_system_test_driver::driver::test_setup::GroupSetup;
use ic_system_test_driver::driver::universal_vm::{DeployedUniversalVm, UniversalVm, UniversalVms};
use itertools::Itertools;
use slog::{error, info};
use ssh2::Session;
use std::env;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::str;
use std::time::Duration;

const UVM_NAME: &str = "colocated-test-driver";
const EXTRA_TIME_LOG_COLLECTION: Duration = Duration::from_secs(10);

pub const RUNTIME_DEPS_TAR_ZST: &str = "runtime_deps.tar.zst";
pub const ENV_TAR_ZST: &str = "env.tar.zst";

/// Directories of the host that the test driver reads, keyed by the env
/// variable naming them, and the name under which they are sent to the UVM.
const FORWARDED_DIRS: [(&str, &str); 2] = [
    ("IC_DASHBOARDS_DIR", "dashboards"),
    ("IC_PROMETHEUS_RULES_DIR", "prometheus_rules"),
];

/// Where the runtime-dep tarball is unpacked inside the UVM container: the host
/// dir /home/admin/test is bind-mounted at /home/root/test (see the `docker run`
/// below), and the deps land under runtime_deps/ there. Mirrors the colocated
/// `runtime_dep_base` in run_systest.sh.
const CONTAINER_RUNTIME_DEPS_DIR: &str = "/home/root/test/runtime_deps";

pub const TEST_STATUS_CHECK_RETRY: Duration = Duration::from_secs(5);
type ExitCode = i32;

fn main() -> Result<()> {
    SystemTestGroup::new()
        .with_overall_timeout(Duration::from_secs(3 * 60 * 60))
        .with_timeout_per_test(Duration::from_secs(3 * 60 * 60))
        .with_setup(setup)
        .remove_all_metrics_to_check()
        .execute_from_args()?;
    Ok(())
}

fn setup(env: TestEnv) {
    let colocated_test_name = env::var("COLOCATED_TEST_NAME").unwrap();
    let colocated_test_bin = env::var("TEST_BIN").unwrap();

    let log = env.logger();

    info!(
        log,
        "Preparing Universal VM {UVM_NAME} which is going to run {colocated_test_name}..."
    );

    let host_features: Vec<HostFeature> =
        env::var("COLOCATED_TEST_DRIVER_VM_REQUIRED_HOST_FEATURES")
            .map_err(|e| e.to_string())
            .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
            .unwrap_or_default();

    let vm_resource_overrides: VmResourceOverrides = env::var("COLOCATED_TEST_DRIVER_VM_RESOURCES")
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
        .unwrap_or_default();

    let uvm = UniversalVm::new(UVM_NAME.to_string())
        .with_required_host_features(host_features)
        .with_resource_overrides(vm_resource_overrides)
        .with_config_img(
            Path::new(&env::var("COLOCATED_UVM_CONFIG_IMAGE_PATH").unwrap()).to_path_buf(),
        );

    let uvm = if env::var("COLOCATED_TEST_DRIVER_VM_ENABLE_IPV4").is_ok() {
        uvm.enable_ipv4()
    } else {
        uvm
    };

    uvm.start(&env)
        .unwrap_or_else(|e| panic!("Failed to setup Universal VM {UVM_NAME} because: {e}"));
    info!(log, "Universal VM {UVM_NAME} installed!");

    // Create a tarball of the runtime dependencies such that they can be copied to the UVM.
    let runtime_deps_tar_path = env.get_path(RUNTIME_DEPS_TAR_ZST);
    info!(log, "Creating {runtime_deps_tar_path:?} ...");
    let output = Command::new("tar")
        .arg("--create")
        .arg("--file")
        .arg(&runtime_deps_tar_path)
        .arg("--auto-compress")
        .arg("--directory")
        .arg("runtime_deps")
        .arg("--dereference")
        .arg(".")
        .output()
        .unwrap_or_else(|e| panic!("Failed to tar the runtime_deps directory because: {e}"));

    if !output.status.success() {
        let err = str::from_utf8(&output.stderr).unwrap_or("");
        panic!("Tarring the runtime_deps directory failed with error: {err}");
    }

    // Create a tarball of some required files in the environment directory such that they can be copied to the UVM.
    let env_tar_path = env.get_path(ENV_TAR_ZST);
    info!(log, "Creating {env_tar_path:?} ...");
    let output = Command::new("tar")
        .arg("--create")
        .arg("--file")
        .arg(&env_tar_path)
        .arg("--auto-compress")
        .arg("--directory")
        .arg(env.base_path())
        .arg(Path::new(&FarmBaseUrl::attribute_name()).with_extension("json"))
        .arg(Path::new(&GroupSetup::attribute_name()).with_extension("json"))
        .arg(Path::new(SSH_AUTHORIZED_PUB_KEYS_DIR).join(SSH_USERNAME))
        .arg(Path::new(SSH_AUTHORIZED_PRIV_KEYS_DIR).join(SSH_USERNAME))
        .output()
        .unwrap_or_else(|e| panic!("Failed to tar the env directory because: {e}"));

    if !output.status.success() {
        let err = str::from_utf8(&output.stderr).unwrap_or("");
        panic!("Tarring the env directory failed with error: {err}");
    }

    let uvm = env.get_deployed_universal_vm(UVM_NAME).unwrap();

    info!(log, "Setting up SSH session to {UVM_NAME} UVM ...");
    let session = uvm
        .block_on_ssh_session()
        .unwrap_or_else(|e| panic!("Failed to setup SSH session to {UVM_NAME} because: {e}"));

    // Set a timeout so blocking SSH operations fail instead of hanging
    // indefinitely during network splits.
    session.set_timeout(180_000);

    scp_send_to(
        log.clone(),
        &session,
        &runtime_deps_tar_path,
        &Path::new("/home/admin").join(RUNTIME_DEPS_TAR_ZST),
        0o644,
    );
    scp_send_to(
        log.clone(),
        &session,
        &env_tar_path,
        &Path::new("/home/admin").join(ENV_TAR_ZST),
        0o644,
    );

    // Create an environment file that we SCP into the UVM. These environment
    // variables are then forward to the docker container with --env-file.
    {
        let filepath = env.get_path("env_vars");
        let mut file = File::create(filepath.clone()).expect("Could not create tempfile");

        // We remove some problematic (and unnecessary) environment variables
        // (docker/podman struggles to parse them)
        let output = Command::new("env")
            .env("BASH_FUNC_rlocation%%", "")
            .env("BASH_FUNC_is_absolute%%", "")
            .output()
            .unwrap_or_else(|e| panic!("Failed to list env: {e}"));

        // run_systest.sh leaves MKFS_FAT/MCOPY pointing at their host location
        // (the colocated wrapper dereferences them locally, see UniversalVm::start).
        // Inside the UVM container the runtime deps live under
        // CONTAINER_RUNTIME_DEPS_DIR, so rewrite just those two variables for the
        // env we forward to the container's (inner) test driver.
        let env_file = rewrite_fat_tool_paths_for_container(&output.stdout);
        file.write_all(&env_file).expect("Could not write env");

        scp_send_to(
            log.clone(),
            &session,
            &filepath,
            Path::new("/home/admin/env_vars"),
            0o644,
        );
    };

    let required_host_features = {
        if let Some(host_features) = env.read_host_features("colocated") {
            let features = host_features
                .iter()
                .map(|hf| serde_json::to_string(hf).unwrap())
                .collect::<Vec<String>>()
                .join(",");
            format!("--set-required-host-features={features}")
        } else {
            "".to_owned()
        }
    };

    // Each forwarded directory is mounted in the container at its path on the
    // host, where the env variable naming it, which is forwarded to the
    // container as is, still points at it.
    let forwarded_dirs: Vec<(&str, String)> = FORWARDED_DIRS
        .into_iter()
        .filter_map(|(env_var, name)| {
            let path = env::var(env_var).ok()?;
            send_dir_to_uvm(&env, &session, &path, name);
            Some((name, path))
        })
        .collect();
    let unpack_forwarded_dirs = forwarded_dirs
        .iter()
        .map(|(name, _)| {
            format!("tar -xf /home/admin/{name}.tar --one-top-level=/home/admin/{name}\n")
        })
        .join("");
    let mount_forwarded_dirs = forwarded_dirs
        .iter()
        .map(|(name, path)| {
            let path = path.replace('\'', "'\\''");
            format!("-v '/home/admin/{name}:{path}:ro' \\\n  ")
        })
        .join("");

    info!(log, "Creating final docker image ...");

    let forward_ssh_agent =
        env::var("COLOCATED_TEST_DRIVER_VM_FORWARD_SSH_AGENT").unwrap_or("".to_string());

    let metrics_flag = match env::var("ENABLE_METRICS") {
        Ok(val) if val == "1" || val.eq_ignore_ascii_case("true") => "--enable-metrics".to_string(),
        _ => "".to_string(),
    };

    let logs_flag = if env::var("VECTOR_VM_PATH").is_err() {
        "--no-logs".to_string()
    } else {
        "".to_string()
    };

    let cli_arguments = CliArguments::read_attribute(&env);
    let exclude_logs_args = cli_arguments
        .exclude_logs
        .iter()
        .flat_map(|pattern| ["--exclude-logs", pattern.as_str()])
        .join(" ");

    let prepare_docker_script = &format!(
        r#"
set -e

# Unpack uploaded tarballs under /home/admin/test which will become the test's working directory:
mkdir -p /home/admin/test
tar -xf /home/admin/{RUNTIME_DEPS_TAR_ZST} --one-top-level="/home/admin/test/runtime_deps"
tar -xf /home/admin/{ENV_TAR_ZST} --one-top-level="/home/admin/test/root_env"
chmod 700 /home/admin/test/root_env/{SSH_AUTHORIZED_PRIV_KEYS_DIR}
chmod 600 /home/admin/test/root_env/{SSH_AUTHORIZED_PRIV_KEYS_DIR}/*
{unpack_forwarded_dirs}

docker load -i /config/ubuntu_test_runtime.tar

cat <<'EOF' > /home/admin/run
#!/bin/sh
if [ "{forward_ssh_agent}" ] && [ -n "${{SSH_AUTH_SOCK:-}}" ] && [ -e "${{SSH_AUTH_SOCK:-}}" ]; then
    DOCKER_RUN_ARGS+=(
        -v "$SSH_AUTH_SOCK:/ssh-agent"
        -e SSH_AUTH_SOCK="/ssh-agent"
    )
else
    echo "No ssh-agent to forward."
fi
docker run \
  --name {COLOCATE_CONTAINER_NAME} \
  --network host \
  --ulimit nofile=65536:65536 \
  -v /home/admin/test:/home/root/test \
  {mount_forwarded_dirs}--workdir /home/root/test \
  --env-file /home/admin/env_vars \
  "${{DOCKER_RUN_ARGS[@]}}" \
  ubuntu_test_runtime:image \
  '{colocated_test_bin}' \
    --working-dir /home/root/test \
    --no-delete-farm-group --no-farm-keepalive \
    {required_host_features} \
    --group-base-name {colocated_test_name} \
    {metrics_flag} \
    {logs_flag} \
    {exclude_logs_args} \
    run
EOF
chmod +x /home/admin/run
"#,
    );
    uvm.block_on_bash_script_from_session(&session, prepare_docker_script)
        .unwrap_or_else(|e| panic!("Failed to create final docker image on UVM because: {e}"));
    info!(log, "Starting test remotely ...");
    start_test(env.clone(), &uvm);
    let test_result_handle = {
        info!(log, "Waiting for test results asynchronously ...");
        receive_test_exit_code_async(session.clone(), log.clone())
    };
    let test_exit_code = test_result_handle
        .join()
        .expect("test execution thread failed");

    if env::var("FETCH_TEST_DIR").is_ok() {
        fetch_test_dir(env.clone(), &uvm, &session);
    }

    info!(
        log,
        "Wait extra {} sec to collect last uvm logs",
        EXTRA_TIME_LOG_COLLECTION.as_secs()
    );
    std::thread::sleep(EXTRA_TIME_LOG_COLLECTION);
    assert_eq!(0, test_exit_code, "test finished with failure");
    info!(log, "test execution has finished successfully");
}

/// Rewrites the `MKFS_FAT`/`MCOPY` variables in a `KEY=VALUE`-per-line env dump so they point at
/// the runtime-deps location inside the UVM container instead of their host path. `run_systest.sh`
/// intentionally leaves them host-pathed because the colocate wrapper dereferences them locally
/// (building the driver VM's config image); the inner test driver, running in the container, needs
/// the in-container path. Only the directory changes (the symlink basename is identical on both
/// sides). Operates on raw bytes so a non-UTF-8 entry elsewhere in the dump is preserved verbatim
/// rather than corrupted.
/// Sends the contents of the directory `path` to the UVM as the tarball
/// `/home/admin/{name}.tar`.
fn send_dir_to_uvm(env: &TestEnv, session: &Session, path: &str, name: &str) {
    let log = env.logger();
    info!(log, "Sending the contents of {path} to the UVM ...");
    let tar_path = env.get_path(format!("{name}.tar"));
    let output = Command::new("tar")
        .arg("--create")
        .arg("--file")
        .arg(&tar_path)
        .arg("--directory")
        .arg(path)
        .arg(".")
        .output()
        .unwrap_or_else(|e| panic!("Failed to tar {path} because: {e}"));
    if !output.status.success() {
        let err = str::from_utf8(&output.stderr).unwrap_or("");
        panic!("Tarring {path} failed with error: {err}");
    }
    scp_send_to(
        log,
        session,
        &tar_path,
        &Path::new("/home/admin").join(format!("{name}.tar")),
        0o644,
    );
}

fn rewrite_fat_tool_paths_for_container(env_dump: &[u8]) -> Vec<u8> {
    const PREFIXES: [&[u8]; 2] = [b"MKFS_FAT=", b"MCOPY="];
    let mut out = Vec::with_capacity(env_dump.len());
    for (i, line) in env_dump.split(|&b| b == b'\n').enumerate() {
        if i > 0 {
            out.push(b'\n');
        }
        match PREFIXES
            .iter()
            .find_map(|prefix| line.strip_prefix(*prefix).map(|value| (*prefix, value)))
        {
            Some((prefix, value)) => {
                let name = value.rsplit(|&b| b == b'/').next().unwrap_or(value);
                out.extend_from_slice(prefix);
                out.extend_from_slice(CONTAINER_RUNTIME_DEPS_DIR.as_bytes());
                out.push(b'/');
                out.extend_from_slice(name);
            }
            None => out.extend_from_slice(line),
        }
    }
    out
}

fn start_test(env: TestEnv, uvm: &DeployedUniversalVm) {
    let run_test_script = r#"
    set -E
    nohup sh -c '/home/admin/run > /dev/null 2>&1; echo $? > test_exit_code' &
    "#;

    let vm = uvm.get_vm().unwrap();
    let ipv6 = vm.ipv6.to_string();
    let priv_key_path = env
        .get_path(SSH_AUTHORIZED_PRIV_KEYS_DIR)
        .join(SSH_USERNAME);
    let mut cmd = Command::new("ssh");
    cmd.stdin(Stdio::piped())
        .arg(format!("{SSH_USERNAME}@{ipv6}"))
        .arg("-i")
        .arg(priv_key_path);
    if env::var("COLOCATED_TEST_DRIVER_VM_FORWARD_SSH_AGENT").is_ok() {
        cmd.arg("-A");
    }
    let mut ssh_child = cmd
        .arg("-oUserKnownHostsFile=/dev/null")
        .arg("-oStrictHostKeyChecking=no")
        .arg("bash")
        .spawn()
        .unwrap_or_else(|e| panic!("Failed to SSH to the test-driver VM because {e:?}"));

    let mut stdin = ssh_child.stdin.take().expect("Failed to open stdin of ssh");
    std::thread::spawn(move || {
        stdin
            .write_all(run_test_script.as_bytes())
            .expect("Failed to write to stdin");
    });

    let out = ssh_child
        .wait_with_output()
        .expect("Failed to read stdout of ssh");
    std::io::stdout().write_all(&out.stdout).unwrap();
    std::io::stderr().write_all(&out.stderr).unwrap();
    if !out.status.success() {
        panic!("Failed to ssh to the test-driver VM!");
    }
}

fn fetch_test_dir(env: TestEnv, uvm: &DeployedUniversalVm, session: &Session) {
    let log = env.logger();
    let test_dir_tar = Path::new("/home/admin/test.tar.zst");
    info!(
        log,
        "Tarring the test directory on the {UVM_NAME} to {test_dir_tar:?}..."
    );
    uvm.block_on_bash_script_from_session(
        session,
        &format!("sudo tar --auto-compress -cf {test_dir_tar:?} -C /home/admin/test ."),
    )
    .unwrap_or_else(|e| panic!("Failed to tar the test directory on {UVM_NAME} because: {e}"));
    let local_test_dir_tar = env.get_path("test.tar.zst");
    info!(
        log,
        "Copying {test_dir_tar:?} from the {UVM_NAME} to the local test-driver at {local_test_dir_tar:?}..."
    );
    scp_recv_from(log.clone(), session, test_dir_tar, &local_test_dir_tar);
    let colocated_test_dir = env.get_path("colocated_test");
    info!(
        log,
        "Untarring the test directory from the {UVM_NAME} to {colocated_test_dir:?} ..."
    );
    let colocated_test_dir_str = colocated_test_dir.display();
    let mut cmd = Command::new("tar");
    cmd.arg("-x")
        .arg("-f")
        .arg(&local_test_dir_tar)
        .arg(format!("--one-top-level={colocated_test_dir_str}"));
    let output = cmd.output().unwrap_or_else(|e| {
        panic!("Failed to untar {local_test_dir_tar:?} directory because: {e}")
    });
    if !output.status.success() {
        let err = str::from_utf8(&output.stderr).unwrap_or("");
        panic!("Untarring {local_test_dir_tar:?} failed with error: {err}");
    }
    info!(
        log,
        "Untarred the test directory from the {UVM_NAME} to {colocated_test_dir:?}."
    );
}

fn receive_test_exit_code_async(
    session: Session,
    log: slog::Logger,
) -> std::thread::JoinHandle<i32> {
    std::thread::spawn(move || {
        loop {
            match check_test_exit_code(&session) {
                Ok(result) => {
                    if let Some(exit_code) = result {
                        info!(log, "Test execution finished with exit code {exit_code}.");
                        return exit_code;
                    } else {
                        // Test execution hasn't finished yet, wait a bit and retry.
                        std::thread::sleep(TEST_STATUS_CHECK_RETRY);
                    }
                }
                Err(err) => {
                    error!(
                        log,
                        "Reading test exit code failed unexpectedly with err={err:?}. Retrying in {} sec",
                        TEST_STATUS_CHECK_RETRY.as_secs()
                    );
                    std::thread::sleep(TEST_STATUS_CHECK_RETRY);
                }
            }
        }
    })
}

fn check_test_exit_code(session: &Session) -> Result<Option<ExitCode>> {
    // Try to read exit code of the test execution from the file `test_exit_code`.
    // If file doesn't yet exist, it means that the test is still running.
    let test_exit_code_script = r#"
            set -e
            value=$(<test_exit_code)
            echo $value
        "#
    .to_string();
    let mut output = String::new();
    let mut channel = session.channel_session()?;
    channel.exec("bash")?;
    channel.write_all(test_exit_code_script.as_bytes())?;
    channel.flush()?;
    channel.send_eof()?;
    channel.read_to_string(&mut output)?;
    channel.wait_close()?;
    let cmd_exit_code = channel.exit_status()?;
    if cmd_exit_code == 0 {
        let test_exit_code = output
            .trim()
            .parse::<i32>()
            .expect("Couldn't parse test exit code.");
        return Ok(Some(test_exit_code));
    }
    // Test is still running.
    Ok(None)
}
