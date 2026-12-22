use std::{io, time::Duration};

use super::{NativeTunRoutes, RunnerError, TunRuntimeConfig, TunRuntimeError, execute_ip_command};
use crate::runtime::tun::SysctlCommand;

/// Drop alongside the runtime so delayed writes cannot outlive the TUN.
#[must_use = "retain while the TUN is active to reconcile startup settings"]
pub struct TunStartup(Option<tokio::task::JoinHandle<()>>);

impl Drop for TunStartup {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}

impl NativeTunRoutes {
    /// Install the stock routes after opening the TUN. Hosts with their own
    /// route policy can install routes directly instead.
    pub fn install(runtime: &TunRuntimeConfig) -> Result<TunStartup, RunnerError> {
        let settings = runtime.sysctl_commands();
        let executor = if settings.is_empty() {
            None
        } else {
            Some(
                tokio::runtime::Handle::try_current()
                    .map_err(|error| TunRuntimeError::Io(io::Error::other(error)))?,
            )
        };
        install_with(
            || settings.iter().try_for_each(apply_setting),
            || {
                runtime
                    .route_commands()
                    .iter()
                    .try_for_each(execute_ip_command)
            },
        )?;
        Ok(TunStartup(
            executor.map(|handle| handle.spawn(reconcile(settings))),
        ))
    }
}

fn install_with(
    mut settings: impl FnMut() -> Result<(), RunnerError>,
    routes: impl FnOnce() -> Result<(), RunnerError>,
) -> Result<(), RunnerError> {
    settings()?;
    routes()?;
    settings()
}

fn apply_setting(command: &SysctlCommand) -> Result<(), RunnerError> {
    command.execute().map_err(|error| {
        TunRuntimeError::Io(io::Error::new(
            error.kind(),
            format!("failed to execute `{command}`: {error}"),
        ))
        .into()
    })
}

async fn reconcile(settings: Vec<SysctlCommand>) {
    // Network managers may reapply defaults after the interface appears.
    for delay in [2, 5, 15] {
        tokio::time::sleep(Duration::from_secs(delay)).await;
        for command in &settings {
            if let Err(error) = command.execute() {
                eprintln!(
                    "level=warn event=tun_sysctl_reconcile_failed command=\"{command}\" error=\"{error}\""
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn settings_bracket_successful_route_installation_only() {
        let steps = RefCell::new(Vec::new());
        let settings = || {
            steps.borrow_mut().push("settings");
            Ok(())
        };
        install_with(settings, || {
            steps.borrow_mut().push("routes");
            Ok(())
        })
        .unwrap();
        assert_eq!(*steps.borrow(), ["settings", "routes", "settings"]);
        steps.borrow_mut().clear();
        let result = install_with(settings, || {
            Err(TunRuntimeError::Io(io::Error::other("route")).into())
        });
        assert!(result.is_err());
        assert_eq!(*steps.borrow(), ["settings"]);
    }

    #[tokio::test]
    async fn teardown_cancels_delayed_writes() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let startup = TunStartup(Some(tokio::spawn(async move {
            reconcile(Vec::new()).await;
            let _ = tx.send(());
        })));
        drop(startup);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), rx)
                .await
                .unwrap()
                .is_err()
        );
    }
}
