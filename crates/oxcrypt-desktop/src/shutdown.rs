use std::rc::Rc;

#[cfg(not(target_os = "linux"))]
use dioxus::desktop::use_window;
use dioxus::desktop::{Config, DesktopContext, WindowCloseBehaviour};
#[cfg(target_os = "linux")]
use dioxus::prelude::ScopeId;
#[cfg(not(target_os = "linux"))]
use dioxus::prelude::{use_context, use_future};
use tokio::sync::watch;

#[derive(Clone)]
pub(crate) struct Shutdown(watch::Sender<bool>);

impl Default for Shutdown {
    fn default() -> Self {
        Self(watch::channel(false).0)
    }
}

impl Shutdown {
    pub(crate) fn request(&self) {
        // Keep the request even if no windows are listening yet.
        self.0.send_replace(true);
    }

    async fn requested(&self) {
        let _ = self.0.subscribe().wait_for(|requested| *requested).await;
    }

    pub(crate) fn configure_window(&self, config: Config) -> Config {
        let shutdown = self.clone();
        config.with_on_window(move |_, dom| {
            dom.insert_any_root_context(Box::new(shutdown.clone()));

            // A hidden WebKit window can pause Dioxus while the renderer still
            // owes it an acknowledgement. Listen on GTK's main context instead.
            #[cfg(target_os = "linux")]
            {
                let runtime = Rc::downgrade(&dom.runtime());
                let shutdown = shutdown.clone();
                let task = gtk::glib::MainContext::default().spawn_local(async move {
                    shutdown.requested().await;
                    if let Some(runtime) = runtime.upgrade()
                        && let Some(window) =
                            runtime.consume_context::<DesktopContext>(ScopeId::ROOT)
                    {
                        close_window(&window);
                    }
                });
                dom.insert_any_root_context(Box::new(CloseOnShutdown(task)));
            }
        })
    }
}

#[cfg(target_os = "linux")]
struct CloseOnShutdown(gtk::glib::JoinHandle<()>);

#[cfg(target_os = "linux")]
impl Drop for CloseOnShutdown {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn close_window(window: &DesktopContext) {
    window.set_close_behavior(WindowCloseBehaviour::WindowCloses);
    window.close();
}

/// Close this window through Dioxus on its event-loop thread when the app quits.
#[cfg(not(target_os = "linux"))]
pub(crate) fn use_close_on_shutdown() {
    let shutdown = use_context::<Shutdown>();
    let window = Rc::downgrade(&use_window());
    use_future(move || {
        let shutdown = shutdown.clone();
        let window = window.clone();
        async move {
            shutdown.requested().await;
            if let Some(window) = window.upgrade() {
                close_window(&window);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::shutdown::Shutdown;

    #[tokio::test]
    async fn shutdown_before_any_windows_is_retained() {
        let shutdown = Shutdown::default();
        shutdown.request();

        tokio::time::timeout(Duration::from_secs(1), shutdown.requested())
            .await
            .expect("the first window must observe the startup shutdown request");
    }

    #[tokio::test]
    async fn shutdown_wakes_current_windows_and_is_visible_to_late_windows() {
        let shutdown = Shutdown::default();
        let current_window = shutdown.requested();
        tokio::pin!(current_window);
        tokio::select! {
            biased;
            () = &mut current_window => panic!("window shut down before a request"),
            () = std::future::ready(()) => {}
        }

        shutdown.request();
        shutdown.request();

        tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(current_window, shutdown.requested());
        })
        .await
        .expect("both windows must observe the shutdown request");
    }
}
