use libmdns::{Responder, Service};
use log::debug;

use crate::pointer;

/// An mDNS Responder. Used to announce the Accessory's name and HAP TXT records to potential controllers.
pub struct MdnsResponder {
    config: pointer::Config,
    host: std::net::IpAddr,
    responder: Responder,
    service: Option<Service>,
    task: Option<Box<dyn futures::Future<Output = ()> + Unpin + std::marker::Send>>,
}

impl MdnsResponder {
    /// Creates a new mDNS Responder.
    pub async fn new(config: pointer::Config) -> Self {
        let host = config.lock().await.host;
        let (responder, task) = libmdns::Responder::with_default_handle_and_ip_list(vec![host])
            .expect("creating mDNS responder");

        MdnsResponder {
            config,
            host,
            responder,
            service: None,
            task: Some(task),
        }
    }

    /// Derives new mDNS TXT records from the server's `Config`.
    pub async fn update_records(&mut self) {
        debug!("attempting to set mDNS records");

        self.service = None;

        let c = self.config.lock().await;

        let name = c.name.clone();
        let port = c.port;
        let tr = c.txt_records();

        drop(c);

        self.service = Some(self.responder.register("_hap._tcp".into(), name, port, &[
            &tr[0], &tr[1], &tr[2], &tr[3], &tr[4], &tr[5], &tr[6], &tr[7],
        ]));

        debug!("setting mDNS records: {:?}", &tr);
    }

    /// Returns the mDNS task to throw on a scheduler.
    pub fn run_handle(&mut self) -> Box<dyn futures::Future<Output = ()> + Unpin + std::marker::Send> {
        match self.task.take() {
            Some(task) => task,
            // if the task handle is gone, recreate the whole responder
            None => {
                let (responder, task) = libmdns::Responder::with_default_handle_and_ip_list(vec![self.host]).expect("creating mDNS responder");
                self.responder = responder;

                task
            },
        }
    }
}

impl Drop for MdnsResponder {
    fn drop(&mut self) {
        // libmdns 0.7.5 unwraps the responder's command channel inside the
        // `Service` destructor (lib.rs:229). At teardown the responder task has
        // usually already stopped, so that unwrap panics — and a panic in a
        // destructor during cleanup aborts the process (exit 139). We are
        // exiting anyway, so forget the Service to skip its destructor.
        // Runtime re-registration (`update_records` setting `self.service =
        // None`) still drops the old Service normally, while the responder lives.
        std::mem::forget(self.service.take());
    }
}
