//! OpenWrt integration: UCI, durable state and transactional apply.
//! Pure parsing/planning is separated from operating-system side effects.

pub mod adblock;
pub mod adblock_stats;
pub mod amnezia_premium;
pub mod amnezia_gateway;
pub mod awg;
pub mod doh;
pub mod features;
pub mod dns_priority;
pub mod gateway;
pub mod rpc;
pub mod runtime;
pub mod smartdns;
pub mod store;
pub mod uci;
pub mod updates;

pub use awg::AwgManager;
pub use gateway::{GatewayPlan, SystemGateway};
pub use rpc::{handle_rpc, run_adblock_worker};
pub use runtime::ProcdMeowRuntime;
pub use store::{ApplyReport, ApplyRuntime, Store};
pub use uci::ServiceSettings;
pub use updates::{read_update_job, run_update_worker, write_update_job, UpdateEngine, UpdateJobState};

/// Locate the ubus CLI across OpenWrt releases (24.10 uses /sbin/ubus, while
/// some 25.12 builds place it at /bin/ubus). Falls back to PATH lookup.
pub fn ubus_bin() -> &'static str {
    if std::path::Path::new("/sbin/ubus").exists() {
        "/sbin/ubus"
    } else if std::path::Path::new("/bin/ubus").exists() {
        "/bin/ubus"
    } else if std::path::Path::new("/usr/bin/ubus").exists() {
        "/usr/bin/ubus"
    } else {
        "ubus"
    }
}
