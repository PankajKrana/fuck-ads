//! Pure fixture renderer. Never applies firewall rules or changes platform state.
use fuck_ads_platform::firewall::{FirewallPlan, render_nft, render_pf};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 2 || !matches!(args[0].as_str(), "nft" | "pf") {
        eprintln!("Usage: render-firewall <nft|pf> <daemon-uid>");
        std::process::exit(2);
    }
    let uid = args[1].parse::<u32>().unwrap_or_else(|_| {
        eprintln!("daemon-uid must be an unsigned 32-bit integer");
        std::process::exit(2);
    });
    let plan = FirewallPlan { daemon_uid: uid };
    print!(
        "{}",
        if args[0] == "nft" {
            render_nft(&plan)
        } else {
            render_pf(&plan)
        }
    );
}
