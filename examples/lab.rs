//! Prints the report IT would see on each of the lab's fake networks.
//!
//!   cargo run --example lab
//!
//! Everything runs on 127.0.0.1 with made-up names and certificates.

#[path = "../tests/fakes/mod.rs"]
mod fakes;

use fakes::{localhost, Auth, Hold, Lab, Middlebox, Ws};

fn main() {
    let lab = Lab::new();
    let tunnel = Middlebox::tunnel(lab.provider).start();
    let password = Middlebox { auth: Auth::Password, ..Middlebox::tunnel(lab.provider) }.start();
    let windows = Middlebox { auth: Auth::Windows, ..Middlebox::tunnel(lab.provider) }.start();
    let strict = Middlebox { hold: Hold::All, ws: Ws::Block, ..Middlebox::inspecting(lab.provider) }.start();
    let batches = Middlebox { hold: Hold::Blocks, ws: Ws::Strip, ..Middlebox::inspecting(lab.provider) }.start();

    let everything = |name: &str, proxy: &str| -> Vec<String> {
        let mut a = lab.args();
        a.extend(
            [
                "--proxy",
                proxy,
                "--target",
                &lab.https(name),
                "--ws-url",
                &lab.http(name, "/ws"),
                "--stream-url",
                &lab.http(name, "/stream"),
            ]
            .iter()
            .map(|s| s.to_string()),
        );
        a
    };
    let scenarios: Vec<(&str, Vec<String>)> = vec![
        ("1. A clean network, no proxy", everything("api", "none")),
        ("2. A plain proxy that only opens tunnels", everything("api", &localhost(tunnel))),
        ("3. A proxy that wants a password", everything("api", &localhost(password))),
        ("4. A proxy that wants Windows sign-in", everything("api", &localhost(windows))),
        ("5. An inspection box that holds replies and blocks WebSockets", everything("api", &localhost(strict))),
        ("6. An inspection box that sends replies in batches and strips upgrades", everything("api", &localhost(batches))),
        ("7. DNS that blocks one name, and a firewall that cuts another", {
            let mut a = lab.args();
            a.extend(["--proxy", "none", "--target", &lab.https("blocked"), "--target", &lab.https("filtered")].iter().map(|s| s.to_string()));
            a
        }),
    ];
    for (title, args) in scenarios {
        println!("\n=============== {title} ===============\n");
        match ai_preflight::cli::run(args) {
            Ok(code) => println!("(exit code {code})"),
            Err(e) => println!("error: {e}"),
        }
    }
}
