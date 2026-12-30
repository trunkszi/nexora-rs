use nexora_qualification::gateway_bench::*;
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;
fn main() -> Check {
    let before = fds()?;
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("dns_dual_stack") => {
            dns::dual_stack()?;
            println!("10 0 {}", fds()? - before)
        }
        Some("redirect_security") => {
            let inject = args.nth(1).as_deref() == Some("inject");
            println!("6 0 0 {}", redirect::redirects(inject)?)
        }
        Some("origin_pool") => {
            let n = pool::origins()?;
            println!("6 0 {n} {}", fds()? - before)
        }
        Some("responder_lifecycle") => {
            lifecycle()?;
            println!("4 0 {}", fds()? - before)
        }
        Some("server_isolation") => {
            let n = if args.next().as_deref() == Some("full") {
                1000
            } else {
                100
            };
            let failures = isolation(n, args.next().as_deref() == Some("inject"))?;
            println!("6 {n} {failures} {}", fds()? - before)
        }
        _ => return Err("unknown gateway case".into()),
    }
    Ok(())
}
